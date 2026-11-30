package gateway

import (
	"bufio"
	"context"
	"crypto/hmac"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trianglepotato/revokd/internal/control"
	"github.com/trianglepotato/revokd/internal/policy"
)

// Enforcer is the data plane a Gateway drives: something that admits or
// moves a session's traffic and can cut a session off on command.
//
// The default, relayEnforcer, is a TCP relay with its own listener and a
// HELLO/token handshake, used by the demo and tests. On a real WireGuard
// gateway the same interface maps to removing the peer (wgctrl), dropping
// its tunnel IP in nftables, and flushing its conntrack entries — which has
// no listener of its own, since WireGuard's kernel module already owns
// admission for configured peers; Start/Addr are no-ops for it.
type Enforcer interface {
	// Start begins admitting traffic until ctx is cancelled.
	Start(ctx context.Context) error
	// Addr is this enforcer's own data-plane listen address, if any.
	Addr() string
	// Usage returns cumulative bytes moved per session since Start.
	Usage() map[string]int64
	// Enforce cuts sessionID off right now and reports how many
	// connections/flows were closed.
	Enforce(sessionID string) (closed int, err error)
	// ActiveFlows reports how many connections/flows sessionID currently
	// has open (a relay enforcer's live TCP connections; a WireGuard
	// enforcer has no per-connection concept, so it reports 1 if the
	// session has a live peer binding, 0 otherwise).
	ActiveFlows(sessionID string) int
	// Close stops the enforcer and drops everything it owns.
	Close()
}

type flow struct {
	client, upstream net.Conn
	once             sync.Once
}

func (f *flow) close() {
	f.once.Do(func() {
		_ = f.client.Close()
		_ = f.upstream.Close()
	})
}

// relayConfig configures a relayEnforcer.
type relayConfig struct {
	Listen   string // data-plane listen address
	Upstream string // protected resource
	TokenKey []byte // session-token key
	Logger   *log.Logger
}

// relayEnforcer proxies each admitted session's connection straight to
// Upstream, counting bytes as it forwards them and tracking every open
// connection (flow) per session so Enforce can close them.
type relayEnforcer struct {
	cfg        relayConfig
	store      *policy.Store
	leaseValid func() bool
	ln         net.Listener

	mu       sync.Mutex
	flows    map[string]map[*flow]struct{}
	counters map[string]*atomic.Int64
}

// newRelayEnforcer creates the default TCP-relay enforcer. It consults
// store and leaseValid (owned by the Gateway) to admit connections, the
// same checks the gateway itself would need to make regardless of which
// enforcer is in use.
func newRelayEnforcer(cfg relayConfig, store *policy.Store, leaseValid func() bool) *relayEnforcer {
	return &relayEnforcer{
		cfg: cfg, store: store, leaseValid: leaseValid,
		flows: map[string]map[*flow]struct{}{}, counters: map[string]*atomic.Int64{},
	}
}

func (e *relayEnforcer) Start(_ context.Context) error {
	ln, err := net.Listen("tcp", e.cfg.Listen)
	if err != nil {
		return err
	}
	e.ln = ln
	go e.acceptLoop()
	return nil
}

func (e *relayEnforcer) Addr() string { return e.ln.Addr().String() }

func (e *relayEnforcer) Close() {
	if e.ln != nil {
		_ = e.ln.Close()
	}
	e.mu.Lock()
	all := e.flows
	e.flows = map[string]map[*flow]struct{}{}
	e.mu.Unlock()
	for _, fs := range all {
		for f := range fs {
			f.close()
		}
	}
}

func (e *relayEnforcer) acceptLoop() {
	for {
		c, err := e.ln.Accept()
		if err != nil {
			return
		}
		go e.handle(c)
	}
}

func deny(c net.Conn, reason string) {
	_, _ = c.Write([]byte("DENY " + reason + "\n"))
	_ = c.Close()
}

// handle runs one client connection. Handshake: "HELLO <session> <token>\n".
func (e *relayEnforcer) handle(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		_ = c.Close()
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[0] != "HELLO" {
		deny(c, "bad-hello")
		return
	}
	sid, token := parts[1], parts[2]
	if !hmac.Equal([]byte(token), []byte(control.SessionToken(e.cfg.TokenKey, sid))) {
		deny(c, "bad-token")
		return
	}
	// Fail closed: an enforcer that has lost its control lease cannot learn
	// about revocations, so it stops admitting new connections.
	if !e.leaseValid() {
		deny(c, "control-lease-expired")
		return
	}
	if e.store.Revoked(sid) {
		deny(c, "revoked")
		return
	}
	up, err := net.DialTimeout("tcp", e.cfg.Upstream, 2*time.Second)
	if err != nil {
		deny(c, "upstream-unavailable")
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	f := &flow{client: c, upstream: up}
	e.addFlow(sid, f)
	// Close the race between the Revoked check and addFlow: a revoke applied
	// in between would have missed this flow.
	if e.store.Revoked(sid) {
		e.removeFlow(sid, f)
		f.close()
		return
	}
	if _, err := c.Write([]byte("OK\n")); err != nil {
		e.removeFlow(sid, f)
		f.close()
		return
	}

	ctr := e.counter(sid)
	done := make(chan struct{}, 2)
	go func() { countingCopy(up, r, ctr); done <- struct{}{} }()
	go func() { countingCopy(c, up, ctr); done <- struct{}{} }()
	<-done
	f.close()
	<-done
	e.removeFlow(sid, f)
}

// countingCopy forwards src to dst and adds the bytes to ctr before writing,
// so the counter reflects what the enforcer attempted to forward.
func countingCopy(dst io.Writer, src io.Reader, ctr *atomic.Int64) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			ctr.Add(int64(n))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (e *relayEnforcer) addFlow(sid string, f *flow) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.flows[sid] == nil {
		e.flows[sid] = map[*flow]struct{}{}
	}
	e.flows[sid][f] = struct{}{}
}

func (e *relayEnforcer) removeFlow(sid string, f *flow) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.flows[sid], f)
	if len(e.flows[sid]) == 0 {
		delete(e.flows, sid)
	}
}

func (e *relayEnforcer) counter(sid string) *atomic.Int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.counters[sid]
	if c == nil {
		c = &atomic.Int64{}
		e.counters[sid] = c
	}
	return c
}

// Enforce closes every open flow of sessionID and reports how many.
func (e *relayEnforcer) Enforce(sid string) (int, error) {
	e.mu.Lock()
	fs := e.flows[sid]
	delete(e.flows, sid)
	e.mu.Unlock()
	for f := range fs {
		f.close()
	}
	return len(fs), nil
}

// Usage returns cumulative bytes forwarded per session since Start.
func (e *relayEnforcer) Usage() map[string]int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int64, len(e.counters))
	for sid, c := range e.counters {
		out[sid] = c.Load()
	}
	return out
}

// ActiveFlows returns the number of open flows for a session.
func (e *relayEnforcer) ActiveFlows(sid string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.flows[sid])
}
