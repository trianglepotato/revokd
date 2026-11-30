// Package gateway is the data-plane enforcement point.
//
// It tracks each session's policy and drives an Enforcer that admits/moves
// traffic and can cut a session off. When an authenticated revoke arrives
// on the control channel it rejects new connections for that session AND
// closes the flows that are already open — token expiry alone does
// neither.
//
// The default Enforcer is a TCP relay (see enforcer.go), used by the demo
// and tests. On a real WireGuard gateway, the same interface maps to
// removing the peer (wgctrl), dropping its tunnel IP in nftables, and
// deleting its conntrack entries.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trianglepotato/revokd/internal/control"
	"github.com/trianglepotato/revokd/internal/policy"
	"github.com/trianglepotato/revokd/kit/envelope"
)

// Config configures a gateway.
type Config struct {
	ID       string
	Listen   string // data-plane listen address (relay enforcer only)
	Upstream string // protected resource (relay enforcer only)
	// ControlAddrs is tried in order: the first reachable address becomes
	// the active control connection. On failure or lease loss the gateway
	// moves to the next address (wrapping around), so a primary/standby
	// control plane pair can be listed as [primary, standby].
	ControlAddrs []string
	Key          []byte // control-channel MAC key
	TokenKey     []byte // session-token key (relay enforcer only)
	LeaseTTL     time.Duration
	ReportEvery  time.Duration
	Logger       *log.Logger
	// Enforcer overrides the default TCP-relay data plane. Leave nil to
	// get the relay (what the demo and tests use); set it to drive a real
	// backend such as WireGuard peer removal + nftables + conntrack
	// instead, in which case Listen/Upstream/TokenKey are ignored.
	Enforcer Enforcer
}

// Gateway is one data-plane node. Several gateways run Active-Active behind
// the same control plane.
type Gateway struct {
	cfg      Config
	store    *policy.Store
	enforcer Enforcer
	ctrl     atomic.Pointer[envelope.Conn] // the current active control connection, if any

	lastHB atomic.Int64 // unix nanos of last authenticated heartbeat
}

// New creates a gateway.
func New(cfg Config) *Gateway {
	if cfg.LeaseTTL == 0 {
		cfg.LeaseTTL = time.Second
	}
	if cfg.ReportEvery == 0 {
		cfg.ReportEvery = 50 * time.Millisecond
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	g := &Gateway{cfg: cfg, store: policy.NewStore(), enforcer: cfg.Enforcer}
	if g.enforcer == nil {
		g.enforcer = newRelayEnforcer(relayConfig{
			Listen: cfg.Listen, Upstream: cfg.Upstream, TokenKey: cfg.TokenKey, Logger: cfg.Logger,
		}, g.store, g.leaseValid)
	}
	return g
}

// Start starts the enforcer's data plane and connects to the first
// reachable control-plane address.
func (g *Gateway) Start(ctx context.Context) error {
	if len(g.cfg.ControlAddrs) == 0 {
		return errors.New("gateway: no ControlAddrs configured")
	}
	if err := g.enforcer.Start(ctx); err != nil {
		return err
	}
	ready := make(chan struct{})
	go g.connectLoop(ctx, ready)
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		g.enforcer.Close()
		return fmt.Errorf("dial control: no address reachable within 3s: %v", g.cfg.ControlAddrs)
	}
	go g.reportLoop(ctx)
	go func() { <-ctx.Done(); g.Close() }()
	return nil
}

// connectLoop maintains exactly one authenticated connection to a control
// plane at a time. It cycles through cfg.ControlAddrs on dial failure or
// once the active connection drops (lease loss, control-plane crash,
// promotion elsewhere), retrying forever until ctx is cancelled. ready is
// closed the first time any address is reached, so Start can return once
// this gateway is reachable by some control plane.
func (g *Gateway) connectLoop(ctx context.Context, ready chan struct{}) {
	var closeReady sync.Once
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		default:
		}
		addr := g.cfg.ControlAddrs[i%len(g.cfg.ControlAddrs)]
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			g.cfg.Logger.Printf("gateway %s: dial control %s: %v", g.cfg.ID, addr, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		cc := envelope.NewConn(c, g.cfg.Key)
		if err := cc.Send(control.TypeHello, control.Hello{GatewayID: g.cfg.ID}); err != nil {
			_ = cc.Close()
			continue
		}
		g.ctrl.Store(cc)
		closeReady.Do(func() { close(ready) })
		g.controlLoop(cc) // blocks until this connection breaks
		g.lastHB.Store(0) // lose the lease immediately: fail closed
	}
}

// Addr is the data-plane address (relay enforcer only).
func (g *Gateway) Addr() string { return g.enforcer.Addr() }

// Close stops the gateway, its enforcer, and the active control connection.
func (g *Gateway) Close() {
	g.enforcer.Close()
	if cc := g.ctrl.Load(); cc != nil {
		_ = cc.Close()
	}
}

// Store exposes the local policy view (read-only use).
func (g *Gateway) Store() *policy.Store { return g.store }

// ActiveFlows returns the number of open flows for a session, per the
// active Enforcer's own notion of "open" (see Enforcer.ActiveFlows).
func (g *Gateway) ActiveFlows(sid string) int { return g.enforcer.ActiveFlows(sid) }

func (g *Gateway) leaseValid() bool {
	last := g.lastHB.Load()
	return last != 0 && time.Since(time.Unix(0, last)) <= g.cfg.LeaseTTL
}

// controlLoop reads cc until it breaks. The caller (connectLoop) owns
// reconnect/failover; this just handles one connection's lifetime.
func (g *Gateway) controlLoop(cc *envelope.Conn) {
	for {
		env, err := cc.Recv()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				g.cfg.Logger.Printf("gateway %s: control channel lost: %v", g.cfg.ID, err)
			}
			return
		}
		switch env.Type {
		case control.TypeHeartbeat:
			g.lastHB.Store(time.Now().UnixNano())
		case control.TypeSync:
			var sy control.Sync
			if err := envelope.Decode(env, &sy); err != nil {
				continue
			}
			snap := make(map[string]policy.SessionState, len(sy.Sessions))
			for sid, st := range sy.Sessions {
				snap[sid] = policy.SessionState{Epoch: st.Epoch, Revoked: st.Revoked}
			}
			// A gateway reconnecting after a control-channel gap may still
			// have flows open for a session that was revoked while it was
			// disconnected; close those now instead of waiting for a fresh
			// per-session Event that will never be resent.
			for _, sid := range g.store.ApplySnapshot(snap) {
				_, _ = g.enforcer.Enforce(sid)
			}
		case control.TypeEvent:
			var ev control.Event
			if err := envelope.Decode(env, &ev); err != nil {
				continue
			}
			now := time.Now()
			st := g.store.Apply(ev, now)
			closed := 0
			// Enforce on the data path before acknowledging.
			if st == policy.Applied && ev.Action == control.ActionRevoke {
				closed, _ = g.enforcer.Enforce(ev.SessionID)
			}
			_ = cc.Send(control.TypeAck, control.Ack{
				EventID: ev.ID, GatewayID: g.cfg.ID, SessionID: ev.SessionID,
				Status: string(st), FlowsClosed: closed, AppliedAt: time.Now(),
			})
		}
	}
}

func (g *Gateway) reportLoop(ctx context.Context) {
	t := time.NewTicker(g.cfg.ReportEvery)
	defer t.Stop()
	last := map[string]int64{}
	snap := map[string]int64{} // reused across ticks; cc.Send marshals it before we clear it
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		clear(snap)
		for sid, v := range g.enforcer.Usage() {
			if v != last[sid] {
				snap[sid] = v
				last[sid] = v
			}
		}
		if len(snap) == 0 {
			continue
		}
		if cc := g.ctrl.Load(); cc != nil {
			_ = cc.Send(control.TypeUsage, control.Usage{GatewayID: g.cfg.ID, At: time.Now(), Sessions: snap})
		}
	}
}
