// Package controlplane aggregates usage from all gateways, detects bulk
// exfiltration, and pushes signed revoke events to every gateway over the
// control channel, collecting an ACK from each before a revocation counts as
// enforced.
package controlplane

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trianglepotato/revokd/internal/control"
	"github.com/trianglepotato/revokd/internal/policy"
	"github.com/trianglepotato/revokd/kit/envelope"
	"github.com/trianglepotato/revokd/kit/idgen"
)

// Role is whether a Plane is the authoritative decision-maker or a standby
// mirroring one until promoted.
type Role int32

const (
	RolePrimary Role = iota // accepts Usage reports, auto-detects, issues revokes
	RoleStandby             // mirrors a primary's decisions via Follow; never decides
)

// peerKind distinguishes the two things that register on the control
// channel: a data-plane gateway (enforces events, sends Usage/Ack) and a
// standby replica (only mirrors events).
type peerKind int

const (
	peerGateway peerKind = iota
	peerReplica
)

// peer is one registered control-channel connection.
type peer struct {
	conn *envelope.Conn
	kind peerKind
}

// Config configures the control plane.
type Config struct {
	Listen         string
	Key            []byte
	Window         time.Duration // detection window
	ThresholdBytes int64         // bytes per session within Window that trigger revoke
	HeartbeatEvery time.Duration
	EventTTL       time.Duration
	Audit          io.Writer // JSON-lines audit log; nil disables
	Logger         *log.Logger
	WALPath        string // append-only decision log; "" disables durability/replication
	Role           Role   // zero value (RolePrimary) matches single-plane behavior
}

type sample struct {
	at    time.Time
	total int64
}

// Record is the audit record of one revocation.
type Record struct {
	EventID    string                 `json:"event_id"`
	SessionID  string                 `json:"session_id"`
	Reason     string                 `json:"reason"`
	Epoch      uint64                 `json:"epoch"`
	DetectedAt time.Time              `json:"detected_at"`
	IssuedAt   time.Time              `json:"issued_at"`
	Expected   int                    `json:"expected_acks"`
	Acks       map[string]control.Ack `json:"acks"`
	AllAckedAt time.Time              `json:"all_acked_at"`
}

// Plane is the control plane.
type Plane struct {
	cfg   Config
	ln    net.Listener
	wal   *wal
	role  atomic.Int32  // Role; Promote flips it without a broader lock
	store *policy.Store // this plane's own view of every session's policy

	// followConn is this plane's current connection to a primary while it is
	// a standby running Follow. Promote closes it to unblock that loop.
	followConn atomic.Pointer[envelope.Conn]

	mu      sync.Mutex
	peers   map[string]peer             // id -> connection + kind (gateway or replica)
	latest  map[string]map[string]int64 // session -> gateway -> cumulative bytes
	samples map[string][]sample         // session -> totals over time
	pending map[string]*Record

	records chan Record
}

// New creates a control plane. If cfg.WALPath is set and already contains a
// log from a previous run, policy state is rebuilt from it before New
// returns, so a restarted primary resumes exactly where it left off.
func New(cfg Config) (*Plane, error) {
	if cfg.HeartbeatEvery == 0 {
		cfg.HeartbeatEvery = 200 * time.Millisecond
	}
	if cfg.EventTTL == 0 {
		cfg.EventTTL = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	p := &Plane{
		cfg:     cfg,
		store:   policy.NewStore(),
		peers:   map[string]peer{},
		latest:  map[string]map[string]int64{},
		samples: map[string][]sample{},
		pending: map[string]*Record{},
		records: make(chan Record, 256),
	}
	p.role.Store(int32(cfg.Role))
	if cfg.WALPath != "" {
		w, err := openWAL(cfg.WALPath)
		if err != nil {
			return nil, err
		}
		p.wal = w
		events, err := replayWAL(cfg.WALPath)
		if err != nil {
			return nil, err
		}
		for _, ev := range events {
			// Replaying our own prior decisions, not receiving a possibly-
			// stale message over the wire: the delivery staleness window
			// (ExpiresAt) guards against acting on a stale command from
			// another node, not against recovering our own authoritative
			// history after a restart.
			ev.ExpiresAt = time.Time{}
			p.store.Apply(ev, time.Now())
		}
	}
	return p, nil
}

// Role reports whether this plane is currently primary or standby.
func (p *Plane) Role() Role { return Role(p.role.Load()) }

// Revoked reports this plane's current view of a session: its own decision
// if primary, or its mirrored view of the primary it follows if standby.
func (p *Plane) Revoked(sessionID string) bool { return p.store.Revoked(sessionID) }

// Promote turns a standby into a primary: it stops mirroring (closing its
// connection to the old primary, which unblocks Follow) and starts
// accepting Usage reports and issuing revokes from its already-mirrored
// policy state. When to call this (manual SOC action, a health check
// timing out on the old primary, ...) is the caller's decision — Promote
// has no opinion on it.
func (p *Plane) Promote() {
	p.role.Store(int32(RolePrimary))
	if c := p.followConn.Load(); c != nil {
		_ = c.Close()
	}
}

// Start begins accepting gateway control connections.
func (p *Plane) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return err
	}
	p.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serveGateway(c)
		}
	}()
	go p.heartbeatLoop(ctx)
	go func() { <-ctx.Done(); p.Close() }()
	return nil
}

// Addr is the control-channel address.
func (p *Plane) Addr() string { return p.ln.Addr().String() }

// Close stops the control plane and drops every peer connection.
func (p *Plane) Close() {
	_ = p.ln.Close()
	if p.wal != nil {
		_ = p.wal.Close()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pr := range p.peers {
		_ = pr.conn.Close()
	}
}

// Records delivers a Record once every gateway has acknowledged a revoke.
func (p *Plane) Records() <-chan Record { return p.records }

// WaitGateways blocks until n data-plane gateways (not replicas) are
// registered.
func (p *Plane) WaitGateways(n int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got := p.countKindLocked(peerGateway)
		p.mu.Unlock()
		if got >= n {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// countKindLocked counts registered peers of kind k. Callers must hold p.mu.
func (p *Plane) countKindLocked(k peerKind) int {
	n := 0
	for _, pr := range p.peers {
		if pr.kind == k {
			n++
		}
	}
	return n
}

// serveGateway handles one inbound control connection, which is either a
// data-plane gateway or a standby replica mirroring this plane (Hello.Role
// == "replica"). Both get registered, synced, and heartbeated the same
// way; a replica additionally receives every future revoke Event like a
// gateway would, but is never counted toward ACK bookkeeping and never
// expected to send Usage or Ack.
func (p *Plane) serveGateway(c net.Conn) {
	cc := envelope.NewConn(c, p.cfg.Key)
	env, err := cc.Recv()
	if err != nil || env.Type != control.TypeHello {
		_ = c.Close()
		return
	}
	var h control.Hello
	if envelope.Decode(env, &h) != nil || h.GatewayID == "" {
		_ = c.Close()
		return
	}
	kind := peerGateway
	if h.Role == "replica" {
		kind = peerReplica
	}

	p.mu.Lock()
	p.peers[h.GatewayID] = peer{conn: cc, kind: kind}
	p.mu.Unlock()
	_ = cc.Send(control.TypeSync, p.syncMessage())
	_ = cc.Send(control.TypeHeartbeat, control.Heartbeat{At: time.Now()})

	defer func() {
		p.mu.Lock()
		if pr, ok := p.peers[h.GatewayID]; ok && pr.conn == cc {
			delete(p.peers, h.GatewayID)
		}
		p.mu.Unlock()
		_ = c.Close()
	}()
	for {
		env, err := cc.Recv()
		if err != nil {
			return
		}
		if kind == peerReplica {
			continue // a replica only ever reads Sync/Event/Heartbeat; it sends nothing
		}
		switch env.Type {
		case control.TypeUsage:
			var u control.Usage
			if envelope.Decode(env, &u) == nil {
				p.onUsage(u)
			}
		case control.TypeAck:
			var a control.Ack
			if envelope.Decode(env, &a) == nil {
				p.onAck(a)
			}
		}
	}
}

// onUsage folds one gateway report into the per-session sliding window and
// revokes when the session moved more than ThresholdBytes within Window.
// Totals are summed across gateways so a session cannot evade detection by
// spreading traffic over Active-Active nodes.
func (p *Plane) onUsage(u control.Usage) {
	if p.Role() != RolePrimary {
		return // a standby mirrors decisions; it never decides on its own
	}
	now := time.Now()
	var toRevoke []string
	p.mu.Lock()
	for sid, cum := range u.Sessions {
		per := p.latest[sid]
		if per == nil {
			per = map[string]int64{}
			p.latest[sid] = per
		}
		per[u.GatewayID] = cum
		var total int64
		for _, v := range per {
			total += v
		}
		s := p.samples[sid]
		if len(s) == 0 {
			// New session: everything it has moved so far is inside the window.
			s = append(s, sample{now, 0})
		}
		s = append(s, sample{now, total})
		// Keep the newest sample older than the window as the baseline.
		cut := 0
		for i := range s {
			if now.Sub(s[i].at) <= p.cfg.Window {
				break
			}
			cut = i
		}
		s = s[cut:]
		p.samples[sid] = s
		base := s[0].total
		if total-base >= p.cfg.ThresholdBytes && !p.store.Revoked(sid) {
			toRevoke = append(toRevoke, sid)
		}
	}
	p.mu.Unlock()
	for _, sid := range toRevoke {
		p.revoke(sid, "bulk-transfer-threshold", now)
	}
}

// allTargetsLocked returns every connection that should receive a revoke
// Event: gateways (which must enforce it and ack) and replicas (which
// mirror it but never ack). Callers must hold p.mu.
func (p *Plane) allTargetsLocked() []*envelope.Conn {
	targets := make([]*envelope.Conn, 0, len(p.peers))
	for _, pr := range p.peers {
		targets = append(targets, pr.conn)
	}
	return targets
}

// syncMessage builds a Sync message from this plane's current policy
// state.
func (p *Plane) syncMessage() control.Sync {
	snap := p.store.Snapshot()
	out := make(map[string]control.SyncState, len(snap))
	for sid, st := range snap {
		out[sid] = control.SyncState{Epoch: st.Epoch, Revoked: st.Revoked}
	}
	return control.Sync{Sessions: out}
}

// Revoke revokes a session manually (e.g. from a SOC console or an IdP signal).
func (p *Plane) Revoke(sessionID, reason string) string {
	return p.revoke(sessionID, reason, time.Now())
}

func (p *Plane) revoke(sid, reason string, detectedAt time.Time) string {
	if p.Role() != RolePrimary {
		p.cfg.Logger.Printf("ignoring revoke(%s): plane is a standby, not primary", sid)
		return ""
	}
	p.mu.Lock()
	if p.store.Revoked(sid) && reason == "bulk-transfer-threshold" {
		p.mu.Unlock()
		return ""
	}
	now := time.Now()
	ev := control.Event{
		ID: idgen.New(), SessionID: sid, Epoch: p.store.Epoch(sid) + 1,
		Action: control.ActionRevoke, Reason: reason,
		IssuedAt: now, ExpiresAt: now.Add(p.cfg.EventTTL),
	}
	p.store.Apply(ev, now) // always Applied: Epoch is freshly computed as current+1
	rec := &Record{
		EventID: ev.ID, SessionID: sid, Reason: reason, Epoch: ev.Epoch,
		DetectedAt: detectedAt, IssuedAt: now, Expected: p.countKindLocked(peerGateway),
		Acks: map[string]control.Ack{},
	}
	p.pending[ev.ID] = rec
	targets := p.allTargetsLocked()
	p.mu.Unlock()

	// Durably record the decision before telling anyone about it: a crash
	// between these two steps leaves nothing sent and nothing logged,
	// which is consistent (the in-memory state dies with the process too).
	if p.wal != nil {
		if err := p.wal.append(ev); err != nil {
			p.cfg.Logger.Printf("wal append %s: %v", ev.ID, err)
		}
	}
	for _, c := range targets {
		if err := c.Send(control.TypeEvent, ev); err != nil {
			p.cfg.Logger.Printf("send revoke %s: %v", ev.ID, err)
		}
	}
	return ev.ID
}

// Resend re-delivers an event (used to exercise idempotency).
func (p *Plane) Resend(ev control.Event) {
	p.mu.Lock()
	targets := p.allTargetsLocked()
	p.mu.Unlock()
	for _, c := range targets {
		_ = c.Send(control.TypeEvent, ev)
	}
}

func (p *Plane) onAck(a control.Ack) {
	p.mu.Lock()
	rec := p.pending[a.EventID]
	if rec == nil {
		p.mu.Unlock()
		return
	}
	rec.Acks[a.GatewayID] = a
	if len(rec.Acks) < rec.Expected {
		p.mu.Unlock()
		return
	}
	rec.AllAckedAt = time.Now()
	delete(p.pending, a.EventID)
	out := *rec
	p.mu.Unlock()

	if p.cfg.Audit != nil {
		b, _ := json.Marshal(out)
		_, _ = p.cfg.Audit.Write(append(b, '\n'))
	}
	select {
	case p.records <- out:
	default:
	}
}

// Pending returns event IDs still waiting for ACKs, oldest first. A gateway
// listed here has not confirmed enforcement and should be retried or drained.
func (p *Plane) Pending() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	type kv struct {
		id string
		t  time.Time
	}
	var xs []kv
	for id, r := range p.pending {
		xs = append(xs, kv{id, r.IssuedAt})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].t.Before(xs[j].t) })
	ids := make([]string, len(xs))
	for i, x := range xs {
		ids[i] = x.id
	}
	return ids
}

func (p *Plane) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(p.cfg.HeartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p.mu.Lock()
		targets := p.allTargetsLocked()
		p.mu.Unlock()
		for _, c := range targets {
			_ = c.Send(control.TypeHeartbeat, control.Heartbeat{At: time.Now()})
		}
	}
}
