package wgenforcer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
)

// Enforcer implements the same shape as gateway.Enforcer (Start/Addr/Usage/
// Enforce/Close), satisfied structurally without importing internal/gateway.
// Unlike the TCP-relay enforcer it has no listener of its own — WireGuard's
// kernel module already owns admission for configured peers — so Start and
// Addr are no-ops.
type Enforcer struct {
	wg        wgDevice
	nft       nftClient
	conntrack conntrackClient
	logger    *log.Logger

	mu       sync.Mutex
	bindings map[string]binding // sessionID -> peer binding
}

// New creates an Enforcer. wg/nft/conntrack are normally the real
// netlink-backed clients from linux.go; tests pass fakes.
func New(wg wgDevice, nft nftClient, conntrack conntrackClient, logger *log.Logger) *Enforcer {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Enforcer{wg: wg, nft: nft, conntrack: conntrack, logger: logger, bindings: map[string]binding{}}
}

// RegisterPeer records which WireGuard peer and tunnel IP belong to
// sessionID. Something outside revokd (whatever provisions the WireGuard
// peer in the first place — an IdP, an agent, ...) is expected to call
// this when a session's tunnel is set up; this package only reacts to
// revocations for a binding it already knows.
func (e *Enforcer) RegisterPeer(sessionID string, key PeerKey, tunnelIP net.IP) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bindings[sessionID] = binding{key: key, ip: tunnelIP}
}

// Start is a no-op: there is no listener to start.
func (e *Enforcer) Start(_ context.Context) error { return nil }

// Addr is empty: this enforcer has no data-plane address of its own.
func (e *Enforcer) Addr() string { return "" }

// Close is a no-op: this enforcer owns no sockets or listeners.
func (e *Enforcer) Close() {}

// Usage returns cumulative bytes moved per session, read from each bound
// peer's current WireGuard transfer counters.
func (e *Enforcer) Usage() map[string]int64 {
	peers, err := e.wg.Peers()
	if err != nil {
		e.logger.Printf("wgenforcer: list peers: %v", err)
		return nil
	}
	byKey := make(map[PeerKey]peerUsage, len(peers))
	for _, p := range peers {
		byKey[p.Key] = p
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int64, len(e.bindings))
	for sid, b := range e.bindings {
		if p, ok := byKey[b.key]; ok {
			out[sid] = p.ReceiveBytes + p.TransmitBytes
		}
	}
	return out
}

// ActiveFlows reports 1 if sessionID currently has a registered peer
// binding, 0 otherwise. WireGuard has no per-connection concept to count,
// so a live binding (meaning its traffic is still being admitted) is the
// closest analog to a relay enforcer's open-flow count.
func (e *Enforcer) ActiveFlows(sessionID string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.bindings[sessionID]; ok {
		return 1
	}
	return 0
}

// Enforce removes sessionID's WireGuard peer, blocks its tunnel IP in
// nftables, and flushes its conntrack state. All three are attempted even
// if an earlier one fails, since each is an independent layer; any
// failures are joined and returned. It reports 1 if a binding was known
// and acted on, 0 if the session had no known peer.
func (e *Enforcer) Enforce(sessionID string) (int, error) {
	e.mu.Lock()
	b, ok := e.bindings[sessionID]
	delete(e.bindings, sessionID)
	e.mu.Unlock()
	if !ok {
		return 0, nil
	}

	var errs []error
	if err := e.wg.RemovePeer(b.key); err != nil {
		errs = append(errs, fmt.Errorf("remove peer: %w", err))
	}
	if err := e.nft.BlockIP(b.ip); err != nil {
		errs = append(errs, fmt.Errorf("block ip %s: %w", b.ip, err))
	}
	if err := e.conntrack.FlushIP(b.ip); err != nil {
		errs = append(errs, fmt.Errorf("flush conntrack %s: %w", b.ip, err))
	}
	return 1, errors.Join(errs...)
}
