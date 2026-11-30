// Package wgenforcer is a gateway.Enforcer backed by a real WireGuard
// tunnel instead of revokd's TCP relay: revoking a session removes its
// WireGuard peer (wgctrl), drops its tunnel IP in nftables, and flushes its
// conntrack state, instead of closing sockets revokd itself owns.
//
// This file (and wgenforcer.go) has no build tag and depends only on types
// defined here, not on any real netlink/wgctrl/nftables library, so the
// session-to-peer binding and revoke decision logic is unit-testable on
// any OS. linux.go wires the thin interfaces below to the real libraries
// and only compiles on Linux, since WireGuard peer control, nftables, and
// conntrack are all Linux kernel features.
package wgenforcer

import "net"

// PeerKey is a WireGuard public key (32 raw bytes), defined locally so
// this package does not need to import wgctrl outside of linux.go.
type PeerKey [32]byte

// peerUsage is one peer's observed WireGuard transfer counters, however
// the backend obtained them.
type peerUsage struct {
	Key           PeerKey
	ReceiveBytes  int64
	TransmitBytes int64
}

// wgDevice is the subset of a real WireGuard control client this package
// needs: list peers with their current byte counters, and remove a peer.
type wgDevice interface {
	Peers() ([]peerUsage, error)
	RemovePeer(key PeerKey) error
}

// nftClient blocks a tunnel IP from reaching the protected network.
type nftClient interface {
	BlockIP(ip net.IP) error
}

// conntrackClient flushes existing kernel connection-tracking state for an
// IP, so packets on an already-open flow through that IP stop being
// forwarded even though they would otherwise still match an existing
// conntrack entry.
type conntrackClient interface {
	FlushIP(ip net.IP) error
}

// binding is what Enforcer knows about one session: which WireGuard peer
// it is, and which tunnel IP to block/flush on revoke.
type binding struct {
	key PeerKey
	ip  net.IP
}
