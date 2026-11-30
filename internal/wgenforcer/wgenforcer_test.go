package wgenforcer

import (
	"errors"
	"net"
	"testing"
)

type fakeWG struct {
	peers     []peerUsage
	peersErr  error
	removed   []PeerKey
	removeErr error
}

func (f *fakeWG) Peers() ([]peerUsage, error) { return f.peers, f.peersErr }

func (f *fakeWG) RemovePeer(key PeerKey) error {
	f.removed = append(f.removed, key)
	return f.removeErr
}

type fakeNFT struct {
	blocked []net.IP
	err     error
}

func (f *fakeNFT) BlockIP(ip net.IP) error {
	f.blocked = append(f.blocked, ip)
	return f.err
}

type fakeConntrack struct {
	flushed []net.IP
	err     error
}

func (f *fakeConntrack) FlushIP(ip net.IP) error {
	f.flushed = append(f.flushed, ip)
	return f.err
}

func key(b byte) PeerKey {
	var k PeerKey
	k[0] = b
	return k
}

func TestUsageSumsReceiveAndTransmitForBoundPeers(t *testing.T) {
	wg := &fakeWG{peers: []peerUsage{
		{Key: key(1), ReceiveBytes: 100, TransmitBytes: 50},
	}}
	e := New(wg, &fakeNFT{}, &fakeConntrack{}, nil)
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1"))

	got := e.Usage()
	if got["s1"] != 150 {
		t.Fatalf("Usage()[s1] = %d, want 150", got["s1"])
	}
}

func TestUsageIgnoresBindingsWithNoMatchingPeer(t *testing.T) {
	wg := &fakeWG{peers: []peerUsage{{Key: key(9), ReceiveBytes: 10}}}
	e := New(wg, &fakeNFT{}, &fakeConntrack{}, nil)
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1")) // different key than any live peer

	got := e.Usage()
	if _, ok := got["s1"]; ok {
		t.Fatalf("Usage() reported a session whose peer is not live: %v", got)
	}
}

func TestUsagePropagatesListPeersFailureAsEmpty(t *testing.T) {
	wg := &fakeWG{peersErr: errors.New("netlink down")}
	e := New(wg, &fakeNFT{}, &fakeConntrack{}, nil)
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1"))

	if got := e.Usage(); got != nil {
		t.Fatalf("Usage() = %v, want nil when the backend can't list peers", got)
	}
}

func TestEnforceRemovesPeerBlocksIPAndFlushesConntrack(t *testing.T) {
	wg := &fakeWG{}
	nft := &fakeNFT{}
	ct := &fakeConntrack{}
	e := New(wg, nft, ct, nil)
	ip := net.ParseIP("10.0.0.5")
	e.RegisterPeer("s1", key(7), ip)

	closed, err := e.Enforce("s1")
	if err != nil {
		t.Fatalf("Enforce err = %v", err)
	}
	if closed != 1 {
		t.Fatalf("Enforce closed = %d, want 1", closed)
	}
	if len(wg.removed) != 1 || wg.removed[0] != key(7) {
		t.Fatalf("removed peers = %v, want [key(7)]", wg.removed)
	}
	if len(nft.blocked) != 1 || !nft.blocked[0].Equal(ip) {
		t.Fatalf("blocked ips = %v, want [%v]", nft.blocked, ip)
	}
	if len(ct.flushed) != 1 || !ct.flushed[0].Equal(ip) {
		t.Fatalf("flushed ips = %v, want [%v]", ct.flushed, ip)
	}
}

func TestEnforceUnknownSessionIsNoop(t *testing.T) {
	wg := &fakeWG{}
	nft := &fakeNFT{}
	ct := &fakeConntrack{}
	e := New(wg, nft, ct, nil)

	closed, err := e.Enforce("never-registered")
	if err != nil || closed != 0 {
		t.Fatalf("Enforce = (%d, %v), want (0, nil)", closed, err)
	}
	if len(wg.removed) != 0 || len(nft.blocked) != 0 || len(ct.flushed) != 0 {
		t.Fatal("Enforce acted on an unknown session")
	}
}

func TestEnforceClearsBindingSoRepeatedCallsAreNoop(t *testing.T) {
	e := New(&fakeWG{}, &fakeNFT{}, &fakeConntrack{}, nil)
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1"))

	if closed, _ := e.Enforce("s1"); closed != 1 {
		t.Fatalf("first Enforce closed = %d, want 1", closed)
	}
	if closed, _ := e.Enforce("s1"); closed != 0 {
		t.Fatalf("second Enforce closed = %d, want 0 (binding already cleared)", closed)
	}
}

func TestActiveFlowsReflectsRegisteredBinding(t *testing.T) {
	e := New(&fakeWG{}, &fakeNFT{}, &fakeConntrack{}, nil)
	if got := e.ActiveFlows("s1"); got != 0 {
		t.Fatalf("ActiveFlows before registration = %d, want 0", got)
	}
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1"))
	if got := e.ActiveFlows("s1"); got != 1 {
		t.Fatalf("ActiveFlows after registration = %d, want 1", got)
	}
	_, _ = e.Enforce("s1")
	if got := e.ActiveFlows("s1"); got != 0 {
		t.Fatalf("ActiveFlows after Enforce = %d, want 0 (binding cleared)", got)
	}
}

func TestEnforceStillBlocksAndFlushesWhenPeerRemovalFails(t *testing.T) {
	wg := &fakeWG{removeErr: errors.New("netlink: no such peer")}
	nft := &fakeNFT{}
	ct := &fakeConntrack{}
	e := New(wg, nft, ct, nil)
	e.RegisterPeer("s1", key(1), net.ParseIP("10.0.0.1"))

	closed, err := e.Enforce("s1")
	if err == nil {
		t.Fatal("Enforce should report the peer-removal failure")
	}
	if closed != 1 {
		t.Fatalf("Enforce closed = %d, want 1 (a binding was known and acted on)", closed)
	}
	// nftables and conntrack are independent containment layers: a failed
	// peer removal must not skip them.
	if len(nft.blocked) != 1 {
		t.Fatal("nftables block was skipped after peer removal failed")
	}
	if len(ct.flushed) != 1 {
		t.Fatal("conntrack flush was skipped after peer removal failed")
	}
}
