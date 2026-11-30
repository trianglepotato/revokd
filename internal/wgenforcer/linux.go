//go:build linux

// This file wires the thin wgDevice/nftClient/conntrackClient interfaces
// from types.go to the real WireGuard control socket (wgctrl), nftables
// (google/nftables), and conntrack (florianl/go-conntrack) — all three are
// Linux kernel features, which is why this file is Linux-only. It has not
// been run against a real WireGuard interface; see
// docs/linux-verification.md for the manual checklist to do that.
package wgenforcer

import (
	"errors"
	"fmt"
	"log"
	"net"

	"github.com/florianl/go-conntrack"
	"github.com/google/nftables"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// mustV4 rejects anything that isn't an IPv4 address. Both BlockIP and
// FlushIP only support IPv4 tunnel addresses today.
func mustV4(ip net.IP) (net.IP, error) {
	v4 := ip.To4()
	if v4 == nil {
		return nil, fmt.Errorf("wgenforcer: only IPv4 tunnel addresses are supported, got %s", ip)
	}
	return v4, nil
}

// LinuxConfig configures the real Linux-backed Enforcer.
type LinuxConfig struct {
	// Iface is the WireGuard interface name (e.g. "wg0").
	Iface string
	// NFTTable/NFTSet name a pre-existing nftables set (inet family) that
	// a rule in the operator's own ruleset already matches against to
	// drop traffic — this package only adds/removes IP elements in it, it
	// does not create the table, chain, or rule. See
	// docs/linux-verification.md for the ruleset this expects.
	NFTTable string
	NFTSet   string
	Logger   *log.Logger
}

// NewLinux creates an Enforcer backed by a real WireGuard device, an
// existing nftables set, and conntrack.
func NewLinux(cfg LinuxConfig) (*Enforcer, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wgenforcer: open wgctrl: %w", err)
	}
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("wgenforcer: open nftables: %w", err)
	}
	ct, err := conntrack.Open(&conntrack.Config{})
	if err != nil {
		return nil, fmt.Errorf("wgenforcer: open conntrack: %w", err)
	}
	return New(
		&linuxWG{client: wg, iface: cfg.Iface},
		&linuxNFT{conn: nft, table: &nftables.Table{Name: cfg.NFTTable, Family: nftables.TableFamilyINet}, setName: cfg.NFTSet},
		&linuxConntrack{nfct: ct},
		cfg.Logger,
	), nil
}

// linuxWG adapts *wgctrl.Client to wgDevice for one interface.
type linuxWG struct {
	client *wgctrl.Client
	iface  string
}

func (w *linuxWG) Peers() ([]peerUsage, error) {
	dev, err := w.client.Device(w.iface)
	if err != nil {
		return nil, fmt.Errorf("device %s: %w", w.iface, err)
	}
	out := make([]peerUsage, len(dev.Peers))
	for i, p := range dev.Peers {
		out[i] = peerUsage{
			Key:           PeerKey(p.PublicKey),
			ReceiveBytes:  p.ReceiveBytes,
			TransmitBytes: p.TransmitBytes,
		}
	}
	return out, nil
}

func (w *linuxWG) RemovePeer(key PeerKey) error {
	return w.client.ConfigureDevice(w.iface, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{{PublicKey: wgtypes.Key(key), Remove: true}},
	})
}

// linuxNFT adapts *nftables.Conn to nftClient against one pre-existing set.
type linuxNFT struct {
	conn    *nftables.Conn
	table   *nftables.Table
	setName string
}

func (n *linuxNFT) BlockIP(ip net.IP) error {
	v4, err := mustV4(ip)
	if err != nil {
		return err
	}
	set, err := n.conn.GetSetByName(n.table, n.setName)
	if err != nil {
		return fmt.Errorf("get set %s/%s: %w", n.table.Name, n.setName, err)
	}
	if err := n.conn.SetAddElements(set, []nftables.SetElement{{Key: []byte(v4)}}); err != nil {
		return fmt.Errorf("add element %s to %s: %w", ip, n.setName, err)
	}
	return n.conn.Flush()
}

// linuxConntrack adapts *conntrack.Nfct to conntrackClient.
type linuxConntrack struct {
	nfct *conntrack.Nfct
}

// FlushIP deletes every IPv4 conntrack entry where ip appears as either
// the source or destination of the original direction, so packets on an
// already-open flow through that IP stop being forwarded even though they
// would otherwise still match an existing entry.
func (c *linuxConntrack) FlushIP(ip net.IP) error {
	addr, err := mustV4(ip)
	if err != nil {
		return err
	}
	var errs []error
	if err := c.nfct.Delete(conntrack.Conntrack, conntrack.IPv4, conntrack.Con{
		Origin: &conntrack.IPTuple{Src: &addr},
	}); err != nil {
		errs = append(errs, fmt.Errorf("delete by src: %w", err))
	}
	if err := c.nfct.Delete(conntrack.Conntrack, conntrack.IPv4, conntrack.Con{
		Origin: &conntrack.IPTuple{Dst: &addr},
	}); err != nil {
		errs = append(errs, fmt.Errorf("delete by dst: %w", err))
	}
	// Either direction may legitimately have nothing to delete (the
	// tunnel IP might only ever appear as src, or only as dst, in
	// existing conntrack entries) — only report a failure if neither
	// delete found anything to act on.
	if len(errs) == 2 {
		return errors.Join(errs...)
	}
	return nil
}
