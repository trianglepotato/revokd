package controlplane

import (
	"context"
	"net"
	"time"

	"github.com/trianglepotato/revokd/internal/control"
	"github.com/trianglepotato/revokd/internal/policy"
	"github.com/trianglepotato/revokd/kit/envelope"
)

// Follow connects to a primary's control address as a standby replica and
// mirrors every Sync/Event it sends into this plane's own policy.Store,
// without ever acting on Usage or issuing a revoke itself. It reconnects
// with a short backoff until ctx is cancelled or this plane is promoted
// (Promote closes the active connection, which unblocks the Recv loop below
// and lets this method return).
func (p *Plane) Follow(ctx context.Context, primaryAddr, replicaID string) {
	for p.Role() == RoleStandby {
		if err := p.followOnce(ctx, primaryAddr, replicaID); err != nil {
			p.cfg.Logger.Printf("replica follow %s: %v", primaryAddr, err)
		}
		if p.Role() != RoleStandby {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (p *Plane) followOnce(ctx context.Context, addr, replicaID string) error {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	cc := envelope.NewConn(c, p.cfg.Key)
	if err := cc.Send(control.TypeHello, control.Hello{GatewayID: replicaID, Role: "replica"}); err != nil {
		_ = cc.Close()
		return err
	}
	p.followConn.Store(cc)
	defer func() {
		p.followConn.CompareAndSwap(cc, nil)
		_ = cc.Close()
	}()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = cc.Close()
		case <-stop:
		}
	}()

	for {
		env, err := cc.Recv()
		if err != nil {
			return err
		}
		switch env.Type {
		case control.TypeSync:
			var sy control.Sync
			if envelope.Decode(env, &sy) == nil {
				snap := make(map[string]policy.SessionState, len(sy.Sessions))
				for sid, st := range sy.Sessions {
					snap[sid] = policy.SessionState{Epoch: st.Epoch, Revoked: st.Revoked}
				}
				p.store.ApplySnapshot(snap)
			}
		case control.TypeEvent:
			var ev control.Event
			if envelope.Decode(env, &ev) == nil {
				p.store.Apply(ev, time.Now())
			}
		}
	}
}
