package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/trianglepotato/revokd/internal/client"
	"github.com/trianglepotato/revokd/internal/control"
	"github.com/trianglepotato/revokd/internal/controlplane"
	"github.com/trianglepotato/revokd/internal/gateway"
	"github.com/trianglepotato/revokd/internal/upstream"
	"github.com/trianglepotato/revokd/kit/idgen"
)

// haTrialResult is one failover trial: a primary dies with one session
// already revoked, the standby is promoted, and a gateway must reconnect
// to it while keeping that session denied.
type haTrialResult struct {
	ReconnectMs     float64 `json:"reconnect_ms"`
	ConsistencyHeld bool    `json:"consistency_held"`
}

type haSummary struct {
	Config struct {
		Measured    string `json:"measured_at"`
		Environment string `json:"environment"`
		Trials      int    `json:"trials"`
		LeaseTTL    string `json:"lease_ttl"`
		ReportEvery string `json:"report_every"`
	} `json:"config"`
	ReconnectMs     stats           `json:"primary_down_to_reconnect_ms"`
	ConsistencyHeld string          `json:"consistency_held"`
	Trials          []haTrialResult `json:"trials"`
}

// runHA measures how long a gateway takes to fail over from a dead primary
// control plane to an already-mirroring standby, and whether a session
// revoked before the primary died is still denied afterwards.
func runHA(trials int, leaseTTL, reportEvery time.Duration, out string) error {
	var s haSummary
	s.Config.Trials = trials
	s.Config.LeaseTTL, s.Config.ReportEvery = leaseTTL.String(), reportEvery.String()
	s.Config.Measured = time.Now().Format(time.RFC3339)
	s.Config.Environment = "single host, loopback TCP, Go " + goVersion()

	var reconnect []float64
	held := 0
	for i := 0; i < trials; i++ {
		r, err := haTrial(i, leaseTTL, reportEvery)
		if err != nil {
			return err
		}
		if r.ConsistencyHeld {
			held++
		}
		reconnect = append(reconnect, r.ReconnectMs)
		s.Trials = append(s.Trials, r)
	}
	s.ReconnectMs = pct(reconnect)
	s.ConsistencyHeld = fmt.Sprintf("%d/%d", held, trials)

	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		return err
	}

	fmt.Printf("ha trials=%d  lease=%s  report=%s\n", trials, leaseTTL, reportEvery)
	fmt.Printf("%-34s %8s %8s %8s\n", "metric", "p50", "p95", "max")
	fmt.Printf("%-34s %8.2f %8.2f %8.2f\n", "primary down -> reconnect (ms)", s.ReconnectMs.P50, s.ReconnectMs.P95, s.ReconnectMs.Max)
	fmt.Printf("post-failover consistency held: %s\n", s.ConsistencyHeld)
	fmt.Printf("wrote %s\n", out)
	return nil
}

// haTrial runs one primary-dies-standby-takes-over cycle in its own
// isolated set of planes/gateways so trials cannot interfere with each
// other.
func haTrial(i int, leaseTTL, reportEvery time.Duration) (haTrialResult, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctlKey, tokenKey := []byte(idgen.New()), []byte(idgen.New())

	up, err := upstream.Start("127.0.0.1:0")
	if err != nil {
		return haTrialResult{}, err
	}
	defer up.Close()

	mkPlane := func(role controlplane.Role) (*controlplane.Plane, error) {
		p, err := controlplane.New(controlplane.Config{
			Listen: "127.0.0.1:0", Key: ctlKey, Role: role,
			HeartbeatEvery: 50 * time.Millisecond,
		})
		if err != nil {
			return nil, err
		}
		if err := p.Start(ctx); err != nil {
			return nil, err
		}
		return p, nil
	}
	primary, err := mkPlane(controlplane.RolePrimary)
	if err != nil {
		return haTrialResult{}, err
	}
	standby, err := mkPlane(controlplane.RoleStandby)
	if err != nil {
		return haTrialResult{}, err
	}
	go standby.Follow(ctx, primary.Addr(), fmt.Sprintf("standby-%02d", i))

	gw := gateway.New(gateway.Config{
		ID: "gw-a", Listen: "127.0.0.1:0", Upstream: up.Addr(),
		ControlAddrs: []string{primary.Addr(), standby.Addr()},
		Key:          ctlKey, TokenKey: tokenKey, LeaseTTL: leaseTTL, ReportEvery: reportEvery,
	})
	if err := gw.Start(ctx); err != nil {
		return haTrialResult{}, err
	}
	if !primary.WaitGateways(1, 2*time.Second) {
		return haTrialResult{}, errors.New("gateway did not register with primary")
	}
	time.Sleep(100 * time.Millisecond)

	guard := fmt.Sprintf("ha-guard-%02d", i)
	primary.Revoke(guard, "soc-manual")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !standby.Revoked(guard) {
		time.Sleep(5 * time.Millisecond)
	}
	if !standby.Revoked(guard) {
		return haTrialResult{}, fmt.Errorf("trial %d: standby never mirrored guard revoke", i)
	}

	start := time.Now()
	primary.Close()
	standby.Promote()

	fresh := fmt.Sprintf("ha-new-%02d", i)
	var reconnectMs float64
	deadline = time.Now().Add(3 * time.Second)
	for {
		c, _, derr := client.Dial(gw.Addr(), fresh, control.SessionToken(tokenKey, fresh), 1024)
		if derr == nil {
			_ = c.Close()
			reconnectMs = ms(time.Since(start))
			break
		}
		if time.Now().After(deadline) {
			return haTrialResult{}, fmt.Errorf("trial %d: gateway never reconnected to standby: %v", i, derr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	_, _, derr := client.Dial(gw.Addr(), guard, control.SessionToken(tokenKey, guard), 1024)
	var de *client.DeniedError
	consistencyHeld := errors.As(derr, &de) && de.Reason == "revoked"

	return haTrialResult{ReconnectMs: reconnectMs, ConsistencyHeld: consistencyHeld}, nil
}
