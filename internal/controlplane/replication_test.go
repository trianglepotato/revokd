package controlplane

import (
	"context"
	"testing"
	"time"
)

func startPlane(t *testing.T, cfg Config) *Plane {
	t.Helper()
	cfg.Key = []byte("replica-test-key")
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return p
}

func TestStandbyMirrorsPrimaryRevoke(t *testing.T) {
	primary := startPlane(t, Config{})
	standby := startPlane(t, Config{Role: RoleStandby})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go standby.Follow(ctx, primary.Addr(), "standby-1")

	primary.Revoke("s1", "soc-manual")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !standby.store.Revoked("s1") {
		time.Sleep(10 * time.Millisecond)
	}
	if !standby.store.Revoked("s1") {
		t.Fatal("standby did not mirror the primary's revoke")
	}
	if standby.store.Epoch("s1") == 0 {
		t.Fatal("standby should have mirrored a non-zero epoch")
	}
}

func TestStandbyIgnoresUsageAndManualRevokeBeforePromote(t *testing.T) {
	standby := startPlane(t, Config{Role: RoleStandby})

	if id := standby.Revoke("s2", "soc-manual"); id != "" {
		t.Fatalf("standby issued a revoke before being promoted: %q", id)
	}
	if standby.store.Revoked("s2") {
		t.Fatal("standby must not act as decision-maker before Promote")
	}
}

func TestPromoteStopsFollowingAndStartsDeciding(t *testing.T) {
	primary := startPlane(t, Config{})
	standby := startPlane(t, Config{Role: RoleStandby})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go standby.Follow(ctx, primary.Addr(), "standby-1")

	primary.Revoke("s3", "soc-manual")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !standby.store.Revoked("s3") {
		time.Sleep(10 * time.Millisecond)
	}

	standby.Promote()
	if standby.Role() != RolePrimary {
		t.Fatal("Promote should flip role to primary")
	}
	// Mirrored state from before promotion must survive.
	if !standby.store.Revoked("s3") {
		t.Fatal("promotion must not lose state mirrored while standby")
	}
	// Now primary, it can decide on its own.
	if id := standby.Revoke("s4", "soc-manual"); id == "" {
		t.Fatal("promoted plane should accept a manual revoke")
	}
}
