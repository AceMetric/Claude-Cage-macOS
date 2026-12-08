package workbench

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sylvinus/agent-vm/internal/cage"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
)

func interfaceMonitorServer(t *testing.T) (*Server, *cage.EgressGate) {
	t.Helper()
	s := testServer(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	cfg, _ := loadConfig(s.configPath)
	p, _ := managedproxy.Load(s.profile)
	p.Port = listener.Addr().(*net.TCPAddr).Port
	if err = p.Save(s.profile); err != nil {
		t.Fatal(err)
	}
	cfg.ProxyURL = p.Endpoint()
	if err := writePrivate(s.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := os.MkdirAll(filepath.Join(s.profile, "proxy"), 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("interface-name: en0\nmixed-port: " + strconv.Itoa(port) + "\n")
	if err := os.WriteFile(filepath.Join(s.profile, "proxy", "config.yaml"), data, 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.profile, "state", "lima", cage.InstanceName(s.profile, s.environmentDir()))
	if err := writePrivate(filepath.Join(dir, "cage-running.json"), map[string]int{"pid": os.Getpid()}); err != nil {
		t.Fatal(err)
	}
	gate, err := cage.NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := cage.StartGateControl(s.configPath, dir, gate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	if err := gate.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	return s, gate
}

func TestInterfaceRecoveryRevokesGateAndPreservesManualPause(t *testing.T) {
	previous := physicalProxyInterface
	t.Cleanup(func() { physicalProxyInterface = previous })
	for _, tc := range []struct {
		name, next   string
		paused, lost bool
	}{
		{"Wi-Fi to Ethernet", "en7", false, false},
		{"Ethernet while paused", "en7", true, false},
		{"same interface after outage", "en0", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, gate := interfaceMonitorServer(t)
			s.networkPaused, s.proxyNetworkLost = tc.paused, tc.lost
			physicalProxyInterface = func(context.Context) (string, error) { return tc.next, nil }
			// Keep the recovery queued: assert the synchronous revocation before
			// any core can restart, then cancel through the normal stop path.
			s.op.Lock()
			s.monitorProxyInterface()
			s.mu.Lock()
			queued, paused := s.jobs.snapshot().Kind == "proxy-network" && s.jobs.snapshot().Running, s.networkPaused
			s.mu.Unlock()
			closed := gate.Status().Mode == cage.GateClosed
			finished := make(chan struct{})
			s.launch(httptest.NewRecorder(), "stop", func() error { close(finished); return nil })
			s.op.Unlock()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("stop could not cancel network recovery")
			}
			s.op.Lock()
			s.op.Unlock()
			if !queued || !closed || paused != tc.paused {
				t.Fatalf("queued=%v closed=%v paused=%v; wanted pause=%v", queued, closed, paused, tc.paused)
			}
		})
	}
}

func TestMissingPhysicalInterfaceClosesGateWithoutUnboundFallback(t *testing.T) {
	s, gate := interfaceMonitorServer(t)
	previous := physicalProxyInterface
	t.Cleanup(func() { physicalProxyInterface = previous })
	physicalProxyInterface = func(context.Context) (string, error) { return "", errors.New("physical network unavailable") }
	s.monitorProxyInterface()
	if gate.Status().Mode != cage.GateClosed || s.networkPaused || !s.proxyNetworkLost || s.jobs.snapshot().Running || s.currentNetworkErrorLocked() == "" {
		t.Fatal("missing uplink did not preserve offline recovery state")
	}
	data, _ := os.ReadFile(filepath.Join(s.profile, "proxy", "config.yaml"))
	if !strings.Contains(string(data), "interface-name: en0") {
		t.Fatal("missing uplink removed the existing binding")
	}
}

func TestMacOSProxyRecoveryCommitsSameEndpointOnlyAfterCoreReady(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run("core_failure_"+strconv.FormatBool(fails), func(t *testing.T) {
			s := testServer(t)
			cfg, err := loadConfig(s.configPath)
			if err != nil {
				t.Fatal(err)
			}
			before, err := managedproxy.Applied(s.profile, cfg.ProxyURL, cfg.ProxyRevision)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(s.instanceDir(), 0700); err != nil {
				t.Fatal(err)
			}
			gate, err := cage.NewEgressGate(cfg)
			if err != nil {
				t.Fatal(err)
			}
			stop, err := cage.StartGateControl(s.configPath, s.instanceDir(), gate)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			gate.Close(cage.GateReasonUplink)
			expected := gate.Status()
			oldStart := startProxyCore
			defer func() { startProxyCore = oldStart }()
			startProxyCore = func(_ context.Context, _ string, observed managedproxy.Store) error {
				if observed.Endpoint() != before.Endpoint() || observed.Selected != before.Selected ||
					observed.Revision != before.Revision || gate.Status().Mode != cage.GateClosed {
					t.Fatal("rebind changed the selected route or granted early")
				}
				if fails {
					return errors.New("synthetic core readiness failure")
				}
				return nil
			}
			err = s.runMacOSProxyRecovery(cfg, expected, true)
			if (err != nil) != fails {
				t.Fatal(err)
			}
			after, err := loadConfig(s.configPath)
			if err != nil {
				t.Fatal(err)
			}
			store, err := managedproxy.Applied(s.profile, after.ProxyURL, after.ProxyRevision)
			if err != nil {
				t.Fatal(err)
			}
			state := gate.Status()
			if after.ProxyURL != cfg.ProxyURL || after.ExitPolicy != cfg.ExitPolicy || store.Selected != before.Selected ||
				state.Configuration != after.Fingerprint() || state.Mode != cage.GateClosed {
				t.Fatal("rebind changed the endpoint or left an inconsistent gate")
			}
			if fails {
				if after.ProxyRevision != cfg.ProxyRevision || s.recovery.RunID != "" || s.proxyRebindNext.Before(time.Now()) {
					t.Fatal("failed core start advanced the revision or skipped backoff")
				}
			} else if after.ProxyRevision == cfg.ProxyRevision || s.recovery.RunID != state.RunID || s.recovery.Epoch != state.Epoch {
				t.Fatal("ready core did not schedule exactly one fresh check")
			}
		})
	}
}

func TestMetadataRefreshKeepsAppliedRouteRevision(t *testing.T) {
	s := testServer(t)
	current, err := managedproxy.Load(s.profile)
	if err != nil {
		t.Fatal(err)
	}
	next := current
	next.Sources = append([]managedproxy.Source(nil), current.Sources...)
	const fixture = `proxies: [{name: qa, type: socks5, server: 127.0.0.1, port: 1}]`
	if err := next.Import("test", "", []byte(fixture), current.Sources[0].ID, 8, "new usage"); err != nil {
		t.Fatal(err)
	}
	if !sameAppliedProxyRoute(current, next) {
		t.Fatal("metadata-only import appeared to change the live route")
	}
	next.Sources[0].Nodes[0].Config["port"] = 2
	if sameAppliedProxyRoute(current, next) {
		t.Fatal("route comparison ignored a changed node port")
	}
}

func TestMacOSUplinkLossCancelsInFlightSafetyRound(t *testing.T) {
	s := newMacWorkspaceGuest(t).s
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := cage.NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := cage.StartGateControl(s.configPath, s.instanceDir(), gate)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	t.Cleanup(s.closeBackground)
	if err = gate.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	grantTestGate(t, gate)
	before := gate.Status()
	s.safety.VerifiedAt = time.Now().Add(-time.Minute)

	started, cancelled := make(chan struct{}), make(chan struct{})
	s.startNetworkSafetyObservation(func(ctx context.Context, _ cage.Config) (string, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return "", ctx.Err()
	})
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("safety round did not begin")
	}
	s.startNetworkSafetyObservation(func(context.Context, cage.Config) (string, error) {
		t.Error("a second safety round started")
		return "", errors.New("overlapping safety round")
	})

	original := physicalProxyInterface
	t.Cleanup(func() { physicalProxyInterface = original })
	physicalProxyInterface = func(ctx context.Context) (string, error) {
		// Renew as the route sample returns, without changing the transport
		// epoch. A later renewal must not shield a confirmed offline route.
		for !time.Now().Add(cage.GateLease).After(before.Until) {
			time.Sleep(time.Millisecond)
		}
		if err := gate.Renew(before.Report.ID); err != nil {
			t.Fatal(err)
		}
		return "", managedproxy.ErrNoPhysicalInterface
	}
	if s.observeMacOSProxy() {
		t.Fatal("confirmed uplink loss was treated as healthy")
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("uplink loss did not cancel the existing safety round")
	}
	after := gate.Status()
	if after.Mode != cage.GateClosed || after.Reason != cage.GateReasonUplink || after.Epoch != before.Epoch+1 {
		t.Fatalf("same-epoch renewal prevented transport revocation: %+v", after)
	}
}
