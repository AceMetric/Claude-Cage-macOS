package cage

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sylvinus/agent-vm/internal/guestprofile"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
)

func fixtureSafetyReport(g *EgressGate) SafetyReport {
	s := g.Status()
	r := SafetyReport{Policy: SafetyPolicyVersion, ID: "fixture-only", RunID: s.RunID, CheckID: s.CheckID, Configuration: s.Configuration, CreatedAt: time.Now()}
	for _, id := range []string{"egress_policy", "proxy_transport", "dns_transport", "guest_settings", "browser_settings", "filesystem_boundary", "management_boundary", "fail_closed", "udp_policy", "ipv6_policy", "exit_consistency"} {
		r.Checks = append(r.Checks, SafetyCheck{ID: id, Title: id, Critical: true, State: CheckPassed, Evidence: "synthetic unit-test evidence", CheckedAt: r.CreatedAt})
	}
	return r
}

func fixtureGate(t *testing.T) *EgressGate {
	t.Helper()
	cfg := DefaultConfig()
	cfg.ProxyURL = "http://127.0.0.1:9"
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close("test complete") })
	return g
}

func fixtureGrant(t *testing.T, g *EgressGate) SafetyReport {
	t.Helper()
	if err := g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	r := fixtureSafetyReport(g)
	if err := g.Grant(r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSafetyReportRequiresCompleteCurrentEvidence(t *testing.T) {
	g := fixtureGate(t)
	if err := g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	valid := fixtureSafetyReport(g)
	for name, change := range map[string]func(*SafetyReport){
		"empty":               func(r *SafetyReport) { r.Checks = nil },
		"dns missing":         func(r *SafetyReport) { r.Checks = append(r.Checks[:2], r.Checks[3:]...) },
		"failed":              func(r *SafetyReport) { r.Checks[0].State = CheckFailed },
		"unknown":             func(r *SafetyReport) { r.Checks[0].State = CheckUnknown },
		"downgraded critical": func(r *SafetyReport) { r.Checks[0].Critical = false },
		"missing evidence":    func(r *SafetyReport) { r.Checks[0].Evidence = "" },
		"duplicate":           func(r *SafetyReport) { r.Checks = append(r.Checks, r.Checks[0]) },
		"old VM":              func(r *SafetyReport) { r.RunID = "old-run" },
		"old country policy":  func(r *SafetyReport) { r.Policy = "cage-safety/2" },
		"other configuration": func(r *SafetyReport) { r.Configuration = "other" },
		"expired":             func(r *SafetyReport) { r.CreatedAt = time.Now().Add(-25 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid
			r.Checks = append([]SafetyCheck(nil), valid.Checks...)
			change(&r)
			if r.Authorizes(valid.RunID, valid.Configuration, time.Now()) == nil {
				t.Fatal("invalid evidence authorized networking")
			}
		})
	}
	valid.Checks = append(valid.Checks, SafetyCheck{ID: "reputation", Critical: false, State: CheckFailed})
	if err := valid.Authorizes(valid.RunID, valid.Configuration, time.Now()); err != nil {
		t.Fatalf("advisory blocked networking: %v", err)
	}
}

func TestGateStartsClosedAndOldReportCannotReopen(t *testing.T) {
	g := fixtureGate(t)
	public := netip.MustParseAddrPort("8.8.8.8:443")
	if g.Allows("tcp", public) {
		t.Fatal("new VM started online")
	}
	if _, err := g.DialContext(context.Background(), "tcp", public.String()); err == nil {
		t.Fatal("direct dial bypassed closed gate")
	}
	r := fixtureGrant(t, g)
	if !g.Allows("tcp", public) {
		t.Fatal("valid report did not enable proxy TCP")
	}
	if g.Allows("udp", public) || g.Allows("tcp", netip.MustParseAddrPort("127.0.0.1:17777")) {
		t.Fatal("grant weakened isolation policy")
	}
	if g.Allows("tcp", netip.MustParseAddrPort("[2606:4700:4700::1111]:443")) {
		t.Fatal("IPv6 bypassed the measured IPv4 policy")
	}
	g.Close("failure")
	if g.Renew(r.ID) == nil || g.Grant(r) == nil {
		t.Fatal("revoked report reopened networking")
	}
	if err := g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	if g.Grant(r) == nil {
		t.Fatal("report from previous check session replayed")
	}
}

func TestRenewCannotOutliveItsReport(t *testing.T) {
	g := fixtureGate(t)
	r := fixtureGrant(t, g)
	expiry := time.Now().Add(time.Second)
	g.mu.Lock()
	g.state.Report.CreatedAt = expiry.Add(-SafetyReportLifetime)
	g.mu.Unlock()
	if err := g.Renew(r.ID); err != nil {
		t.Fatal(err)
	}
	if g.Status().Until.After(expiry) {
		t.Fatal("renewal exceeded report lifetime")
	}
}

func TestGateRevokesEstablishedTunnelAndLease(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "8.8.8.8:443" {
			w.WriteHeader(400)
			return
		}
		conn, reader, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = reader.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = reader.Flush()
		_, _ = io.Copy(conn, reader)
	}))
	defer proxy.Close()
	cfg := DefaultConfig()
	cfg.ProxyURL = proxy.URL
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test complete")
	fixtureGrant(t, g)
	conn, err := g.DialContext(context.Background(), "tcp", "8.8.8.8:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = conn.Write([]byte("ping"))
	var b [4]byte
	if _, err = io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "ping" {
		t.Fatal("proxy tunnel did not transport bytes", err)
	}
	g.mu.Lock()
	g.armLocked(20 * time.Millisecond)
	g.mu.Unlock()
	deadline := time.Now().Add(time.Second)
	for g.Status().Mode != GateClosed && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err = conn.Write([]byte("must not send")); err == nil {
		t.Fatal("expired lease retained established connection")
	}
	if g.Status().Mode != GateClosed {
		t.Fatal("expired gate stayed open")
	}
}

func TestGateCancelsStalledProxyHandshake(t *testing.T) {
	entered := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		close(entered)
		_, _ = io.Copy(io.Discard, conn)
	}))
	defer proxy.Close()
	cfg := DefaultConfig()
	cfg.ProxyURL = proxy.URL
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test complete")
	fixtureGrant(t, g)
	done := make(chan error, 1)
	go func() {
		c, e := g.DialContext(context.Background(), "tcp", "8.8.8.8:443")
		if c != nil {
			c.Close()
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("CONNECT did not reach fixture")
	}
	g.Close("revoke while dialing")
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("revoked dial succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("revoke did not interrupt CONNECT handshake")
	}
}

func TestDiagnosticServiceCannotForwardArbitraryInput(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(502) }))
	defer proxy.Close()
	cfg := DefaultConfig()
	cfg.ProxyURL = proxy.URL
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close("test complete")
	if err = g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{
		"CONNECT attacker.example:443 HTTP/1.1\r\nHost: 198.18.0.254\r\n\r\n",
		"GET /egress?secret=value HTTP/1.1\r\nHost: 198.18.0.254\r\n\r\n",
		"GET /egress HTTP/1.1\r\nHost: attacker.example\r\n\r\n",
	} {
		conn, err := g.DialContext(context.Background(), "tcp", DiagnosticAddress)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(conn, request)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || resp.StatusCode != 400 {
			t.Fatal("unsafe probe input accepted", err)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("untrusted request reached upstream")
	}
	if err = g.SetFault(true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/egress", "/dns"} {
		conn, err := g.DialContext(context.Background(), "tcp", DiagnosticAddress)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: 198.18.0.254\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil || resp.StatusCode != 503 {
			t.Fatal("fault probe did not fail closed", err)
		}
	}
	if requests.Load() != 0 {
		t.Fatal("fault drill contacted upstream")
	}
	if s := g.Status(); s.Counters.FaultTCP != 1 || s.Counters.FaultDNS != 1 {
		t.Fatal("fault path was not exercised")
	}
}

func TestGateControlAuthenticationAndConfigInvalidation(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.ProxyURL = "http://127.0.0.1:9"
	path := filepath.Join(dir, "config.json")
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := StartGateControl(path, dir, g)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client, err := OpenGateClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	bad := *client
	bad.record.Token = strings.Repeat("0", 64)
	if _, err = bad.Status(context.Background()); err == nil {
		t.Fatal("unauthenticated control accepted")
	}
	fixtureGrant(t, g)
	longReason := strings.Repeat("故", 32<<10)
	if state, err := client.Close(context.Background(), longReason); err != nil || state.Mode != GateClosed || state.Reason != strings.Repeat("故", 66) {
		t.Fatalf("close with a long diagnostic: mode=%q reason=%q error=%v", state.Mode, state.Reason, err)
	}
	fixtureGrant(t, g)
	cfg.Timezone = "Europe/London"
	data, _ = json.Marshal(cfg)
	_ = os.WriteFile(path, data, 0600)
	deadline := time.Now().Add(2 * time.Second)
	for g.Status().Mode != GateClosed && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if g.Status().Mode != GateClosed {
		t.Fatal("changed configuration retained network authorization")
	}
}

func TestStatusCommitsExpiryAndClosesIdleConnections(t *testing.T) {
	g, err := NewEgressGate(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	if err := g.Grant(fixtureSafetyReport(g)); err != nil {
		t.Fatal(err)
	}
	before := g.Status()
	local, remote := net.Pipe()
	defer remote.Close()
	if _, err := g.track(local, before.Epoch); err != nil {
		t.Fatal(err)
	}

	// Model a wall clock that has moved past the lease while the monotonic
	// timer has not fired. Status must actually revoke the tracked socket.
	g.mu.Lock()
	g.state.Until = time.Now().Add(-time.Second).Round(0)
	g.mu.Unlock()
	closed := g.Status()
	if closed.Mode != GateClosed || closed.Reason != GateReasonExpired || closed.Epoch != before.Epoch+1 ||
		closed.Connections != 0 || g.Status().Epoch != closed.Epoch {
		t.Fatalf("lease expiry was not applied exactly once: %+v", closed)
	}
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expired lease left an idle socket alive: %v", err)
	}
}

func TestObservedGateCannotOverwriteNewerAuthorization(t *testing.T) {
	dir := t.TempDir()
	p, err := managedproxy.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Import("qa", "", []byte(`proxies: [{name: qa, type: socks5, server: 127.0.0.1, port: 1}]`), "qa", 0, ""); err != nil {
		t.Fatal(err)
	}
	p.Selected, p.Revision = p.Sources[0].Nodes[0].ID, "fixture"
	if err := p.Save(dir); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.ProxyURL, cfg.ProxyRevision = p.Endpoint(), p.Revision
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(configPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	stop, err := StartGateControl(configPath, dir, g)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client, err := OpenGateClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	if err = g.Grant(fixtureSafetyReport(g)); err != nil {
		t.Fatal(err)
	}
	before := g.Status()
	// Ensure renewal has a distinct wall deadline even on coarse clocks.
	for !time.Now().Add(GateLease).After(before.Until) {
		time.Sleep(time.Millisecond)
	}
	newer, err := client.RenewObserved(t.Context(), before)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.CloseObserved(t.Context(), before, "late probe"); !errors.Is(err, ErrGateChanged) {
		t.Fatal(err)
	}
	if !g.Status().Until.Equal(newer.Until) || g.Status().Mode != GateOpen {
		t.Fatal("late probe revoked a newer lease")
	}
	g.Close("manual pause")
	if _, err = client.RenewObserved(t.Context(), newer); !errors.Is(err, ErrGateChanged) {
		t.Fatal(err)
	}
	if g.Status().Reason != "manual pause" {
		t.Fatal("late renewal changed manual pause")
	}

	paused := g.Status()
	g.Close("guest restarted")
	restarted := g.Status()
	if _, err = client.BeginCheckObserved(t.Context(), paused); !errors.Is(err, ErrGateChanged) || g.Status().Epoch != restarted.Epoch {
		t.Fatalf("a delayed recovery replaced the newer closure: %v", err)
	}
	oldCheck, err := client.BeginCheckObserved(t.Context(), restarted)
	if err != nil {
		t.Fatal(err)
	}
	newCheck, err := client.BeginCheck(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.SetCheckFault(t.Context(), oldCheck, true); !errors.Is(err, ErrGateChanged) {
		t.Fatalf("superseded check injected a fault: %v", err)
	}
	if _, err = client.CloseCheck(t.Context(), oldCheck, "late check cleanup"); !errors.Is(err, ErrGateChanged) {
		t.Fatalf("superseded check closed its replacement: %v", err)
	}
	faulted, err := client.SetCheckFault(t.Context(), newCheck, true)
	if err != nil || !faulted.Fault || faulted.Epoch <= newCheck.Epoch || faulted.CheckID != newCheck.CheckID {
		t.Fatalf("current check could not enter its fault phase: %v", err)
	}
	// The caller can lose the fault reply. Cleanup still owns the same
	// check even though the epoch has advanced.
	closed, err := client.CloseCheck(t.Context(), newCheck, "current check failed")
	if err != nil || closed.Mode != GateClosed || closed.Fault || closed.Reason != "current check failed" {
		t.Fatalf("current check could not clear its fault and close: %v", err)
	}
	if err := g.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	if err := g.Grant(fixtureSafetyReport(g)); err != nil {
		t.Fatal(err)
	}
	if _, err = client.CloseCheck(t.Context(), newCheck, "late check cleanup"); !errors.Is(err, ErrGateChanged) || g.Status().Mode != GateOpen {
		t.Fatalf("late check cleanup affected an open replacement lease: %v", err)
	}
}

func TestSyncProxyRevisionComparesGuestProfileValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ProxyRevision = "before"
	cfg.GuestProfile = &guestprofile.Profile{Version: 1}
	g, err := NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	next := cfg
	next.ProxyRevision = "after"
	copy := *cfg.GuestProfile
	next.GuestProfile = &copy
	if err = g.SyncProxyRevision(next); err != nil {
		t.Fatal(err)
	}
	synced := g.Status()
	if err = g.SyncProxyRevision(next); err != nil || g.Status().Epoch != synced.Epoch {
		t.Fatalf("idempotent sync advanced epoch: %v", err)
	}
	changed := *next.GuestProfile
	changed.DisplayWidth = 1920
	next.GuestProfile = &changed
	next.ProxyRevision = "rejected"
	if err = g.SyncProxyRevision(next); err == nil || g.Status().Configuration != synced.Configuration {
		t.Fatal("new guest startup settings changed the running configuration")
	}
}
