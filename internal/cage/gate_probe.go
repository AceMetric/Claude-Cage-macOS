package cage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/sylvinus/agent-vm/internal/diagnostics"
	"github.com/sylvinus/agent-vm/internal/usererror"
)

//go:embed browser-check.html
var browserCheckPage []byte

// ProbeExitIP sends a fixed request through the configured proxy. It does not
// include user headers, credentials, a report or arbitrary guest data.
func ProbeExitIP(ctx context.Context, cfg Config) (string, error) {
	e, err := NewEgress(cfg)
	if err != nil {
		return "", err
	}
	return probeExitIP(ctx, e)
}

// ExitProbeReason is the fixed vocabulary for host logs and synthetic HTTP
// failures. It excludes upstream bodies, socket addresses and credentials.
type ExitProbeReason string

const (
	ExitProbeCanceled    ExitProbeReason = "canceled"
	ExitProbeTimeout     ExitProbeReason = "timeout"
	ExitProbeEOF         ExitProbeReason = "eof"
	ExitProbeReset       ExitProbeReason = "reset"
	ExitProbeServerError ExitProbeReason = "service_5xx"
	ExitProbeUnavailable ExitProbeReason = "proxy_unavailable"
	ExitProbeCertificate ExitProbeReason = "tls_certificate"
	ExitProbeInvalid     ExitProbeReason = "invalid_response"
	ExitProbeTransient   ExitProbeReason = "temporary_failure"
)

type exitProbeError struct {
	reason ExitProbeReason
	cause  error
}

func (e *exitProbeError) Error() string { return e.cause.Error() }
func (e *exitProbeError) Unwrap() error { return e.cause }

func ExitProbeFailure(err error) ExitProbeReason {
	var failure *exitProbeError
	var timeout net.Error
	var status proxyConnectStatusError
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	switch {
	case errors.As(err, &failure):
		return failure.reason
	case errors.Is(err, context.Canceled):
		return ExitProbeCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return ExitProbeTimeout
	case errors.As(err, &certificate), errors.As(err, &authority), errors.As(err, &hostname), errors.As(err, &invalidCertificate):
		return ExitProbeCertificate
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ExitProbeEOF
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return ExitProbeReset
	case errors.As(err, &status), errors.Is(err, errDiagnosticProxyUnavailable),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return ExitProbeUnavailable
	default:
		return ExitProbeInvalid
	}
}

func (r ExitProbeReason) Transient() bool {
	switch r {
	case ExitProbeTimeout, ExitProbeEOF, ExitProbeReset, ExitProbeServerError, ExitProbeTransient:
		return true
	}
	return false
}

const diagnosticProbeBudget = 14 * time.Second

func probeExitIP(ctx context.Context, e *Egress) (string, error) {
	transport := &http.Transport{Proxy: nil, DialContext: e.DialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("probe redirect refused") }}
	// Give the primary a head start, then give either IPv4-only service a full
	// request window. Even a stalled primary leaves time to write the guest reply.
	return sampleExitIP(ctx, client, 900*time.Millisecond)
}

func sampleExitIP(parent context.Context, client *http.Client, stagger time.Duration) (string, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type sample struct {
		ip  string
		err error
	}
	results := make(chan sample, 2)
	launch := func(id, endpoint string) {
		go func() {
			started := time.Now()
			ip, err := queryExitIP(ctx, client, endpoint)
			if err != nil && ctx.Err() == nil {
				message := fmt.Sprintf("service=%s duration_ms=%d reason=%s", id, time.Since(started).Milliseconds(), ExitProbeFailure(err))
				var status proxyConnectStatusError
				if errors.As(err, &status) {
					message += fmt.Sprintf(" HTTP %d", status)
				}
				diagnostics.Log("warn", "exit-probe", message)
			}
			results <- sample{ip, err}
		}()
	}
	launch("icanhazip", "https://ipv4.icanhazip.com/")
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	fallback := timer.C
	startFallback := func() {
		fallback = nil
		launch("ipify", "https://api.ipify.org/")
	}
	var failures []error
	for len(failures) < 2 {
		select {
		case <-parent.Done():
			return "", parent.Err()
		case <-fallback:
			startFallback()
		case result := <-results:
			if err := parent.Err(); err != nil {
				return "", err
			}
			if result.err == nil {
				return result.ip, nil
			}
			failures = append(failures, result.err)
			if fallback != nil {
				startFallback()
			}
		}
	}
	a, b := ExitProbeFailure(failures[0]), ExitProbeFailure(failures[1])
	reason := a
	// A failed sample pair is transient only if both failures are transient.
	// Prefer an explicit local-path or certificate failure over a service error.
	switch {
	case a == b:
	case a == ExitProbeCertificate || b == ExitProbeCertificate:
		reason = ExitProbeCertificate
	case a == ExitProbeUnavailable || b == ExitProbeUnavailable:
		reason = ExitProbeUnavailable
	case a.Transient() && b.Transient():
		reason = ExitProbeTransient
	default:
		reason = ExitProbeInvalid
	}
	detail := "两路出口检测均未取得有效 IPv4 应答"
	for _, err := range failures {
		var status proxyConnectStatusError
		if errors.As(err, &status) {
			detail += fmt.Sprintf("，代理 CONNECT 返回 HTTP %d", status)
			break
		}
	}
	var cause error
	if reason == ExitProbeTimeout {
		cause = context.DeadlineExceeded
	}
	return "", &exitProbeError{reason, usererror.New("通过所选代理查询出口 IP", detail, "请检查网络与代理，再重新检测。", cause)}
}

func queryExitIP(ctx context.Context, client *http.Client, endpoint string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	resp, err := client.Do(req)
	if err != nil {
		var requestError *url.Error
		// Keep a client deadline wrapper intact; stripping it can turn a
		// timeout into a plain socket-closure error.
		if errors.As(err, &requestError) && !requestError.Timeout() {
			err = requestError.Err
		}
		return "", usererror.Display("通过所选代理查询出口 IP", err, "请检查网络与代理，再重新检测。")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		reason := ExitProbeInvalid
		if resp.StatusCode >= 500 {
			reason = ExitProbeServerError
		}
		return "", &exitProbeError{reason, fmt.Errorf("出口检测服务返回 HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return "", usererror.Wrap("读取出口检测响应", err, "请稍后重新检测。")
	}
	if len(body) > 4096 {
		return "", errors.New("查询出口 IP 失败：检测服务没有返回有效的 IP 记录。请更换可用节点或稍后重新检测；外网保持关闭。")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", errors.New("出口检测结果不是有效公网 IPv4 地址")
	}
	return ip.String(), nil
}

func probeDNS(ctx context.Context, e *Egress) error {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	r, err := e.ExchangeDNS(ctx, q)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess {
		return errors.New("DNS probe did not resolve its fixed target")
	}
	for _, answer := range r.Answer {
		if a, ok := answer.(*dns.A); ok && a.A.IsGlobalUnicast() && !a.A.IsPrivate() {
			return nil
		}
	}
	return errors.New("DNS probe returned no usable answer")
}

func (g *EgressGate) dialDiagnostic(ctx context.Context) (net.Conn, error) {
	_, done, epoch, err := g.operation(ctx, true)
	if err != nil {
		return nil, err
	}
	defer done()
	client, server := net.Pipe()
	tracked, err := g.track(client, epoch)
	if err != nil {
		server.Close()
		return nil, err
	}
	g.mu.Lock()
	if !g.validLocked(epoch) {
		g.mu.Unlock()
		_ = tracked.Close()
		_ = server.Close()
		return nil, ErrGateClosed
	}
	parent, fault := g.epochContext, g.state.Fault
	g.mu.Unlock()
	go g.serveDiagnostic(parent, server, fault)
	return tracked, nil
}

// This synthetic HTTP service terminates guest input locally. It constructs
// fixed upstream probes instead of forwarding a CONNECT target, URL, query,
// body or headers. It is not a proxy to allowlisted shared CDN addresses.
func (g *EgressGate) serveDiagnostic(parent context.Context, conn net.Conn, fault bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	ctx, cancel := context.WithTimeout(parent, diagnosticProbeBudget)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(conn, 8192)))
	if err != nil {
		return
	}
	defer req.Body.Close()
	host := strings.TrimSuffix(strings.ToLower(req.Host), ":80")
	if req.Method != "GET" || host != DiagnosticHost || req.URL.IsAbs() || req.URL.RawQuery != "" || req.ContentLength > 0 || len(req.TransferEncoding) != 0 ||
		(req.URL.Path != "/" && req.URL.Path != "/egress" && req.URL.Path != "/dns" && req.URL.Path != "/browser-check") {
		writeDiagnostic(conn, 400, map[string]string{"error": "fixed_probe_only"})
		return
	}
	if req.URL.Path == "/browser-check" {
		writeDiagnosticResponse(conn, 200, "text/html; charset=utf-8", browserCheckPage)
		return
	}
	if req.URL.Path == "/" {
		writeDiagnostic(conn, 200, map[string]string{"service": "cage-diagnostic"})
		return
	}
	g.mu.Lock()
	if g.probeRequests >= 32 {
		g.mu.Unlock()
		writeDiagnostic(conn, 429, map[string]string{"error": "probe_limit"})
		return
	}
	g.probeRequests++
	g.mu.Unlock()
	e := g.diagnostic
	if fault {
		e = g.failedDiagnostic
	}
	if req.URL.Path == "/dns" {
		err = probeDNS(ctx, e)
		g.mu.Lock()
		g.state.Counters.ProbeDNS++
		if fault && err != nil {
			g.state.Counters.FaultDNS++
		}
		g.mu.Unlock()
		if err != nil {
			writeDiagnostic(conn, 503, map[string]string{"error": "dns_unavailable"})
			return
		}
		writeDiagnostic(conn, 200, map[string]bool{"ok": true})
		return
	}
	ip, err := probeExitIP(ctx, e)
	g.mu.Lock()
	g.state.Counters.ProbeTCP++
	if fault && err != nil {
		g.state.Counters.FaultTCP++
	}
	g.mu.Unlock()
	if err != nil {
		writeDiagnostic(conn, 503, map[string]string{"error": "proxy_unavailable", "reason": string(ExitProbeFailure(err))})
		return
	}
	writeDiagnostic(conn, 200, map[string]string{"ip": ip})
}

func writeDiagnostic(conn net.Conn, status int, value any) {
	body, _ := json.Marshal(value)
	writeDiagnosticResponse(conn, status, "application/json", body)
}

func writeDiagnosticResponse(conn net.Conn, status int, contentType string, body []byte) {
	resp := http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Content-Type": {contentType}, "X-Content-Type-Options": {"nosniff"}, "Referrer-Policy": {"no-referrer"}, "Cache-Control": {"no-store"}, "Access-Control-Allow-Origin": {"*"}, "Connection": {"close"}},
		Body:   io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Close: true}
	_ = resp.Write(conn)
}
