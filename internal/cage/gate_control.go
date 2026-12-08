package cage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sylvinus/agent-vm/internal/host"
)

const gateRecordName = "cage-gate.json"

type gateRecord struct {
	Socket string `json:"socket"`
	Token  string `json:"token"`
	RunID  string `json:"run_id"`
}

type gateCommand struct {
	Action      string           `json:"action"`
	Fault       bool             `json:"fault,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	Report      *SafetyReport    `json:"report,omitempty"`
	Observation *gateObservation `json:"observation,omitempty"`
	ReportID    string           `json:"report_id,omitempty"`
	CheckID     string           `json:"check_id,omitempty"`
}

// StartGateControl publishes an authenticated Unix endpoint in host-private
// storage. It creates no TCP listener or guest-visible control credential.
func StartGateControl(configPath, instanceDir string, gate *EgressGate) (func(), error) {
	dir, err := os.MkdirTemp(gateTempDir(), "cage-gate-")
	if err != nil {
		return nil, err
	}
	if err = host.EnsurePrivateDir(dir); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	socket := filepath.Join(dir, "control.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if err = host.ProtectFile(socket); err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	record := gateRecord{Socket: socket, Token: hex.EncodeToString(token[:]), RunID: gate.Status().RunID}
	data, _ := json.Marshal(record)
	temporary, err := os.CreateTemp(instanceDir, ".gate-*")
	if err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	defer os.Remove(temporary.Name())
	if err = host.ProtectFile(temporary.Name()); err != nil {
		temporary.Close()
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	_, err = temporary.Write(data)
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary.Name(), filepath.Join(instanceDir, gateRecordName))
	}
	if err != nil {
		listener.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	server := &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	// Read config and commit a revision under the same lock as the poller.
	// Otherwise a poll started before a sync can revoke the new generation.
	var configMu sync.Mutex
	loadManaged := func() (Config, error) {
		cfg, err := Load(configPath)
		if err == nil {
			err = cfg.RequireManagedProxy(filepath.Dir(configPath))
		}
		return cfg, err
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Host != "cage" || r.Header.Get("Origin") != "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+record.Token)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var operationError error
		if r.Method == "POST" && r.URL.Path == "/control" {
			var command gateCommand
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&command) != nil {
				w.WriteHeader(400)
				return
			}
			if len(command.Reason) > 200 {
				if command.Action != "close" {
					w.WriteHeader(400)
					return
				}
				// A detailed failure message must not prevent fail-closed cleanup.
				// Keep the wire/storage limit without splitting a UTF-8 character.
				command.Reason = gateCloseReason(command.Reason)
			}
			configMu.Lock()
			defer configMu.Unlock()
			var cfg Config
			switch command.Action {
			case "check", "grant", "renew", "proxy-revision":
				var err error
				cfg, err = loadManaged()
				if command.Action == "check" && command.Observation != nil && (err != nil || !gate.matchesConfig(cfg)) {
					// The poller owns config revocation. A stale automatic
					// check must not rewrite the current closure on error.
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				if err != nil {
					gate.Close("代理节点未应用，外网保持关闭")
					w.WriteHeader(409)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
					return
				}
				if command.Action != "proxy-revision" && !gate.matchesConfig(cfg) {
					gate.Close("配置已变更或无法读取，请应用设置并重新检测")
					w.WriteHeader(409)
					return
				}
			}
			switch command.Action {
			case "proxy-revision":
				operationError = gate.syncProxyRevision(cfg, func() error { return cfg.RecordRunningAt(instanceDir) })
			case "check":
				operationError = gate.beginCheck(r.Context(), command.Observation)
			case "fault":
				operationError = gate.setFault(r.Context(), command.CheckID, command.Fault)
			case "grant":
				if command.Report == nil {
					operationError = errors.New("检测报告缺失")
				} else {
					operationError = gate.Grant(*command.Report)
				}
			case "renew":
				if command.Observation != nil {
					operationError = gate.updateObserved(r.Context(), *command.Observation, command.ReportID, "")
				} else {
					operationError = gate.Renew(command.ReportID)
				}
			case "close":
				if command.CheckID != "" {
					operationError = gate.closeCheck(r.Context(), command.CheckID, command.Reason)
				} else if command.Observation != nil {
					if command.Reason == "" {
						w.WriteHeader(400)
						return
					}
					operationError = gate.updateObserved(r.Context(), *command.Observation, "", command.Reason)
				} else {
					gate.Close(command.Reason)
				}
			default:
				w.WriteHeader(400)
				return
			}
		} else if r.Method != "GET" || r.URL.Path != "/status" {
			w.WriteHeader(404)
			return
		}
		if operationError != nil {
			switch {
			case errors.Is(operationError, ErrGateChanged):
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			case errors.Is(operationError, ErrGateConfigRequiresApply):
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": operationError.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(gate.Status())
	})
	ctx, cancel := context.WithCancel(context.Background())
	var once sync.Once
	stop := func() {
		once.Do(func() { cancel(); gate.Close("网络控制服务已停止"); _ = server.Close(); _ = os.RemoveAll(dir) })
	}
	go func() { _ = server.Serve(listener); stop() }()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				configMu.Lock()
				_ = gate.Status() // Also enforce the wall-clock deadline after host sleep.
				cfg, err := loadManaged()
				if err != nil || !gate.matchesConfig(cfg) {
					gate.Close("配置已变更或无法读取，请应用设置并重新检测")
				}
				configMu.Unlock()
			}
		}
	}()
	return stop, nil
}

type GateClient struct{ record gateRecord }

func OpenGateClient(instanceDir string) (*GateClient, error) {
	path := filepath.Join(instanceDir, gateRecordName)
	if err := host.CheckPrivateFile(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("网络门槛控制记录不存在：%w", os.ErrNotExist)
		}
		return nil, errors.New("网络门槛控制记录不可用，请停止并重启环境")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 4096 {
		return nil, errors.New("网络门槛控制记录不可读")
	}
	var record gateRecord
	if json.Unmarshal(data, &record) != nil || len(record.Token) != 64 || record.RunID == "" || !filepath.IsAbs(record.Socket) {
		return nil, errors.New("网络门槛控制记录无效")
	}
	return &GateClient{record: record}, nil
}

func (c *GateClient) request(ctx context.Context, command *gateCommand) (GateStatus, error) {
	var state GateStatus
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", c.record.Socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("gate redirect refused") }}
	method, path := "GET", "/status"
	var body io.Reader
	if command != nil {
		method, path = "POST", "/control"
		data, err := json.Marshal(command)
		if err != nil {
			return state, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://cage"+path, body)
	if err != nil {
		return state, err
	}
	req.Header.Set("Authorization", "Bearer "+c.record.Token)
	resp, err := client.Do(req)
	if err != nil {
		return state, errors.New("无法连接 VM 外网络门槛控制器")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPreconditionFailed:
		return state, ErrGateChanged
	case http.StatusUnprocessableEntity:
		return state, ErrGateConfigRequiresApply
	}
	if resp.StatusCode != 200 {
		var message struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&message)
		if message.Error == "" {
			message.Error = "网络门槛操作被拒绝"
		}
		return state, errors.New(message.Error)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&state) != nil || state.RunID != c.record.RunID || state.Policy != SafetyPolicyVersion {
		return GateStatus{}, errors.New("网络门槛状态不属于当前运行实例")
	}
	return state, nil
}

func (c *GateClient) Status(ctx context.Context) (GateStatus, error) { return c.request(ctx, nil) }
func (c *GateClient) BeginCheck(ctx context.Context) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "check"})
}
func (c *GateClient) BeginCheckObserved(ctx context.Context, state GateStatus) (GateStatus, error) {
	if state.RunID != c.record.RunID || state.Mode != GateClosed {
		return GateStatus{}, ErrGateChanged
	}
	return c.request(ctx, &gateCommand{Action: "check", Observation: &gateObservation{Epoch: state.Epoch, Mode: state.Mode}})
}
func (c *GateClient) SetFault(ctx context.Context, fault bool) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "fault", Fault: fault})
}
func (c *GateClient) Grant(ctx context.Context, report SafetyReport) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "grant", Report: &report})
}
func (c *GateClient) Renew(ctx context.Context, reportID string) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "renew", ReportID: reportID})
}
func gateCloseReason(reason string) string {
	if len(reason) > 200 {
		reason = reason[:200]
		for len(reason) > 0 && !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	return reason
}

func (c *GateClient) Close(ctx context.Context, reason string) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "close", Reason: gateCloseReason(reason)})
}
func (c *GateClient) SyncProxyRevision(ctx context.Context) (GateStatus, error) {
	return c.request(ctx, &gateCommand{Action: "proxy-revision"})
}

func (c *GateClient) RenewObserved(ctx context.Context, state GateStatus) (GateStatus, error) {
	if state.Report == nil || state.RunID != c.record.RunID {
		return GateStatus{}, ErrGateChanged
	}
	return c.request(ctx, &gateCommand{Action: "renew", ReportID: state.Report.ID, Observation: &gateObservation{state.Epoch, state.Mode, state.Until}})
}

func (c *GateClient) CloseObserved(ctx context.Context, state GateStatus, reason string) (GateStatus, error) {
	if state.RunID != c.record.RunID {
		return GateStatus{}, ErrGateChanged
	}
	return c.request(ctx, &gateCommand{Action: "close", Reason: gateCloseReason(reason), Observation: &gateObservation{state.Epoch, state.Mode, state.Until}})
}

func (c *GateClient) SetCheckFault(ctx context.Context, state GateStatus, fault bool) (GateStatus, error) {
	if state.RunID != c.record.RunID || state.Mode != GateChecking || state.CheckID == "" {
		return GateStatus{}, ErrGateChanged
	}
	return c.request(ctx, &gateCommand{Action: "fault", Fault: fault, CheckID: state.CheckID})
}

func (c *GateClient) CloseCheck(ctx context.Context, state GateStatus, reason string) (GateStatus, error) {
	if state.RunID != c.record.RunID || state.Mode != GateChecking || state.CheckID == "" {
		return GateStatus{}, ErrGateChanged
	}
	return c.request(ctx, &gateCommand{Action: "close", Reason: gateCloseReason(reason), CheckID: state.CheckID})
}
