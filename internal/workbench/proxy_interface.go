package workbench

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/sylvinus/agent-vm/internal/cage"
	"github.com/sylvinus/agent-vm/internal/diagnostics"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
)

var physicalProxyInterface = managedproxy.PhysicalInterface

// The lifecycle lock is held by monitorNetwork. Schedule a regular job so a
// user stop can cancel recovery and pause can still revoke the gate immediately.
func (s *Server) monitorProxyInterface() {
	if s.busy() {
		return
	}
	cfg, err := loadConfig(s.configPath)
	if err != nil || cfg.RequireManagedProxy(s.profile) != nil {
		return
	}
	name, err := physicalProxyInterface(s.lifetimeContext())
	if err != nil {
		_ = s.closeProxyGate(err.Error())
		s.mu.Lock()
		s.safety.monitorError = err.Error()
		s.proxyNetworkLost = true
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	lost := s.proxyNetworkLost
	s.mu.Unlock()
	bound, err := managedproxy.BoundInterface(filepath.Join(managedproxy.Dir(s.profile), "config.yaml"))
	if err != nil || (bound == name && !lost) {
		return
	}
	// Revoke the previous report before the asynchronous recovery can start.
	if err := s.closeProxyGate("物理网卡已变化，正在重新绑定代理并检查出口"); err != nil {
		return
	}
	s.mu.Lock()
	s.proxyNetworkLost = false
	s.mu.Unlock()
	_, _ = s.submitJob("proxy-network", s.rebindProxyInterface)
}

func (s *Server) rebindProxyInterface() error {
	s.setMessage("正在识别物理网卡并重新绑定代理…")
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		return err
	}
	p, err := managedproxy.Applied(s.profile, cfg.ProxyURL, cfg.ProxyRevision)
	if err != nil {
		return err
	}
	return s.applyProxy(p, cfg, nil, false)
}

// A macOS probe runs outside the lifecycle lock. The result only applies to
// the gate, saved configuration, boot and pause generation it observed.
func (s *Server) observeMacOSProxy() bool {
	s.mu.Lock()
	blocked := s.networkMonitorBlockedLocked()
	boot, pause := s.macOSBootSession, s.safety.pauseVersion
	s.mu.Unlock()
	if blocked || !s.vmRunning() {
		return false
	}
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		return false // The hostagent poller revokes mismatched configurations.
	}
	store, err := managedproxy.Applied(s.profile, cfg.ProxyURL, cfg.ProxyRevision)
	if err != nil {
		return false
	}
	client, err := s.gateClient()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(s.lifetimeContext(), 4*time.Second)
	defer cancel()
	state, err := client.Status(ctx)
	if err != nil || state.Mode == cage.GateChecking || state.Reason == "内置代理已停止，外网保持关闭" {
		return false
	}
	bound, boundErr := managedproxy.BoundInterface(filepath.Join(managedproxy.Dir(s.profile), "config.yaml"))
	name, routeErr := physicalProxyInterface(ctx)
	reason := ""
	if errors.Is(routeErr, managedproxy.ErrNoPhysicalInterface) {
		reason = cage.GateReasonUplink
	} else if routeErr != nil {
		if state.Mode == cage.GateOpen {
			s.deferTransientObservation(ctx, client, state, "物理网卡观测暂未完成")
		}
		return false
	} else if boundErr == nil && bound != name {
		reason = cage.GateReasonUplink
	} else {
		ready, known := managedproxy.ObserveMacOSCore(ctx, s.profile, store)
		if !known {
			if state.Mode == cage.GateOpen {
				s.deferTransientObservation(ctx, client, state, "代理状态读取暂未完成")
			}
			return false
		}
		if !ready {
			reason = cage.GateReasonCore
		}
	}
	if reason == "" && cfg.Fingerprint() == state.Configuration {
		if state.Mode == cage.GateClosed {
			switch state.Reason {
			case cage.GateReasonUplink, cage.GateReasonCore, cage.GateReasonExpired,
				cage.GateReasonProxyRevision, cage.GateReasonGuestReboot, cage.GateReasonBrowserSettings:
				s.publishGate(state)
				s.scheduleNetworkRecovery(state)
			}
		}
		return true
	}

	// Use the same commit lock as pause and safety monitoring. Check the
	// current lease before committing a confirmed transport failure.
	s.safetyOp.Lock()
	defer s.safetyOp.Unlock()
	s.mu.Lock()
	blocked = s.networkMonitorBlockedLocked() || s.macOSBootSession != boot || s.safety.pauseVersion != pause
	next := s.proxyRebindNext
	needsApply := s.proxyApplyRequired == cfg.Fingerprint()
	s.mu.Unlock()
	current, err := loadConfig(s.configPath)
	if blocked || err != nil || current.Fingerprint() != cfg.Fingerprint() {
		return false
	}
	commitCtx, cancelCommit := context.WithTimeout(s.lifetimeContext(), 2*time.Second)
	defer cancelCommit()
	if reason != "" {
		latest, err := client.Status(commitCtx)
		// A same-epoch renewal extends the same transport. Revoke that
		// lease too, but leave any new check, grant or proxy generation alone.
		if err != nil || latest.RunID != state.RunID || latest.Epoch != state.Epoch || latest.Configuration != state.Configuration {
			return false
		}
		s.mu.Lock()
		blocked = s.networkMonitorBlockedLocked() || s.macOSBootSession != boot || s.safety.pauseVersion != pause
		if !blocked && s.monitorCancel != nil {
			s.monitorCancel()
		}
		s.mu.Unlock()
		if blocked {
			return false
		}
		state, err = client.CloseObserved(commitCtx, latest, reason)
		if err != nil {
			return false
		}
		s.publishGate(state)
	}
	if routeErr == nil && !needsApply && !time.Now().Before(next) {
		_, _ = s.submitJob("proxy-network", func() error {
			return s.runMacOSProxyRecovery(cfg, state, reason != "")
		})
	}
	return false
}

func (s *Server) runMacOSProxyRecovery(cfg cage.Config, expected cage.GateStatus, rebuild bool) (result error) {
	ctx := s.operationContext()
	s.mu.Lock()
	paused := s.networkPaused
	s.mu.Unlock()
	if paused {
		return context.Canceled
	}
	current, err := loadConfig(s.configPath)
	if err != nil || cfg.Fingerprint() != current.Fingerprint() {
		return context.Canceled
	}
	client, err := s.gateClient()
	if err != nil {
		return err
	}
	state, err := client.Status(ctx)
	if err != nil {
		return err
	}
	if state.RunID != expected.RunID || state.Epoch != expected.Epoch || state.Mode != cage.GateClosed {
		return context.Canceled
	}
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if result == nil {
			s.proxyRebindAttempts = 0
			s.proxyRebindNext = time.Time{}
		} else if errors.Is(result, cage.ErrGateConfigRequiresApply) {
			s.proxyApplyRequired = cfg.Fingerprint()
			s.safety.monitorError = result.Error()
		} else if !errors.Is(result, context.Canceled) {
			s.proxyRebindAttempts++
			delay := time.Duration(min(120, 5<<min(5, s.proxyRebindAttempts-1))) * time.Second
			s.proxyRebindNext = time.Now().Add(delay)
		}
	}()
	// Synchronize a saved change first so rebuilding cannot adopt a
	// different guest configuration, endpoint or DoH resolver.
	if cfg.Fingerprint() != state.Configuration {
		state, err = client.SyncProxyRevision(ctx)
		if err != nil {
			return err
		}
		s.publishGate(state)
	}
	if rebuild {
		if err := s.rebuildMacOSProxy(ctx, cfg); err != nil {
			return err
		}
		state, err = client.SyncProxyRevision(ctx)
		if err != nil {
			return err
		}
		s.publishGate(state)
	}
	s.scheduleNetworkRecovery(state)
	return nil
}

func (s *Server) rebuildMacOSProxy(ctx context.Context, cfg cage.Config) error {
	p, err := managedproxy.Applied(s.profile, cfg.ProxyURL, cfg.ProxyRevision)
	if err != nil {
		return err
	}
	if p.CoreDNS() != cfg.DNSURL {
		return errors.New("加密 DNS 已变化，请应用设置后重新检测")
	}
	s.setMessage("正在按原节点和端点恢复代理…")
	if err = managedproxy.Stop(s.profile); err != nil {
		return err
	}
	// Wait for the core to attest its route, port and selected node before
	// changing the saved revision. Guest start/stop is outside this path.
	if err = startProxyCore(ctx, s.profile, p); err != nil {
		return err
	}
	next := p
	next.Revision = managedproxy.Token()
	if err = next.Save(s.profile); err != nil {
		return err
	}
	cfg.ProxyRevision = next.Revision
	if err = writePrivate(s.configPath, cfg); err != nil {
		return errors.Join(err, p.Save(s.profile))
	}
	diagnostics.Log("info", "proxy-network", fmt.Sprintf("same-endpoint core ready; proxy_revision=%s", next.Revision[:12]))
	return nil
}
