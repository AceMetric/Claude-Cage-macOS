package workbench

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sylvinus/agent-vm/internal/cage"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
	"golang.org/x/crypto/ssh"
)

func TestMacOSRecoveryCannotBeginAfterAttachmentChangedTheClosure(t *testing.T) {
	var activeGate atomic.Pointer[cage.EgressGate]
	s := newMacWorkspaceGuest(t, func(ch ssh.Channel, cmd string) (uint32, bool) {
		if !strings.Contains(cmd, "kern.bootsessionuuid") {
			return 0, false
		}
		// The recovery has passed admission when its attachment reads the
		// boot identity. Simulate a new closure arriving during that I/O.
		activeGate.Load().Close(cage.GateReasonGuestReboot)
		_, _ = fmt.Fprintln(ch, "6b8fd124-e408-4fd3-ab98-8c589b9f0151")
		return 0, true
	}).s
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ExitPolicy = cage.ExitPolicy{Mode: "dynamic", Scope: "country", CountryCode: "JP"}
	if err := writePrivate(s.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	gate, err := cage.NewEgressGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	activeGate.Store(gate)
	stop, err := cage.StartGateControl(s.configPath, s.instanceDir(), gate)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	gate.Close(cage.GateReasonUplink)
	original := gate.Status()
	s.scheduleNetworkRecovery(original)

	err = s.runNetworkRecovery(s.recovery, func(check *recoveryCheck) error { return s.checkSafety(false, check) })
	state := gate.Status()
	if !errors.Is(err, cage.ErrGateChanged) || state.Mode != cage.GateClosed || state.Epoch != original.Epoch+1 ||
		state.Reason != cage.GateReasonGuestReboot || s.recovery.RunID != "" {
		t.Fatalf("old recovery changed the new closure: error=%v state=%+v recovery=%+v", err, state, s.recovery)
	}
}

func TestMacOSLocaleKeepsSecondaryLanguages(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("uses native macOS defaults")
	}
	domain := filepath.Join(t.TempDir(), "regional-preferences")
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("preference operation %s: %v, %s", name, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	apply := func(locale string) { run("/bin/bash", "-c", macOSLocaleScript, "cage-locale", domain, locale) }
	apply("ja_JP")
	if got := run("/usr/bin/defaults", "read", domain, "AppleLocale"); got != "ja_JP" {
		t.Fatalf("new preferences: %q", got)
	}
	run("/usr/bin/defaults", "write", domain, "AppleLanguages", "-array", "fr-FR", "en-US", "ja-JP")
	apply("en_US")
	apply("en_US")
	if got := run("/usr/bin/plutil", "-extract", "AppleLanguages", "json", "-o", "-", domain+".plist"); got != `["en-US","fr-FR","ja-JP"]` {
		t.Fatalf("updated preferences: %q", got)
	}
}

func TestMacOSRegionWaitsForPreferenceAndRuntime(t *testing.T) {
	var applied atomic.Bool
	var samples atomic.Int32
	g := newMacWorkspaceGuest(t, func(ch ssh.Channel, command string) (uint32, bool) {
		if strings.Contains(command, "cage-locale") && strings.Contains(command, "NSGlobalDomain") && strings.Contains(command, "en_US") {
			applied.Store(true)
			return 0, true
		}
		if strings.Contains(command, "result.system_timezone") && applied.Load() {
			zone, language := "America/Los_Angeles", "en-US"
			switch samples.Add(1) {
			case 1:
				zone = "GMT"
			case 2:
				language = "fr-FR"
			}
			fmt.Fprintf(ch, `{"tz":%q,"system_timezone":"America/Los_Angeles","system_locale":"en_US","system_language":%q,"process_locale":"en-US"}`, zone, language)
			return 0, true
		}
		return 1, true
	})
	cfg := cage.DefaultConfig()
	cfg.Timezone = "America/Los_Angeles"
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := g.s.syncMacOSRegion(ctx, cfg); err != nil || samples.Load() != 3 {
		t.Fatalf("startup observations=%d, err=%v", samples.Load(), err)
	}
}

func TestMacOSStartAndControllerReconnectRequireFreshNetworkCheck(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native Mac startup uses the host shell and OpenSSH")
	}
	for _, tc := range []struct {
		name                 string
		start, paused, setup bool
	}{
		{"cold start", true, false, false},
		{"cold start retains pause", true, true, false},
		{"first setup starts offline", true, false, true},
		{"controller adopts running guest", false, false, false},
		{"controller adopts paused guest", false, true, false},
		{"controller adopts unfinished setup", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newMacWorkspaceGuest(t, func(ch ssh.Channel, command string) (uint32, bool) {
				if strings.Contains(command, "kern.bootsessionuuid") {
					_, _ = fmt.Fprintln(ch, "6b8fd124-e408-4fd3-ab98-8c589b9f0151")
					return 0, true
				}
				return 0, strings.Contains(command, "uname -s")
			})
			s := g.s
			s.ready = false
			if tc.setup {
				s.macosGuest.SetupID = "awaiting-first-setup"
			}
			if err := writePrivate(filepath.Join(s.profile, "network-intent.json"), networkIntent{Version: 1, Paused: tc.paused, PauseVersion: 7}); err != nil {
				t.Fatal(err)
			}
			if err := s.restoreNetworkIntent(); err != nil {
				t.Fatal(err)
			}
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
			defer stop()
			if err = gate.BeginCheck(); err != nil {
				t.Fatal(err)
			}
			grantTestGate(t, gate)
			// Preserve the same configuration fingerprint and old report, but
			// reject the new check before any proxy process or external traffic.
			store, err := managedproxy.Load(s.profile)
			if err != nil {
				t.Fatal(err)
			}
			store.Selected = ""
			if err = store.Save(s.profile); err != nil {
				t.Fatal(err)
			}
			checkFailure := cfg.RequireManagedProxy(s.profile)
			if checkFailure == nil {
				t.Fatal("fixture still has a selected exit")
			}
			wantCheck := !tc.paused && !tc.setup
			if tc.start {
				marker := filepath.Join(s.instanceDir(), "cage-running.json")
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
				s.exe = filepath.Join(t.TempDir(), "cage")
				script := fmt.Sprintf("#!/bin/sh\n[ \"$*\" = 'guest-os macos start' ] || exit 1\nprintf '{\"pid\":%d}' > '%s'\n", os.Getpid(), marker)
				if err := os.WriteFile(s.exe, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				s.setJobForTest(Job{ID: "starting", Kind: "start", Running: true})
				err := s.startMacOSGuest()
				if wantCheck && (err == nil || err.Error() != checkFailure.Error()) || !wantCheck && err != nil {
					t.Fatalf("start result = %v, want fresh check = %t", err, wantCheck)
				}
			} else {
				s.op.Lock()
				err := s.attachMacOSGuest()
				job := s.jobs.snapshot()
				s.op.Unlock()
				defer s.jobs.close()
				if err != nil {
					t.Fatal(err)
				}
				if (job.Running && job.Kind == "network-recovery") != wantCheck {
					t.Fatalf("controller reconnect job = %+v, want fresh check = %t", job, wantCheck)
				}
				if wantCheck {
					if result := awaitJobIdle(t, &s.jobs); result.Error != checkFailure.Error() {
						t.Fatalf("reconnect completed without the expected proxy check: %+v", result)
					}
				}
			}
			if state := gate.Status(); !s.ready || state.Mode != cage.GateClosed || !time.Now().After(state.Until) || s.networkPaused != tc.paused || s.safety.pauseVersion != 7 {
				t.Fatalf("ready=%t mode=%s paused=%t generation=%d", s.ready, state.Mode, s.networkPaused, s.safety.pauseVersion)
			}
		})
	}
}

func TestMacOSSSHReconnectKeepsLeaseButRebootRevokesIt(t *testing.T) {
	var boot atomic.Int32
	boot.Store(1)
	g := newMacWorkspaceGuest(t, func(ch ssh.Channel, cmd string) (uint32, bool) {
		if !strings.Contains(cmd, "kern.bootsessionuuid") {
			return 0, false
		}
		if boot.Load() == 0 {
			return 1, true
		}
		_, _ = fmt.Fprintf(ch, "6b8fd124-e408-4fd3-ab98-8c589b9f015%d\n", boot.Load())
		return 0, true
	})
	s := g.s
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	// A real open lease already checked a saved exit baseline. Keep that
	// baseline when reboot revokes the test report.
	cfg.ExitPolicy = cage.ExitPolicy{Mode: "dynamic", Scope: "country", CountryCode: "JP"}
	if err := writePrivate(s.configPath, cfg); err != nil {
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
	if err := gate.BeginCheck(); err != nil {
		t.Fatal(err)
	}
	grantTestGate(t, gate)
	before := gate.Status()
	if err := s.attachMacOSGuest(); err != nil {
		t.Fatal(err)
	}
	boot.Store(0)
	if err := s.attachMacOSGuest(); err == nil || s.ready {
		t.Fatal("lost SSH was treated as ready")
	}
	boot.Store(1)
	if err := s.attachMacOSGuest(); err != nil {
		t.Fatal(err)
	}
	if after := gate.Status(); after.Mode != cage.GateOpen || after.Epoch != before.Epoch || !after.Until.Equal(before.Until) ||
		s.jobs.snapshot().Running || s.recovery.RunID != "" {
		t.Fatal("same-boot reconnection disturbed the live lease")
	}
	boot.Store(2)
	if err := s.attachMacOSGuest(); err != nil {
		t.Fatal(err)
	}
	after := gate.Status()
	if after.RunID != before.RunID || !s.ready || after.Mode != cage.GateClosed || after.Report != nil ||
		after.Reason != cage.GateReasonGuestReboot || s.recovery.Epoch != after.Epoch || s.recovery.RunID != after.RunID {
		t.Fatalf("real reboot did not invalidate the old lease and schedule one full check: %+v", after)
	}
}
