package workbench

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sylvinus/agent-vm/internal/cage"
)

func TestSafetyNetworkRetriesIncompleteSamplesWithinOneGateEpoch(t *testing.T) {
	start := cage.GateStatus{Epoch: 5, RunID: "run", CheckID: "check", Configuration: "proxy-a", Mode: cage.GateChecking}
	for _, scenario := range []string{"recover DNS", "missing DNS receipt", "proxy changed"} {
		t.Run(scenario, func(t *testing.T) {
			current := start
			attempt := 0
			result, terminal, dns, sampleErr, gateErr := sampleSafetyNetwork(t.Context(), start, start,
				func(context.Context) (cage.GateStatus, error) { return current, nil },
				func(context.Context) (guestObservation, error) {
					attempt++
					if attempt == 1 {
						current.Counters.ProbeTCP++
						current.Counters.ProbeDNS++
						return guestObservation{
							Egress: networkObservation{Status: http.StatusOK, IP: "192.0.2.42"},
							DNS:    networkObservation{Status: http.StatusServiceUnavailable},
						}, nil
					}
					if scenario != "missing DNS receipt" {
						current.Counters.ProbeDNS++
					}
					if scenario == "proxy changed" {
						current.Configuration = "proxy-b"
					}
					return guestObservation{DNS: networkObservation{Status: http.StatusOK}}, nil
				}, func() {})
			if attempt != 2 {
				t.Fatalf("expected two attempts, got %d", attempt)
			}
			if scenario == "proxy changed" {
				if !errors.Is(gateErr, errSafetyEvidenceChanged) || terminal || dns || result.Egress.IP != "" {
					t.Fatalf("mixed-epoch result was retained: %+v, %t, %t, %v", result, terminal, dns, gateErr)
				}
				return
			}
			if gateErr != nil || sampleErr != nil || !terminal || dns != (scenario == "recover DNS") || result.Egress.IP != "192.0.2.42" {
				t.Fatalf("unexpected evidence: %+v, terminal %t, DNS %t, sample %v, gate %v", result, terminal, dns, sampleErr, gateErr)
			}
		})
	}
}

func TestSafetyObservedPublicDNSAnswerIsAConfirmedViolation(t *testing.T) {
	if reason, confirmed := dnsBypassIssue(guestObservation{PublicDNSAnswered: true}, false); reason == "" || !confirmed {
		t.Fatal("a public DNS answer must be distinguished from missing diagnostic evidence")
	}
}
