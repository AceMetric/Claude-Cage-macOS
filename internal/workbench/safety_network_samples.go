package workbench

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/sylvinus/agent-vm/internal/cage"
)

var errSafetyEvidenceChanged = errors.New("客机或代理配置在检测时发生变化；请重新检测，外网保持关闭")

func sameSafetyEvidence(start, current cage.GateStatus) bool {
	return start.RunID != "" && start.CheckID != "" &&
		current.RunID == start.RunID && current.CheckID == start.CheckID &&
		current.Epoch == start.Epoch && current.Configuration == start.Configuration &&
		current.Mode == cage.GateChecking && !current.Fault
}

func waitForSafetyRetry(ctx context.Context) bool {
	// Leave time to finish the failure drill and commit the report.
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 17*time.Second {
		return false
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func retryableSafetySample(status int) bool {
	switch status {
	case 0, http.StatusOK, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func sampleSafetyNetwork(ctx context.Context, start, before cage.GateStatus,
	gate func(context.Context) (cage.GateStatus, error),
	observe func(context.Context) (guestObservation, error),
	retrying func(),
) (result guestObservation, terminalOK, dnsOK bool, observationErr, gateErr error) {
	if !sameSafetyEvidence(start, before) {
		return result, false, false, nil, errSafetyEvidenceChanged
	}
	for attempt := 0; attempt < 2; attempt++ {
		observed, err := observe(ctx)
		after, gateErr := gate(ctx)
		if gateErr != nil {
			return guestObservation{}, false, false, nil, gateErr
		}
		if !sameSafetyEvidence(start, after) {
			return guestObservation{}, false, false, nil, errSafetyEvidenceChanged
		}
		// A successful response must have its matching gateway receipt in
		// this attempt. Keep an already verified sample if its sibling
		// needed a retry under the same gate epoch.
		if !terminalOK {
			result.Egress = observed.Egress
			terminalOK = err == nil && observed.Egress.Status == http.StatusOK &&
				observed.Egress.IP != "" && after.Counters.ProbeTCP > before.Counters.ProbeTCP
		}
		if !dnsOK {
			result.DNS = observed.DNS
			dnsOK = err == nil && observed.DNS.Status == http.StatusOK &&
				after.Counters.ProbeDNS > before.Counters.ProbeDNS
		}
		observationErr = err
		if terminalOK {
			observationErr = nil
		} else if observed.Egress.Status == http.StatusOK && observed.Egress.IP != "" && err == nil {
			observationErr = errors.New("未取得本轮终端出口采样对应的网关回执")
		}
		if attempt != 0 || (terminalOK && dnsOK) ||
			(err == nil && (terminalOK || !retryableSafetySample(observed.Egress.Status)) &&
				(dnsOK || !retryableSafetySample(observed.DNS.Status))) ||
			!waitForSafetyRetry(ctx) {
			break
		}
		retrying()
		before, gateErr = gate(ctx)
		if gateErr != nil {
			return guestObservation{}, false, false, nil, gateErr
		}
		if !sameSafetyEvidence(start, before) {
			return guestObservation{}, false, false, nil, errSafetyEvidenceChanged
		}
	}
	return result, terminalOK, dnsOK, observationErr, nil
}
