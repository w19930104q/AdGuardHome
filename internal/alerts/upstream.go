package alerts

import (
	"context"
	"sync"
	"time"
)

// UpstreamProbe checks one upstream DNS address.  A non-nil error means the
// probe failed.
type UpstreamProbe func(ctx context.Context, address string) error

// UpstreamMonitor evaluates configured DNS upstreams on a schedule and raises
// EventUpstreamHealthFailed after consecutive failed rounds.
type UpstreamMonitor struct {
	mgr       *Manager
	addresses func() []string
	probe     UpstreamProbe
	now       func() time.Time

	mu      sync.Mutex
	streaks map[string]int
}

// NewUpstreamMonitor creates an upstream health monitor.  addresses must return
// the current configured upstream addresses.
func NewUpstreamMonitor(mgr *Manager, addresses func() []string, probe UpstreamProbe) *UpstreamMonitor {
	return &UpstreamMonitor{
		mgr:       mgr,
		addresses: addresses,
		probe:     probe,
		now:       time.Now,
		streaks:   make(map[string]int),
	}
}

// Run checks immediately and then at the configured interval until ctx ends.
func (m *UpstreamMonitor) Run(ctx context.Context) {
	m.Check(ctx)
	for {
		timer := time.NewTimer(m.interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.Check(ctx)
		}
	}
}

// Check performs one health-check round.
func (m *UpstreamMonitor) Check(ctx context.Context) {
	cfg := m.mgr.Config()
	healthCfg := cfg.UpstreamHealth
	if !cfg.UpstreamHealthEnabled() {
		return
	}

	addresses := sanitizeStringSlice(m.addresses())
	if len(addresses) == 0 {
		m.resetStreaks()
		return
	}

	threshold := healthCfg.FailureThreshold
	probeTimeout := time.Duration(healthCfg.Timeout)
	unhealthy := make([]map[string]any, 0)
	failedCount := 0

	for _, address := range addresses {
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		err := m.probe(probeCtx, address)
		cancel()

		m.mu.Lock()
		if err == nil {
			delete(m.streaks, address)
			m.mu.Unlock()

			continue
		}

		m.streaks[address]++
		streak := m.streaks[address]
		m.mu.Unlock()

		if streak < threshold {
			continue
		}

		failedCount++
		unhealthy = append(unhealthy, map[string]any{
			"address":              address,
			"consecutive_failures": streak,
			"last_error":           redactString(err.Error()),
		})
	}

	details := map[string]any{
		"checked_at":                m.now().Format(time.RFC3339),
		"configured_upstreams":      len(addresses),
		"unhealthy_upstreams":       failedCount,
		"failure_threshold":         threshold,
		"all_upstreams_unavailable": failedCount == len(addresses),
		"upstreams":                 unhealthy,
	}

	if failedCount > 0 {
		m.mgr.Raise(ctx, EventInput{
			Type:    EventUpstreamHealthFailed,
			Context: details,
		})

		return
	}

	m.mgr.Recover(ctx, EventUpstreamHealthFailed, details)
}

func (m *UpstreamMonitor) interval() time.Duration {
	cfg := m.mgr.Config()
	if cfg.UpstreamHealth != nil && cfg.UpstreamHealth.CheckInterval > 0 {
		return time.Duration(cfg.UpstreamHealth.CheckInterval)
	}

	return time.Minute
}

func (m *UpstreamMonitor) resetStreaks() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.streaks = make(map[string]int)
}

func sanitizeStringSlice(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}

	return out
}
