package home

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/AdguardTeam/AdGuardHome/internal/alerts"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// alertHealthcheckFQDN is a reserved .test name accepted by DNS resolvers
// without requiring a real domain.
const alertHealthcheckFQDN = "healthcheck.adguardhome.test."

// filterUpdateAlertReporter adapts filtering update reports to the alert
// manager state machine.
type filterUpdateAlertReporter struct {
	mgr *alerts.Manager
}

var _ filtering.FilterUpdateReporter = (*filterUpdateAlertReporter)(nil)

func newFilterUpdateAlertReporter(mgr *alerts.Manager) filtering.FilterUpdateReporter {
	return &filterUpdateAlertReporter{mgr: mgr}
}

func (r *filterUpdateAlertReporter) ReportFilterUpdate(
	ctx context.Context,
	report filtering.FilterUpdateReport,
) {
	if len(report.Failures) == 0 {
		r.mgr.Recover(ctx, alerts.EventFilterUpdateFailed, map[string]any{
			"attempted": report.Attempted,
			"updated":   report.Updated,
		})

		return
	}

	const maxListedFailures = 10
	failedFilters := make([]map[string]any, 0, min(len(report.Failures), maxListedFailures))
	for i, failure := range report.Failures {
		if i >= maxListedFailures {
			break
		}

		failedFilters = append(failedFilters, map[string]any{
			"id":    failure.ID,
			"name":  failure.Name,
			"url":   failure.URL,
			"error": failure.Error,
		})
	}

	r.mgr.Raise(ctx, alerts.EventInput{
		Type: alerts.EventFilterUpdateFailed,
		Context: map[string]any{
			"attempted":        report.Attempted,
			"updated":          report.Updated,
			"failed_count":     len(report.Failures),
			"total_count":      report.Attempted,
			"failed_filters":   failedFilters,
			"omitted_failures": max(0, len(report.Failures)-maxListedFailures),
		},
	})
}

// alertUpstreamProbe performs one DNS exchange against an upstream address.
type alertUpstreamProbe struct {
	logger *slog.Logger
}

func newAlertUpstreamProbe(logger *slog.Logger) alerts.UpstreamProbe {
	return (&alertUpstreamProbe{logger: logger}).Probe
}

func (p *alertUpstreamProbe) Probe(ctx context.Context, address string) error {
	u, err := upstream.AddressToUpstream(address, &upstream.Options{
		Logger: p.logger,
	})
	if err != nil {
		return fmt.Errorf("parsing upstream %q: %w", address, err)
	}
	defer func() { _ = u.Close() }()

	req := &dns.Msg{
		Id:               dns.Id(),
		RecursionDesired: true,
		Question: []dns.Question{{
			Name:   alertHealthcheckFQDN,
			Qtype:  dns.TypeA,
			Qclass: dns.ClassINET,
		}},
	}

	resp, err := u.Exchange(ctx, req)
	if err != nil {
		return fmt.Errorf("DNS exchange: %w", err)
	}
	if resp == nil {
		return fmt.Errorf("empty DNS response")
	}

	return nil
}

// currentAlertUpstreamAddresses returns the effective general upstream list.
func currentAlertUpstreamAddresses() []string {
	if globalContext.dnsServer != nil {
		if addresses := globalContext.dnsServer.UpstreamAddresses(); len(addresses) > 0 {
			return addresses
		}
	}

	config.RLock()
	defer config.RUnlock()

	return slices.Clone(config.DNS.UpstreamDNS)
}
