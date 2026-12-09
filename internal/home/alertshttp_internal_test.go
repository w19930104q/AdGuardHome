package home

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/alerts"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/c2h5oh/datasize"
	"github.com/stretchr/testify/require"
)

func newTestAlertManager(t *testing.T) *alerts.Manager {
	t.Helper()

	cfg := alerts.DefaultConfig()
	cfg.WebhookURLs = []string{"http://127.0.0.1:1/hook"}

	mgr, err := alerts.NewManager(testLogger, cfg, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })

	return mgr
}

func TestAlertsConfigHTTP(t *testing.T) {
	mgr := newTestAlertManager(t)

	oldAlerts := globalContext.alerts
	oldConfig := config
	globalContext.alerts = mgr
	t.Cleanup(func() {
		globalContext.alerts = oldAlerts
		config = oldConfig
	})

	web := &webAPI{
		logger:       testLogger,
		confModifier: &agh.EmptyConfigModifier{},
	}

	t.Run("get defaults", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/control/alerts/config", nil)
		rec := httptest.NewRecorder()

		web.handleAlertsConfigGet(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)
		var got alertsConfigDTO
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.NotNil(t, got.Enabled)
		require.True(t, *got.Enabled)
		require.Equal(t, 300, got.RateLimitIntervalSeconds)
		require.Equal(t, []string{"http://127.0.0.1:1/hook"}, got.WebhookURLs)
	})

	t.Run("update", func(t *testing.T) {
		body := strings.NewReader(`{
			"enabled": true,
			"webhook_urls": ["https://hooks.example.com/alert"],
			"max_attempts": 4,
			"upstream_health": {"failure_threshold": 2},
			"disk": {"min_free_space": "2GB"}
		}`)
		req := httptest.NewRequest(http.MethodPut, "/control/alerts/config/update", body)
		rec := httptest.NewRecorder()

		web.handleAlertsConfigPut(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got alertsConfigDTO
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, []string{"https://hooks.example.com/alert"}, got.WebhookURLs)
		require.Equal(t, 4, got.MaxAttempts)
		require.Equal(t, 2, got.UpstreamHealth.FailureThreshold)
		require.Equal(t, "2GB", got.Disk.MinFreeSpace)

		cfg := mgr.Config()
		require.Equal(t, []string{"https://hooks.example.com/alert"}, cfg.WebhookURLs)
		require.Equal(t, 4, cfg.MaxAttempts)
		require.Equal(t, 2, cfg.UpstreamHealth.FailureThreshold)
		require.Equal(t, datasize.ByteSize(2<<30), cfg.Disk.MinFreeSpace)
		require.Equal(t, cfg.WebhookURLs, config.Alerts.WebhookURLs)
	})

	t.Run("invalid threshold", func(t *testing.T) {
		body := strings.NewReader(`{"disk":{"min_free_space":"not-a-size"}}`)
		req := httptest.NewRequest(http.MethodPut, "/control/alerts/config/update", body)
		rec := httptest.NewRecorder()

		web.handleAlertsConfigPut(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestFilterUpdateAlertReporter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	cfg := alerts.DefaultConfig()
	cfg.WebhookURLs = []string{server.URL}
	mgr, err := alerts.NewManager(testLogger, cfg, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })

	reporter := newFilterUpdateAlertReporter(mgr)

	reporter.ReportFilterUpdate(context.Background(), filtering.FilterUpdateReport{
		Attempted: 2,
		Failures: []filtering.FilterUpdateError{{
			ID:    7,
			Name:  "bad list",
			URL:   "https://example.test/filter?token=secret-token",
			Error: "download failed",
		}},
	})
	mgr.DeliverPending(context.Background())

	events := mgr.Events()
	require.Len(t, events, 1)
	require.Equal(t, alerts.EventFilterUpdateFailed, events[0].Type)
	require.Equal(t, 1, events[0].Context["failed_count"])

	payloads := mgr.Notifications(10)
	require.Len(t, payloads, 1)
	require.Equal(t, alerts.PhaseFiring, payloads[0].Phase)

	reporter.ReportFilterUpdate(context.Background(), filtering.FilterUpdateReport{
		Attempted: 2,
		Updated:   1,
	})
	mgr.DeliverPending(context.Background())

	events = mgr.Events()
	require.Len(t, events, 1)
	require.Equal(t, alerts.StatusRecovered, events[0].Status)

	payloads = mgr.Notifications(10)
	require.Len(t, payloads, 2)
	require.Equal(t, alerts.PhaseRecovery, payloads[1].Phase)
}
