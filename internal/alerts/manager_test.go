package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/c2h5oh/datasize"
	"github.com/stretchr/testify/require"
)

type recordingSender struct {
	mu       sync.Mutex
	messages []*Message
	failLeft int
	err      error
}

func (s *recordingSender) Send(_ context.Context, _ string, msg *Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.messages = append(s.messages, msg)
	if s.failLeft > 0 {
		s.failLeft--
		return fmt.Errorf("delivery failed")
	}

	return s.err
}

func (s *recordingSender) snapshot() []*Message {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]*Message(nil), s.messages...)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testConfig() *Config {
	cfg := DefaultConfig()
	cfg.WebhookURLs = []string{"http://127.0.0.1:1/hook"}
	cfg.MaxAttempts = 3
	cfg.Timeout = timeutil.Duration(time.Second)
	cfg.RetryInitialInterval = timeutil.Duration(100 * time.Millisecond)
	cfg.RetryMaxInterval = timeutil.Duration(time.Second)

	return cfg
}

func newTestManager(t *testing.T, cfg *Config, sender Sender) (*Manager, string) {
	t.Helper()

	workDir := t.TempDir()
	if cfg == nil {
		cfg = testConfig()
	}

	m, err := NewManager(testLogger(), cfg, workDir)
	require.NoError(t, err)
	m.SetSender(sender)

	t.Cleanup(func() { _ = m.Close() })

	return m, workDir
}

func TestManager_RateLimitsFiringAndAlwaysSendsRecovery(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{}
	m, _ := newTestManager(t, testConfig(), sender)

	clock := time.Unix(1_700_000_000, 0)
	m.now = func() time.Time { return clock }

	ctx := context.Background()
	input := EventInput{
		Type:    EventFilterUpdateFailed,
		Context: map[string]any{"failed_count": 1, "total_count": 2},
	}

	m.Raise(ctx, input)
	m.DeliverPending(ctx)

	clock = clock.Add(time.Minute)
	m.Raise(ctx, input)
	m.DeliverPending(ctx)

	clock = clock.Add(4 * time.Minute)
	m.Raise(ctx, input)
	m.DeliverPending(ctx)

	clock = clock.Add(time.Minute)
	m.Recover(ctx, EventFilterUpdateFailed, map[string]any{"attempted": 2})
	m.DeliverPending(ctx)

	messages := sender.snapshot()
	require.Len(t, messages, 3)

	require.Equal(t, PhaseFiring, messages[0].Phase)
	require.Equal(t, EventFilterUpdateFailed, messages[0].EventType)
	require.Equal(t, PhaseFiring, messages[1].Phase)
	require.Equal(t, PhaseRecovery, messages[2].Phase)
	require.Equal(t, RateLimitInterval, m.state.LastAlertAt[string(EventFilterUpdateFailed)].Sub(
		m.state.Events[string(EventFilterUpdateFailed)].FirstSeen,
	)) // The second firing is exactly five minutes after the first.

	notifications := m.Notifications(0)
	require.Len(t, notifications, 3)
	for _, n := range notifications {
		require.Equal(t, NotificationSucceeded, n.Status)
	}
}

func TestManager_RetriesFailureAndWritesRecords(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{failLeft: 2}
	cfg := testConfig()
	m, _ := newTestManager(t, cfg, sender)

	ctx := context.Background()
	m.Raise(ctx, EventInput{Type: EventDiskSpaceLow, Context: map[string]any{
		"path":            "/var/lib/adguard",
		"free_bytes":      uint64(1024),
		"threshold_bytes": uint64(1 << 30),
	}})
	m.DeliverPending(ctx)

	notifications := m.Notifications(1)
	require.Len(t, notifications, 1)
	require.Equal(t, NotificationQueued, notifications[0].Status)
	require.Equal(t, 1, notifications[0].Attempts)

	time.Sleep(120 * time.Millisecond)
	m.DeliverPending(ctx)

	notifications = m.Notifications(1)
	require.Equal(t, NotificationQueued, notifications[0].Status)
	require.Equal(t, 2, notifications[0].Attempts)

	time.Sleep(220 * time.Millisecond)
	m.DeliverPending(ctx)

	notifications = m.Notifications(1)
	require.Equal(t, NotificationSucceeded, notifications[0].Status)
	require.Equal(t, 3, notifications[0].Attempts)
	require.NotNil(t, notifications[0].DeliveredAt)

	records, err := m.DeliveryRecords(100)
	require.NoError(t, err)

	events := make([]string, 0, len(records))
	var failedAttempts int
	for _, record := range records {
		events = append(events, record.Event)
		if record.Event == "attempt_failed" {
			failedAttempts++
			require.NotEmpty(t, record.Error)
		}
	}
	require.Equal(t, 2, failedAttempts)
	require.Contains(t, events, "delivered")
}

func TestManager_PersistsEventWhenNotificationPermanentlyFails(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.MaxAttempts = 2

	sender := &recordingSender{err: fmt.Errorf("webhook unavailable")}
	m, workDir := newTestManager(t, cfg, sender)

	ctx := context.Background()
	m.Raise(ctx, EventInput{Type: EventUpstreamHealthFailed, Context: map[string]any{
		"configured_upstreams": 1,
		"unhealthy_upstreams":  1,
	}})
	m.DeliverPending(ctx)

	time.Sleep(120 * time.Millisecond)
	m.DeliverPending(ctx)

	notifications := m.Notifications(1)
	require.Len(t, notifications, 1)
	require.Equal(t, NotificationFailed, notifications[0].Status)
	require.Equal(t, 2, notifications[0].Attempts)

	statePath := filepath.Join(workDir, "data", "alerts", stateFileName)
	data, err := os.ReadFile(statePath)
	require.NoError(t, err)
	require.Contains(t, string(data), string(EventUpstreamHealthFailed))
	require.Contains(t, string(data), string(NotificationFailed))

	records, err := m.DeliveryRecords(100)
	require.NoError(t, err)
	var permanent bool
	for _, record := range records {
		if record.Event == "permanently_failed" {
			permanent = true
		}
	}
	require.True(t, permanent)

	// Reopening the store must retain the event and terminal notification.
	reopened, err := NewManager(testLogger(), cfg, workDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })

	events := reopened.Events()
	require.Len(t, events, 1)
	require.Equal(t, StatusActive, events[0].Status)
	require.Equal(t, EventUpstreamHealthFailed, events[0].Type)

	notifications = reopened.Notifications(1)
	require.Len(t, notifications, 1)
	require.Equal(t, NotificationFailed, notifications[0].Status)
}

func TestManager_SendsToEveryConfiguredWebhookAndSanitizesPayload(t *testing.T) {
	t.Parallel()

	var received Message
	var receivedHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		require.NoError(t, json.Unmarshal(body, &received))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	cfg := testConfig()
	cfg.WebhookURLs = []string{server.URL}
	m, _ := newTestManager(t, cfg, &HTTPSender{})

	m.Raise(context.Background(), EventInput{
		Type: EventFilterUpdateFailed,
		Context: map[string]any{
			"failed_filters": []any{
				map[string]any{
					"url":   "https://user:super-secret@filter.example/list?token=query-secret",
					"error": `download failed: password=body-secret`,
				},
			},
			"note": "authorization: header-secret",
		},
	})
	m.DeliverPending(context.Background())

	require.Equal(t, "application/json", receivedHeaders.Get("Content-Type"))
	require.Equal(t, EventFilterUpdateFailed, received.EventType)
	require.Equal(t, PhaseFiring, received.Phase)
	require.False(t, received.OccurredAt.IsZero())

	payload, err := json.Marshal(received)
	require.NoError(t, err)
	text := string(payload)
	for _, secret := range []string{"super-secret", "query-secret", "body-secret", "header-secret"} {
		require.NotContains(t, text, secret)
	}
	require.Contains(t, text, "[REDACTED]")
}

func TestDiskMonitor_RaisesAndRecovers(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{}
	cfg := testConfig()
	cfg.Disk.MinFreeSpace = datasize.ByteSize(100)
	m, _ := newTestManager(t, cfg, sender)

	monitor := NewDiskMonitor(m)
	monitor.usage = func(string) (DiskUsage, error) {
		return DiskUsage{Free: 10, Total: 1000}, nil
	}
	monitor.Check(context.Background())

	events := m.Events()
	require.Len(t, events, 1)
	require.Equal(t, EventDiskSpaceLow, events[0].Type)
	require.Equal(t, uint64(10), events[0].Context["free_bytes"])

	monitor.usage = func(string) (DiskUsage, error) {
		return DiskUsage{Free: 900, Total: 1000}, nil
	}
	monitor.Check(context.Background())

	events = m.Events()
	require.Len(t, events, 1)
	require.Equal(t, StatusRecovered, events[0].Status)

	notifications := m.Notifications(0)
	require.Len(t, notifications, 2)
	require.Equal(t, PhaseFiring, notifications[0].Phase)
	require.Equal(t, PhaseRecovery, notifications[1].Phase)
}

func TestUpstreamMonitor_RequiresConsecutiveFailuresAndRecovers(t *testing.T) {
	t.Parallel()

	sender := &recordingSender{}
	cfg := testConfig()
	cfg.UpstreamHealth.FailureThreshold = 2
	m, _ := newTestManager(t, cfg, sender)

	var probes int
	monitor := NewUpstreamMonitor(
		m,
		func() []string { return []string{"127.0.0.1:53"} },
		func(context.Context, string) error {
			probes++
			return fmt.Errorf("timeout")
		},
	)

	monitor.Check(context.Background())
	require.Empty(t, m.Events())
	require.Equal(t, 1, probes)

	monitor.Check(context.Background())
	events := m.Events()
	require.Len(t, events, 1)
	require.Equal(t, EventUpstreamHealthFailed, events[0].Type)
	require.Equal(t, 1, events[0].Context["unhealthy_upstreams"])
	require.Equal(t, true, events[0].Context["all_upstreams_unavailable"])

	monitor.probe = func(context.Context, string) error { return nil }
	monitor.Check(context.Background())

	events = m.Events()
	require.Len(t, events, 1)
	require.Equal(t, StatusRecovered, events[0].Status)

	notifications := m.Notifications(0)
	require.Len(t, notifications, 2)
	require.Equal(t, PhaseFiring, notifications[0].Phase)
	require.Equal(t, PhaseRecovery, notifications[1].Phase)
}

func TestSanitizeContext_RedactsCommonSecrets(t *testing.T) {
	t.Parallel()

	input := map[string]any{
		"url":      "https://user:pass123@example.com/path?api_key=key123&q=dns",
		"error":    "failed with token=tok123",
		"nested":   []any{"authorization: Bearer bearer123"},
		"ordinary": "https://example.com/path?q=hello",
	}

	sanitized, ok := sanitizeContext(input).(map[string]any)
	require.True(t, ok)

	data, err := json.Marshal(sanitized)
	require.NoError(t, err)
	text := string(data)
	for _, secret := range []string{"pass123", "key123", "tok123", "bearer123"} {
		require.False(t, strings.Contains(text, secret), "secret %q leaked: %s", secret, text)
	}
	require.Contains(t, text, "example.com/path")
	require.Contains(t, text, "q=hello")
}
