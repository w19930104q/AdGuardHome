package alerts

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

// Manager owns event state, rate limiting, the persistent outbox, and the
// asynchronous webhook worker.  Its event methods perform only local state
// work and never perform HTTP requests on the caller's goroutine.
type Manager struct {
	logger  *slog.Logger
	store   *Store
	sender  Sender
	workDir string

	cfgMu sync.RWMutex
	cfg   *Config

	mu    sync.Mutex
	state *PersistedState

	wake chan struct{}
	now  func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	closeOnce sync.Once
}

// NewManager creates a Manager and loads persisted state from
// <workDir>/data/alerts.
func NewManager(logger *slog.Logger, cfg *Config, workDir string) (m *Manager, err error) {
	if logger == nil {
		logger = slog.Default()
	}

	cfg = NormalizeConfig(cfg)
	if err = cfg.Validate(); err != nil {
		return nil, err
	}

	stateDir := filepath.Join(workDir, "data", "alerts")
	store, err := OpenStore(stateDir)
	if err != nil {
		return nil, err
	}

	state, err := store.LoadState()
	if err != nil {
		return nil, err
	}

	now := time.Now
	for _, n := range state.Notifications {
		if n.Status == NotificationQueued || n.Status == NotificationSending {
			n.Status = NotificationQueued
			n.NextAttemptAt = now()
		}
	}

	m = &Manager{
		logger: logger.With(slogutil.KeyPrefix, "alerts"),
		store:  store,
		sender: &HTTPSender{
			Client: nil,
			Logger: logger,
		},
		cfg:     cfg,
		state:   state,
		wake:    make(chan struct{}, 1),
		now:     now,
		workDir: workDir,
	}

	if err = m.store.SaveState(m.state); err != nil {
		return nil, err
	}

	return m, nil
}

// Start starts the delivery worker.
func (m *Manager) Start(parent context.Context) {
	m.ctx, m.cancel = context.WithCancel(parent)
	m.wg.Add(1)
	go m.runWorker()
	m.signal()
}

// Context returns the manager's lifecycle context.  It is valid after Start.
func (m *Manager) Context() context.Context {
	if m.ctx == nil {
		return context.Background()
	}

	return m.ctx
}

func (m *Manager) workDirectory() string {
	if m.workDir == "" {
		return "."
	}

	return m.workDir
}

// Close stops the worker and waits for an in-flight delivery to finish.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
		m.wg.Wait()
	})

	return nil
}

// Config returns a copy of the current configuration.
func (m *Manager) Config() Config {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()

	return *m.cfg
}

// UpdateConfig validates and replaces the runtime configuration.
func (m *Manager) UpdateConfig(cfg *Config) (err error) {
	cfg = NormalizeConfig(cfg)
	if err = cfg.Validate(); err != nil {
		return err
	}

	m.cfgMu.Lock()
	m.cfg = cfg
	m.cfgMu.Unlock()

	m.signal()
	return nil
}

// SetSender replaces the webhook sender.  It is intended for tests.
func (m *Manager) SetSender(sender Sender) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sender = sender
}

// Raise records an active condition and enqueues a rate-limited firing
// notification when appropriate.
func (m *Manager) Raise(_ context.Context, input EventInput) {
	cfg := m.currentConfig()
	if !m.eventTypeEnabled(cfg, input.Type) || len(cfg.WebhookURLs) == 0 {
		return
	}

	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	key := input.Key
	if key == "" {
		key = string(input.Type)
	}

	ev := m.state.Events[key]
	if ev == nil || ev.Status == StatusRecovered {
		ev = &Event{
			ID:        newID("evt"),
			Key:       key,
			Type:      input.Type,
			Status:    StatusActive,
			FirstSeen: now,
		}
		m.state.Events[key] = ev
	}

	ev.Type = input.Type
	ev.Status = StatusActive
	ev.LastSeen = now
	ev.Count++
	if input.Context != nil {
		ev.Context = sanitizeContext(input.Context).(map[string]any)
	}
	if input.Error != "" {
		ev.LastError = redactString(input.Error)
	}

	typeKey := string(input.Type)
	lastSent := m.state.LastAlertAt[typeKey]
	if lastSent.IsZero() || now.Sub(lastSent) >= RateLimitInterval {
		ev.LastAlertAt = now
		m.state.LastAlertAt[typeKey] = now
		m.enqueueLocked(ev, PhaseFiring, now, cfg)
	}

	m.persistLocked("raising event")
	m.signalLocked()
}

// Recover marks the event with the given type recovered and enqueues a
// recovery notification.  Recovery notifications are not rate-limited.
func (m *Manager) Recover(_ context.Context, typ EventType, details map[string]any) {
	cfg := m.currentConfig()
	if !m.eventTypeEnabled(cfg, typ) || len(cfg.WebhookURLs) == 0 {
		return
	}

	now := m.now()
	key := string(typ)
	m.mu.Lock()
	defer m.mu.Unlock()

	ev := m.state.Events[key]
	if ev == nil || ev.Status != StatusActive {
		return
	}

	recoveredAt := now
	ev.Status = StatusRecovered
	ev.RecoveredAt = &recoveredAt
	ev.LastSeen = now
	if details != nil {
		ev.Context = sanitizeContext(details).(map[string]any)
	}

	m.enqueueLocked(ev, PhaseRecovery, now, cfg)
	m.persistLocked("recovering event")
	m.signalLocked()
}

// Events returns current events sorted by first-seen time.
func (m *Manager) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()

	events := make([]Event, 0, len(m.state.Events))
	for _, ev := range m.state.Events {
		events = append(events, *ev)
	}

	sortEvents(events)
	return events
}

// Notifications returns the most recent notification records.
func (m *Manager) Notifications(limit int) []Notification {
	m.mu.Lock()
	defer m.mu.Unlock()

	total := len(m.state.Notifications)
	start := 0
	if limit > 0 && total > limit {
		start = total - limit
	}

	out := make([]Notification, 0, total-start)
	for _, n := range m.state.Notifications[start:] {
		out = append(out, *n)
	}

	return out
}

// DeliveryRecords returns recent append-only delivery audit records.
func (m *Manager) DeliveryRecords(limit int) ([]DeliveryRecord, error) {
	return m.store.ReadRecords(limit)
}

// DeliverPending runs one delivery pass.  It is primarily useful in tests and
// for immediate manual flushing.
func (m *Manager) DeliverPending(ctx context.Context) {
	m.processDue(ctx)
}

func (m *Manager) runWorker() {
	defer m.wg.Done()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-m.wake:
			m.processDue(m.ctx)
		case <-ticker.C:
			m.processDue(m.ctx)
		}
	}
}

func (m *Manager) processDue(ctx context.Context) {
	for {
		n := m.claimDue()
		if n == nil {
			return
		}

		m.deliverOne(ctx, n)
	}
}

func (m *Manager) claimDue() *Notification {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, n := range m.state.Notifications {
		if n.Status != NotificationQueued {
			continue
		}
		if n.Attempts >= n.MaxAttempts {
			continue
		}
		if n.NextAttemptAt.After(now) {
			continue
		}

		n.Status = NotificationSending
		n.Attempts++
		n.UpdatedAt = now
		m.persistLocked("claiming notification")

		return n
	}

	return nil
}

func (m *Manager) deliverOne(ctx context.Context, n *Notification) {
	cfg := m.currentConfig()
	timeout := time.Duration(cfg.Timeout)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	err := m.sender.Send(sendCtx, n.TargetURL, &n.Payload)
	cancel()

	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	n.UpdatedAt = now
	if err == nil {
		deliveredAt := now
		n.Status = NotificationSucceeded
		n.LastError = ""
		n.DeliveredAt = &deliveredAt
		m.appendRecordLocked(DeliveryRecord{
			Time:           now,
			NotificationID: n.ID,
			EventType:      n.EventType,
			Phase:          n.Phase,
			TargetHost:     n.TargetHost,
			Attempt:        n.Attempts,
			Event:          "delivered",
		})
		m.persistLocked("marking notification delivered")
		m.logger.DebugContext(ctx, "alert webhook delivered",
			"event_type", n.EventType,
			"phase", n.Phase,
			"target_host", n.TargetHost,
			"attempt", n.Attempts,
		)

		return
	}

	n.LastError = redactString(err.Error())
	m.appendRecordLocked(DeliveryRecord{
		Time:           now,
		NotificationID: n.ID,
		EventType:      n.EventType,
		Phase:          n.Phase,
		TargetHost:     n.TargetHost,
		Attempt:        n.Attempts,
		Event:          "attempt_failed",
		Error:          n.LastError,
	})

	if n.Attempts >= n.MaxAttempts {
		n.Status = NotificationFailed
		m.appendRecordLocked(DeliveryRecord{
			Time:           now,
			NotificationID: n.ID,
			EventType:      n.EventType,
			Phase:          n.Phase,
			TargetHost:     n.TargetHost,
			Attempt:        n.Attempts,
			Event:          "permanently_failed",
			Error:          n.LastError,
		})
		m.persistLocked("marking notification permanently failed")
		m.logger.ErrorContext(ctx, "alert webhook delivery failed after retries",
			"event_type", n.EventType,
			"phase", n.Phase,
			"target_host", n.TargetHost,
			"attempts", n.Attempts,
			slogutil.KeyError, err,
		)

		return
	}

	n.Status = NotificationQueued
	n.NextAttemptAt = now.Add(m.retryBackoffLocked(cfg, n.Attempts))
	m.persistLocked("scheduling notification retry")
	m.logger.WarnContext(ctx, "alert webhook delivery failed; retry scheduled",
		"event_type", n.EventType,
		"phase", n.Phase,
		"target_host", n.TargetHost,
		"attempt", n.Attempts,
		"next_attempt_at", n.NextAttemptAt,
		slogutil.KeyError, err,
	)
}

func (m *Manager) enqueueLocked(ev *Event, phase Phase, now time.Time, cfg Config) {
	targets := append([]string(nil), cfg.WebhookURLs...)
	if len(targets) == 0 {
		m.logger.DebugContext(context.Background(), "alert event has no webhook targets",
			"event_type", ev.Type,
			"phase", phase,
		)

		return
	}

	for _, target := range targets {
		n := &Notification{
			ID:            newID("ntf"),
			EventKey:      ev.Key,
			EventType:     ev.Type,
			Phase:         phase,
			TargetURL:     target,
			TargetHost:    targetHost(target),
			Status:        NotificationQueued,
			MaxAttempts:   cfg.MaxAttempts,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		n.Payload = *NewMessage(ev, phase, now, n.ID)
		m.state.Notifications = append(m.state.Notifications, n)
		m.appendRecordLocked(DeliveryRecord{
			Time:           now,
			NotificationID: n.ID,
			EventType:      n.EventType,
			Phase:          n.Phase,
			TargetHost:     n.TargetHost,
			Event:          "queued",
		})
	}

	m.pruneNotificationsLocked()
}

func (m *Manager) pruneNotificationsLocked() {
	if len(m.state.Notifications) <= recordLimit {
		return
	}

	kept := m.state.Notifications[:0]
	terminal := 0
	for _, n := range m.state.Notifications {
		if n.Status == NotificationSucceeded || n.Status == NotificationFailed {
			terminal++
			if terminal > recordLimit {
				continue
			}
		}
		kept = append(kept, n)
	}
	m.state.Notifications = kept
}

func (m *Manager) retryBackoffLocked(cfg Config, attempt int) time.Duration {
	initial := time.Duration(cfg.RetryInitialInterval)
	if initial <= 0 {
		initial = time.Second
	}
	maxDelay := time.Duration(cfg.RetryMaxInterval)
	if maxDelay <= 0 {
		maxDelay = 5 * time.Minute
	}

	backoff := initial * time.Duration(1<<max(0, attempt-1))
	if backoff <= 0 || backoff > maxDelay {
		return maxDelay
	}

	return backoff
}

func (m *Manager) currentConfig() Config {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()

	return *m.cfg
}

func (m *Manager) eventTypeEnabled(cfg Config, typ EventType) bool {
	if !cfg.IsEnabled() {
		return false
	}

	switch typ {
	case EventFilterUpdateFailed:
		return cfg.FilterUpdatesEnabled()
	case EventUpstreamHealthFailed:
		return cfg.UpstreamHealthEnabled()
	case EventDiskSpaceLow:
		return cfg.DiskEnabled()
	default:
		return true
	}
}

func (m *Manager) persistLocked(action string) {
	if err := m.store.SaveState(m.state); err != nil {
		m.logger.ErrorContext(context.Background(), "failed to persist alert state",
			"action", action,
			slogutil.KeyError, err,
		)
	}
}

func (m *Manager) appendRecordLocked(record DeliveryRecord) {
	if err := m.store.AppendRecord(record); err != nil {
		m.logger.ErrorContext(context.Background(), "failed to append alert delivery record",
			"notification_id", record.NotificationID,
			slogutil.KeyError, err,
		)
	}
}

func (m *Manager) signal() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) signalLocked() {
	m.signal()
}

func sortEvents(events []Event) {
	for i := 1; i < len(events); i++ {
		for j := i; j > 0 && events[j-1].FirstSeen.After(events[j].FirstSeen); j-- {
			events[j-1], events[j] = events[j], events[j-1]
		}
	}
}
