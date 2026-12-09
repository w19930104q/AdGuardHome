package alerts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	stateFileName  = "state.json"
	recordFileName = "delivery.log.jsonl"
	recordLimit    = 200
)

// PersistedState is the durable event and notification outbox state.
type PersistedState struct {
	Events        map[string]*Event    `json:"events"`
	Notifications []*Notification      `json:"notifications"`
	LastAlertAt   map[string]time.Time `json:"last_alert_at,omitempty"`
}

// DeliveryRecord is an append-only audit record for one delivery lifecycle
// event.
type DeliveryRecord struct {
	Time           time.Time `json:"time"`
	NotificationID string    `json:"notification_id"`
	EventType      EventType `json:"event_type"`
	Phase          Phase     `json:"phase"`
	TargetHost     string    `json:"target_host"`
	Attempt        int       `json:"attempt,omitempty"`
	Event          string    `json:"event"`
	Error          string    `json:"error,omitempty"`
}

// Store persists state atomically and appends delivery audit records.
type Store struct {
	dir       string
	statePath string
	logPath   string
}

// OpenStore opens or creates the alert data directory.
func OpenStore(dataDir string) (s *Store, err error) {
	if err = os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating alerts data directory %q: %w", dataDir, err)
	}

	s = &Store{
		dir:       dataDir,
		statePath: filepath.Join(dataDir, stateFileName),
		logPath:   filepath.Join(dataDir, recordFileName),
	}

	return s, nil
}

// LoadState reads persisted state.  A missing state file is not an error.
func (s *Store) LoadState() (state *PersistedState, err error) {
	data, err := os.ReadFile(s.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return newPersistedState(), nil
		}

		return nil, fmt.Errorf("reading alert state: %w", err)
	}

	state = newPersistedState()
	if err = json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("parsing alert state: %w", err)
	}
	if state.Events == nil {
		state.Events = make(map[string]*Event)
	}
	if state.LastAlertAt == nil {
		state.LastAlertAt = make(map[string]time.Time)
	}

	return state, nil
}

// SaveState writes state atomically.
func (s *Store) SaveState(state *PersistedState) (err error) {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding alert state: %w", err)
	}

	tmp, err := os.CreateTemp(s.dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary alert state: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("writing alert state: %w", err)
	}
	if err = tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("setting alert state permissions: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("closing alert state: %w", err)
	}
	if err = os.Rename(tmpName, s.statePath); err != nil {
		return fmt.Errorf("replacing alert state: %w", err)
	}

	return nil
}

// AppendRecord appends one delivery audit record.
func (s *Store) AppendRecord(record DeliveryRecord) (err error) {
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encoding delivery record: %w", err)
	}
	data = append(data, '\n')

	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("opening delivery log: %w", err)
	}
	defer func() { _ = f.Close() }()

	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("writing delivery log: %w", err)
	}

	return nil
}

// ReadRecords returns the most recent delivery records, oldest first.
func (s *Store) ReadRecords(limit int) (records []DeliveryRecord, err error) {
	data, err := os.ReadFile(s.logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}

		return nil, fmt.Errorf("reading delivery log: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}

	records = make([]DeliveryRecord, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record DeliveryRecord
		if err = json.Unmarshal([]byte(line), &record); err != nil {
			return nil, fmt.Errorf("parsing delivery record: %w", err)
		}
		records = append(records, record)
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].Time.Before(records[j].Time)
	})

	return records, nil
}

func newPersistedState() *PersistedState {
	return &PersistedState{
		Events:      make(map[string]*Event),
		LastAlertAt: make(map[string]time.Time),
	}
}
