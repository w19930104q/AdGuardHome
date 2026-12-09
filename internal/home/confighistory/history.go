// Package confighistory stores complete configuration snapshots made by the
// web administration API.
package confighistory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/google/renameio/v2/maybe"
)

const (
	// DefaultRetention is the default age of a configuration snapshot that is
	// kept on disk.
	DefaultRetention = 30 * timeutil.Day

	// DefaultMaxEntries is the default maximum number of stored snapshots.
	DefaultMaxEntries = 100

	// dirName is the name of the history directory under the application data
	// directory.
	dirName = "config-history"

	// suffix is the suffix of every snapshot file.
	suffix = ".yaml"
)

// Operation describes why a configuration snapshot was created.
type Operation string

const (
	// OperationSave means that the snapshot was created by a normal backend
	// configuration save.
	OperationSave Operation = "save"

	// OperationRollback means that the snapshot was created while applying a
	// rollback to another snapshot.
	OperationRollback Operation = "rollback"
)

// Entry is the metadata of one configuration snapshot.
type Entry struct {
	// ID is the unique identifier of the snapshot.
	ID string `json:"id"`

	// Time is the time when the snapshot was created.
	Time time.Time `json:"time"`

	// Operation is the operation that created the snapshot.
	Operation Operation `json:"operation"`
}

// Config contains the configuration of the history storage.
type Config struct {
	// DataDir is the application data directory.
	DataDir string

	// Retention is how long snapshots are kept.
	Retention time.Duration

	// MaxEntries is the maximum number of snapshots kept after age-based
	// cleanup.
	MaxEntries int

	// Now returns the current time.  If nil, [time.Now] is used.
	Now func() time.Time
}

// History stores complete configuration snapshots in a dedicated persistent
// directory.
type History struct {
	mu         sync.RWMutex
	dir        string
	now        func() time.Time
	retention  time.Duration
	maxEntries int
}

// New validates c and returns a ready history storage.
func New(c *Config) (h *History, err error) {
	if c == nil {
		return nil, errors.Error("config is nil")
	}
	if c.DataDir == "" {
		return nil, errors.Error("data directory is empty")
	}

	retention := c.Retention
	if retention <= 0 {
		retention = DefaultRetention
	}

	maxEntries := c.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}

	now := c.Now
	if now == nil {
		now = time.Now
	}

	h = &History{
		dir:        filepath.Join(c.DataDir, dirName),
		now:        now,
		retention:  retention,
		maxEntries: maxEntries,
	}

	err = os.MkdirAll(h.dir, aghos.DefaultPermDir)
	if err != nil {
		return nil, fmt.Errorf("creating config history directory: %w", err)
	}

	return h, nil
}

// SetRetention updates the retention duration and maximum snapshot count.
// Non-positive values are replaced by the corresponding defaults.
func (h *History) SetRetention(retention time.Duration, maxEntries int) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if retention <= 0 {
		retention = DefaultRetention
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}

	h.retention = retention
	h.maxEntries = maxEntries
}

// Save writes data as a new complete configuration snapshot and removes
// snapshots that exceed the configured retention and count limits.
func (h *History) Save(ctx context.Context, data []byte, op Operation) (entry Entry, err error) {
	if op != OperationSave && op != OperationRollback {
		return Entry{}, fmt.Errorf("unknown config history operation %q", op)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.now().UTC()
	id, err := newID(now, op)
	if err != nil {
		return Entry{}, fmt.Errorf("generating config history id: %w", err)
	}

	path := filepath.Join(h.dir, id+suffix)
	err = maybe.WriteFile(path, data, aghos.DefaultPermFile)
	if err != nil {
		return Entry{}, fmt.Errorf("writing config history snapshot: %w", err)
	}

	entry = Entry{ID: id, Time: now, Operation: op}

	err = h.prune(now)
	if err != nil {
		return entry, err
	}

	return entry, nil
}

// List returns snapshot metadata in chronological order, newest last.
func (h *History) List(ctx context.Context) (entries []Entry, err error) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	names, err := os.ReadDir(h.dir)
	if err != nil {
		return nil, fmt.Errorf("reading config history directory: %w", err)
	}

	entries = make([]Entry, 0, len(names))
	for _, name := range names {
		if name.IsDir() {
			continue
		}

		entry, ok := entryFromFileName(name.Name())
		if !ok {
			continue
		}

		entries = append(entries, entry)
	}

	slices.SortFunc(entries, func(a, b Entry) int { return a.Time.Compare(b.Time) })

	return entries, nil
}

// Read returns the complete configuration stored in snapshot id.
func (h *History) Read(ctx context.Context, id string) (data []byte, err error) {
	if !validID(id) {
		return nil, errors.Error("invalid config history id")
	}

	h.mu.RLock()
	defer h.mu.RUnlock()

	// #nosec G304 -- id is validated to contain only its own filename tokens.
	data, err = os.ReadFile(filepath.Join(h.dir, id+suffix))
	if err != nil {
		return nil, err
	}

	return data, nil
}

// prune removes snapshots older than retention and, if there are still too
// many snapshots, removes the oldest ones until maxEntries remains.
func (h *History) prune(now time.Time) (err error) {
	names, err := os.ReadDir(h.dir)
	if err != nil {
		return fmt.Errorf("reading config history directory: %w", err)
	}

	entries := make([]Entry, 0, len(names))
	for _, name := range names {
		if name.IsDir() {
			continue
		}

		entry, ok := entryFromFileName(name.Name())
		if ok {
			entries = append(entries, entry)
		}
	}

	slices.SortFunc(entries, func(a, b Entry) int { return a.Time.Compare(b.Time) })

	cutoff := now.Add(-h.retention)
	entries = slices.DeleteFunc(entries, func(e Entry) bool { return e.Time.Before(cutoff) })

	removeCount := len(entries) - h.maxEntries
	if removeCount <= 0 {
		return nil
	}

	for _, entry := range entries[:removeCount] {
		path := filepath.Join(h.dir, entry.ID+suffix)
		removeErr := os.Remove(path)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.WithDeferred(err, fmt.Errorf("removing old config history snapshot: %w", removeErr))
		}
	}

	return err
}

// newID returns a sortable timestamp-based identifier with random bytes to
// distinguish snapshots created during the same millisecond.
func newID(t time.Time, op Operation) (id string, err error) {
	var random [4]byte
	_, err = rand.Read(random[:])
	if err != nil {
		return "", err
	}

	return t.UTC().Format("20060102T150405.000000000Z") + "-" + string(op) + "-" +
		hex.EncodeToString(random[:]), nil
}

// validID reports whether id is safe to use as a snapshot file name.
func validID(id string) (ok bool) {
	if id == "" || strings.ContainsAny(id, `/\.`) || filepath.Base(id) != id {
		return false
	}

	return true
}

// entryFromFileName parses a snapshot file name.
func entryFromFileName(name string) (entry Entry, ok bool) {
	if filepath.Ext(name) != suffix {
		return Entry{}, false
	}

	id := strings.TrimSuffix(name, suffix)
	if !validID(id) {
		return Entry{}, false
	}

	parts := strings.Split(id, "-")
	if len(parts) != 3 {
		return Entry{}, false
	}

	t, err := time.Parse("20060102T150405.000000000Z", parts[0])
	if err != nil {
		return Entry{}, false
	}

	op := Operation(parts[1])
	if op != OperationSave && op != OperationRollback {
		return Entry{}, false
	}

	return Entry{ID: id, Time: t.UTC(), Operation: op}, true
}
