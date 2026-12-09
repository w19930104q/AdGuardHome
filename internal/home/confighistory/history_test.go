package confighistory

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHistorySaveListReadAndPrune(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	now := base

	h, err := New(&Config{
		DataDir:    t.TempDir(),
		Retention:  3 * time.Hour,
		MaxEntries: 2,
		Now:        func() time.Time { return now },
	})
	require.NoError(t, err)

	first, err := h.Save(ctx, []byte("first"), OperationSave)
	require.NoError(t, err)

	now = base.Add(time.Hour)
	second, err := h.Save(ctx, []byte("second"), OperationSave)
	require.NoError(t, err)

	now = base.Add(2 * time.Hour)
	third, err := h.Save(ctx, []byte("third"), OperationRollback)
	require.NoError(t, err)

	entries, err := h.List(ctx)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.Equal(t, second.ID, entries[0].ID)
	assert.Equal(t, third.ID, entries[1].ID)
	assert.Equal(t, OperationRollback, entries[1].Operation)

	data, err := h.Read(ctx, third.ID)
	require.NoError(t, err)
	assert.Equal(t, []byte("third"), data)

	_, err = h.Read(ctx, first.ID)
	assert.ErrorIs(t, err, os.ErrNotExist)

	now = base.Add(6 * time.Hour)
	fourth, err := h.Save(ctx, []byte("fourth"), OperationSave)
	require.NoError(t, err)

	entries, err = h.List(ctx)
	require.NoError(t, err)
	require.Equal(t, []Entry{fourth}, entries)
}

func TestHistoryConcurrentSaveKeepsEverySnapshot(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var n atomic.Uint64

	h, err := New(&Config{
		DataDir:    t.TempDir(),
		Retention:  time.Hour,
		MaxEntries: 1000,
		Now: func() time.Time {
			return base.Add(time.Duration(n.Add(1)) * time.Millisecond)
		},
	})
	require.NoError(t, err)

	const count = 50
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()

			_, err := h.Save(ctx, []byte("config"), OperationSave)
			errs <- err
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}

	entries, err := h.List(ctx)
	require.NoError(t, err)
	assert.Len(t, entries, count)
}

func TestHistoryReadRejectsUnsafeID(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	h, err := New(&Config{DataDir: t.TempDir()})
	require.NoError(t, err)

	for _, id := range []string{"../AdGuardHome.yaml", "a/b", "", "."} {
		t.Run(id, func(t *testing.T) {
			_, err := h.Read(ctx, id)
			assert.Error(t, err)
		})
	}
}

func TestHistoryPersistsAcrossInstances(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	dataDir := t.TempDir()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	first, err := New(&Config{DataDir: dataDir, Now: func() time.Time { return now }})
	require.NoError(t, err)

	entry, err := first.Save(ctx, []byte("persisted"), OperationSave)
	require.NoError(t, err)

	second, err := New(&Config{DataDir: dataDir, Now: func() time.Time { return now }})
	require.NoError(t, err)

	entries, err := second.List(ctx)
	require.NoError(t, err)
	require.Equal(t, []Entry{entry}, entries)

	data, err := second.Read(ctx, entry.ID)
	require.NoError(t, err)
	assert.Equal(t, []byte("persisted"), data)

}

func TestHistorySetRetentionUsesDefaults(t *testing.T) {
	t.Parallel()

	h, err := New(&Config{DataDir: t.TempDir()})
	require.NoError(t, err)

	h.SetRetention(0, 0)

	assert.Equal(t, DefaultRetention, h.retention)
	assert.Equal(t, DefaultMaxEntries, h.maxEntries)
}

func TestHistorySaveStoresCompleteConfiguration(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	configuration := []byte("dns:\n  port: 53\n")
	h, err := New(&Config{DataDir: t.TempDir()})
	require.NoError(t, err)

	entry, err := h.Save(ctx, configuration, OperationSave)
	require.NoError(t, err)

	data, err := h.Read(ctx, entry.ID)
	require.NoError(t, err)
	assert.Equal(t, configuration, data)
}

const testTimeout = 5 * time.Second
