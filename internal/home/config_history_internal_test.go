package home

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/home/confighistory"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyConfigHistoryDefaults(t *testing.T) {
	t.Parallel()

	conf := &configHistorySettings{}
	applyConfigHistoryDefaults(conf)

	assert.Equal(t, uint(30), conf.RetentionDays)
	assert.Equal(t, uint(100), conf.MaxEntries)

	conf = &configHistorySettings{RetentionDays: 7, MaxEntries: 25}
	applyConfigHistoryDefaults(conf)

	assert.Equal(t, uint(7), conf.RetentionDays)
	assert.Equal(t, uint(25), conf.MaxEntries)
}

func TestWebAPIHandleGetConfigHistory(t *testing.T) {
	t.Parallel()

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	previousStore := configHistoryStore
	t.Cleanup(func() { configHistoryStore = previousStore })

	store, err := confighistory.New(&confighistory.Config{
		DataDir: t.TempDir(),
		Now:     func() time.Time { return time.Unix(100, 0).UTC() },
	})
	require.NoError(t, err)

	entry, err := store.Save(ctx, []byte("config"), confighistory.OperationSave)
	require.NoError(t, err)

	configHistoryStore = store
	web := newTestWeb(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/control/config_history", nil)
	rec := httptest.NewRecorder()
	web.handleGetConfigHistory(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var got []configHistoryEntryResponse
	err = json.NewDecoder(rec.Body).Decode(&got)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, entry.ID, got[0].ID)
	assert.Equal(t, confighistory.OperationSave, got[0].Operation)
}
