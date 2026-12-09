package home

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/home/confighistory"
)

// configHistoryEntryResponse is one configuration history list item.
type configHistoryEntryResponse struct {
	ID        string                  `json:"id"`
	Time      aghhttp.JSONTime        `json:"time"`
	Operation confighistory.Operation `json:"operation"`
}

// rollbackConfigRequest is the request for rolling back the configuration.
type rollbackConfigRequest struct {
	ID string `json:"id"`
}

// handleGetConfigHistory returns metadata of stored configuration snapshots.
func (web *webAPI) handleGetConfigHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if configHistoryStore == nil {
		aghhttp.ErrorAndLog(
			ctx,
			web.logger,
			r,
			w,
			http.StatusServiceUnavailable,
			"config history is not initialized",
		)

		return
	}

	entries, err := configHistoryStore.List(ctx)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, web.logger, r, w, http.StatusInternalServerError, "%s", err)

		return
	}

	resp := make([]configHistoryEntryResponse, 0, len(entries))
	for _, entry := range entries {
		resp = append(resp, configHistoryEntryResponse{
			ID:        entry.ID,
			Time:      aghhttp.JSONTime(entry.Time),
			Operation: entry.Operation,
		})
	}

	aghhttp.WriteJSONResponseOK(ctx, web.logger, w, r, resp)
}

// handleRollbackConfig restores a stored configuration snapshot.
func (web *webAPI) handleRollbackConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if configHistoryStore == nil {
		aghhttp.ErrorAndLog(
			ctx,
			web.logger,
			r,
			w,
			http.StatusServiceUnavailable,
			"config history is not initialized",
		)

		return
	}

	req := &rollbackConfigRequest{}
	err := json.NewDecoder(r.Body).Decode(req)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, web.logger, r, w, http.StatusBadRequest, "decoding request: %s", err)

		return
	}

	entry, err := web.rollbackConfig(ctx, req.ID)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errInvalidConfigHistoryRequest) {
			code = http.StatusBadRequest
		}

		aghhttp.ErrorAndLog(ctx, web.logger, r, w, code, "%s", err)

		return
	}

	aghhttp.WriteJSONResponseOK(ctx, web.logger, w, r, configHistoryEntryResponse{
		ID:        entry.ID,
		Time:      aghhttp.JSONTime(entry.Time),
		Operation: entry.Operation,
	})
}
