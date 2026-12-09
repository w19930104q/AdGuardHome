package home

import (
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/alerts"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/c2h5oh/datasize"
)

type alertsToggleDTO struct {
	Enabled *bool `json:"enabled"`
}

type alertsUpstreamHealthDTO struct {
	Enabled              *bool `json:"enabled"`
	CheckIntervalSeconds int   `json:"check_interval_seconds"`
	FailureThreshold     int   `json:"failure_threshold"`
	TimeoutSeconds       int   `json:"timeout_seconds"`
}

type alertsDiskDTO struct {
	Enabled              *bool  `json:"enabled"`
	Path                 string `json:"path"`
	MinFreeSpace         string `json:"min_free_space"`
	MinFreeSpaceBytes    uint64 `json:"min_free_space_bytes,omitempty"`
	CheckIntervalSeconds int    `json:"check_interval_seconds"`
}

type alertsConfigDTO struct {
	Enabled                     *bool                    `json:"enabled"`
	WebhookURLs                 []string                 `json:"webhook_urls"`
	TimeoutSeconds              int                      `json:"timeout_seconds"`
	RateLimitIntervalSeconds    int                      `json:"rate_limit_interval_seconds"`
	MaxAttempts                 int                      `json:"max_attempts"`
	RetryInitialIntervalSeconds int                      `json:"retry_initial_interval_seconds"`
	RetryMaxIntervalSeconds     int                      `json:"retry_max_interval_seconds"`
	FilterUpdate                *alertsToggleDTO         `json:"filter_update"`
	UpstreamHealth              *alertsUpstreamHealthDTO `json:"upstream_health"`
	Disk                        *alertsDiskDTO           `json:"disk"`
}

func (web *webAPI) handleAlertsConfigGet(w http.ResponseWriter, r *http.Request) {
	mgr := globalContext.alerts
	if mgr == nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusServiceUnavailable, "alerts manager is not initialized")

		return
	}

	aghhttp.WriteJSONResponseOK(r.Context(), web.logger, w, r, alertsConfigToDTO(mgr.Config()))
}

func (web *webAPI) handleAlertsConfigPut(w http.ResponseWriter, r *http.Request) {
	mgr := globalContext.alerts
	if mgr == nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusServiceUnavailable, "alerts manager is not initialized")

		return
	}

	var req alertsConfigDTO
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusBadRequest, "invalid JSON: %s", err)

		return
	}

	next, err := alertsConfigFromDTO(mgr.Config(), &req)
	if err != nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusBadRequest, "%s", err)

		return
	}

	if err = mgr.UpdateConfig(next); err != nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusBadRequest, "invalid alerts configuration: %s", err)

		return
	}

	config.Lock()
	config.Alerts = next
	config.Unlock()

	// Persist the complete configuration through the existing modifier so
	// alerts settings survive restart and are included in the YAML file.
	web.confModifier.Apply(r.Context())

	aghhttp.WriteJSONResponseOK(r.Context(), web.logger, w, r, alertsConfigToDTO(mgr.Config()))
}

func (web *webAPI) handleAlertsEventsGet(w http.ResponseWriter, r *http.Request) {
	mgr := globalContext.alerts
	if mgr == nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusServiceUnavailable, "alerts manager is not initialized")

		return
	}

	records, err := mgr.DeliveryRecords(100)
	if err != nil {
		aghhttp.ErrorAndLog(r.Context(), web.logger, r, w, http.StatusInternalServerError, "reading alert records: %s", err)

		return
	}

	resp := struct {
		Events          []alerts.Event          `json:"events"`
		Notifications   []alerts.Notification   `json:"notifications"`
		DeliveryRecords []alerts.DeliveryRecord `json:"delivery_records"`
	}{
		Events:          mgr.Events(),
		Notifications:   mgr.Notifications(100),
		DeliveryRecords: records,
	}

	aghhttp.WriteJSONResponseOK(r.Context(), web.logger, w, r, resp)
}

func alertsConfigToDTO(cfg alerts.Config) alertsConfigDTO {
	dto := alertsConfigDTO{
		Enabled:                     cfg.Enabled,
		WebhookURLs:                 slices.Clone(cfg.WebhookURLs),
		TimeoutSeconds:              int(time.Duration(cfg.Timeout) / time.Second),
		RateLimitIntervalSeconds:    int(alerts.RateLimitInterval / time.Second),
		MaxAttempts:                 cfg.MaxAttempts,
		RetryInitialIntervalSeconds: int(time.Duration(cfg.RetryInitialInterval) / time.Second),
		RetryMaxIntervalSeconds:     int(time.Duration(cfg.RetryMaxInterval) / time.Second),
	}

	if cfg.FilterUpdate != nil {
		dto.FilterUpdate = &alertsToggleDTO{Enabled: cfg.FilterUpdate.Enabled}
	}

	if cfg.UpstreamHealth != nil {
		dto.UpstreamHealth = &alertsUpstreamHealthDTO{
			Enabled:              cfg.UpstreamHealth.Enabled,
			CheckIntervalSeconds: int(time.Duration(cfg.UpstreamHealth.CheckInterval) / time.Second),
			FailureThreshold:     cfg.UpstreamHealth.FailureThreshold,
			TimeoutSeconds:       int(time.Duration(cfg.UpstreamHealth.Timeout) / time.Second),
		}
	}

	if cfg.Disk != nil {
		dto.Disk = &alertsDiskDTO{
			Enabled:              cfg.Disk.Enabled,
			Path:                 cfg.Disk.Path,
			MinFreeSpace:         cfg.Disk.MinFreeSpace.String(),
			MinFreeSpaceBytes:    cfg.Disk.MinFreeSpace.Bytes(),
			CheckIntervalSeconds: int(time.Duration(cfg.Disk.CheckInterval) / time.Second),
		}
	}

	return dto
}

func alertsConfigFromDTO(current alerts.Config, req *alertsConfigDTO) (*alerts.Config, error) {
	next := current

	applyAlertsTopLevelDTO(&next, req)
	applyAlertsFilterDTO(&next, current, req)
	applyAlertsUpstreamDTO(&next, current, req)
	if req.Disk != nil {
		diskCfg, err := alertsDiskFromDTO(current.Disk, req.Disk)
		if err != nil {
			return nil, err
		}
		next.Disk = diskCfg
	}

	return alerts.NormalizeConfig(&next), nil
}

func applyAlertsTopLevelDTO(next *alerts.Config, req *alertsConfigDTO) {
	if req.Enabled != nil {
		next.Enabled = req.Enabled
	}
	if req.WebhookURLs != nil {
		next.WebhookURLs = slices.Clone(req.WebhookURLs)
	}
	if req.TimeoutSeconds > 0 {
		next.Timeout = secondsDuration(req.TimeoutSeconds)
	}
	if req.MaxAttempts > 0 {
		next.MaxAttempts = req.MaxAttempts
	}
	if req.RetryInitialIntervalSeconds > 0 {
		next.RetryInitialInterval = secondsDuration(req.RetryInitialIntervalSeconds)
	}
	if req.RetryMaxIntervalSeconds > 0 {
		next.RetryMaxInterval = secondsDuration(req.RetryMaxIntervalSeconds)
	}
}

func applyAlertsFilterDTO(next *alerts.Config, current alerts.Config, req *alertsConfigDTO) {
	if req.FilterUpdate == nil {
		return
	}

	filter := &alerts.FilterUpdateConfig{}
	if current.FilterUpdate != nil {
		*filter = *current.FilterUpdate
	}
	if req.FilterUpdate.Enabled != nil {
		filter.Enabled = req.FilterUpdate.Enabled
	}
	next.FilterUpdate = filter
}

func applyAlertsUpstreamDTO(next *alerts.Config, current alerts.Config, req *alertsConfigDTO) {
	if req.UpstreamHealth == nil {
		return
	}

	upstreamCfg := &alerts.UpstreamHealthConfig{}
	if current.UpstreamHealth != nil {
		*upstreamCfg = *current.UpstreamHealth
	}
	if req.UpstreamHealth.Enabled != nil {
		upstreamCfg.Enabled = req.UpstreamHealth.Enabled
	}
	if req.UpstreamHealth.CheckIntervalSeconds > 0 {
		upstreamCfg.CheckInterval = secondsDuration(req.UpstreamHealth.CheckIntervalSeconds)
	}
	if req.UpstreamHealth.FailureThreshold > 0 {
		upstreamCfg.FailureThreshold = req.UpstreamHealth.FailureThreshold
	}
	if req.UpstreamHealth.TimeoutSeconds > 0 {
		upstreamCfg.Timeout = secondsDuration(req.UpstreamHealth.TimeoutSeconds)
	}
	next.UpstreamHealth = upstreamCfg
}

func alertsDiskFromDTO(current *alerts.DiskConfig, req *alertsDiskDTO) (*alerts.DiskConfig, error) {
	diskCfg := &alerts.DiskConfig{}
	if current != nil {
		*diskCfg = *current
	}
	if req.Enabled != nil {
		diskCfg.Enabled = req.Enabled
	}
	diskCfg.Path = req.Path
	if req.CheckIntervalSeconds > 0 {
		diskCfg.CheckInterval = secondsDuration(req.CheckIntervalSeconds)
	}
	if req.MinFreeSpace != "" {
		var threshold datasize.ByteSize
		if err := threshold.UnmarshalText([]byte(req.MinFreeSpace)); err != nil {
			return nil, errInvalidDiskThreshold(err)
		}
		diskCfg.MinFreeSpace = threshold
	} else if req.MinFreeSpaceBytes > 0 {
		diskCfg.MinFreeSpace = datasize.ByteSize(req.MinFreeSpaceBytes)
	}

	return diskCfg, nil
}

func secondsDuration(seconds int) timeutil.Duration {
	return timeutil.Duration(time.Duration(seconds) * time.Second)
}

func errInvalidDiskThreshold(err error) error {
	return &invalidAlertsConfigError{msg: "invalid disk.min_free_space", err: err}
}

type invalidAlertsConfigError struct {
	msg string
	err error
}

func (e *invalidAlertsConfigError) Error() string {
	return e.msg + ": " + e.err.Error()
}

func (e *invalidAlertsConfigError) Unwrap() error {
	return e.err
}
