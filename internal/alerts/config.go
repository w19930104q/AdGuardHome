// Package alerts implements persistent event state, deduplication, and
// asynchronous webhook delivery for operational alerts.
package alerts

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/c2h5oh/datasize"
)

// RateLimitInterval is the maximum frequency of repeated firing
// notifications for the same event type.
const RateLimitInterval = 5 * time.Minute

// Config is the on-disk alerting configuration.
type Config struct {
	// Enabled controls all alert notifications.  A nil value means enabled.
	Enabled *bool `yaml:"enabled" json:"enabled"`

	// WebhookURLs are the destinations receiving JSON webhook notifications.
	WebhookURLs []string `yaml:"webhook_urls" json:"webhook_urls"`

	// WebhookURL is kept for compatibility with the single-address form.
	WebhookURL string `yaml:"webhook_url,omitempty" json:"webhook_url,omitempty"`

	// Timeout is the timeout for one webhook HTTP request.
	Timeout timeutil.Duration `yaml:"timeout" json:"timeout"`

	// MaxAttempts is the maximum number of delivery attempts, including the
	// first one.
	MaxAttempts int `yaml:"max_attempts" json:"max_attempts"`

	// RetryInitialInterval is the delay before the first retry.
	RetryInitialInterval timeutil.Duration `yaml:"retry_initial_interval" json:"retry_initial_interval"`

	// RetryMaxInterval caps exponential retry backoff.
	RetryMaxInterval timeutil.Duration `yaml:"retry_max_interval" json:"retry_max_interval"`

	// FilterUpdate configures filter-update failure alerts.
	FilterUpdate *FilterUpdateConfig `yaml:"filter_update" json:"filter_update"`

	// UpstreamHealth configures upstream DNS health-check alerts.
	UpstreamHealth *UpstreamHealthConfig `yaml:"upstream_health" json:"upstream_health"`

	// Disk configures low-disk-space alerts.
	Disk *DiskConfig `yaml:"disk" json:"disk"`
}

// FilterUpdateConfig configures filter update alerts.
type FilterUpdateConfig struct {
	// Enabled controls filter-update failure alerts.  A nil value means
	// enabled.
	Enabled *bool `yaml:"enabled" json:"enabled"`
}

// UpstreamHealthConfig configures upstream DNS health checks.
type UpstreamHealthConfig struct {
	// Enabled controls upstream health alerts.  A nil value means enabled.
	Enabled *bool `yaml:"enabled" json:"enabled"`

	// CheckInterval is the interval between health-check rounds.
	CheckInterval timeutil.Duration `yaml:"check_interval" json:"check_interval"`

	// FailureThreshold is the number of consecutive failed rounds required
	// before firing an alert.
	FailureThreshold int `yaml:"failure_threshold" json:"failure_threshold"`

	// Timeout is the timeout for one upstream DNS probe.
	Timeout timeutil.Duration `yaml:"timeout" json:"timeout"`
}

// DiskConfig configures disk-space checks.
type DiskConfig struct {
	// Enabled controls disk-space alerts.  A nil value means enabled.
	Enabled *bool `yaml:"enabled" json:"enabled"`

	// Path is the filesystem path to check.  An empty value means the
	// AdGuard Home working directory.
	Path string `yaml:"path" json:"path"`

	// MinFreeSpace is the minimum free space below which an alert fires.
	MinFreeSpace datasize.ByteSize `yaml:"min_free_space" json:"min_free_space"`

	// CheckInterval is the interval between disk-space checks.
	CheckInterval timeutil.Duration `yaml:"check_interval" json:"check_interval"`
}

// DefaultConfig returns the configuration used when the alerts block is absent
// or partially specified.
func DefaultConfig() *Config {
	enabled := true
	filterEnabled := true
	upstreamEnabled := true
	diskEnabled := true

	return &Config{
		Enabled:              &enabled,
		Timeout:              timeutil.Duration(10 * time.Second),
		MaxAttempts:          5,
		RetryInitialInterval: timeutil.Duration(time.Second),
		RetryMaxInterval:     timeutil.Duration(5 * time.Minute),
		FilterUpdate: &FilterUpdateConfig{
			Enabled: &filterEnabled,
		},
		UpstreamHealth: &UpstreamHealthConfig{
			Enabled:          &upstreamEnabled,
			CheckInterval:    timeutil.Duration(time.Minute),
			FailureThreshold: 3,
			Timeout:          timeutil.Duration(5 * time.Second),
		},
		Disk: &DiskConfig{
			Enabled:       &diskEnabled,
			Path:          "",
			MinFreeSpace:  datasize.ByteSize(1 << 30),
			CheckInterval: timeutil.Duration(time.Minute),
		},
	}
}

// NormalizeConfig fills zero values with defaults and merges the legacy
// single webhook URL into WebhookURLs.  It always returns a non-nil config.
func NormalizeConfig(c *Config) *Config {
	def := DefaultConfig()
	if c == nil {
		return def
	}

	normalizeTopLevel(c, def)
	c.WebhookURLs = normalizeWebhookURLs(c.WebhookURLs, c.WebhookURL)
	c.WebhookURL = ""
	c.FilterUpdate = normalizeFilterUpdate(c.FilterUpdate, def.FilterUpdate)
	c.UpstreamHealth = normalizeUpstreamHealth(c.UpstreamHealth, def.UpstreamHealth)
	c.Disk = normalizeDisk(c.Disk, def.Disk)

	return c
}

func normalizeTopLevel(c, def *Config) {
	if c.Enabled == nil {
		c.Enabled = def.Enabled
	}
	if c.Timeout <= 0 {
		c.Timeout = def.Timeout
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = def.MaxAttempts
	}
	if c.RetryInitialInterval <= 0 {
		c.RetryInitialInterval = def.RetryInitialInterval
	}
	if c.RetryMaxInterval <= 0 {
		c.RetryMaxInterval = def.RetryMaxInterval
	}
}

func normalizeWebhookURLs(urls []string, legacy string) []string {
	merged := make([]string, 0, len(urls)+1)
	seen := make(map[string]struct{}, len(urls)+1)

	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		merged = append(merged, raw)
	}

	for _, raw := range urls {
		add(raw)
	}
	add(legacy)

	return merged
}

func normalizeFilterUpdate(c, def *FilterUpdateConfig) *FilterUpdateConfig {
	if c == nil {
		return def
	}
	if c.Enabled == nil {
		c.Enabled = def.Enabled
	}

	return c
}

func normalizeUpstreamHealth(c, def *UpstreamHealthConfig) *UpstreamHealthConfig {
	if c == nil {
		return def
	}
	if c.Enabled == nil {
		c.Enabled = def.Enabled
	}
	if c.CheckInterval <= 0 {
		c.CheckInterval = def.CheckInterval
	}
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = def.FailureThreshold
	}
	if c.Timeout <= 0 {
		c.Timeout = def.Timeout
	}

	return c
}

func normalizeDisk(c, def *DiskConfig) *DiskConfig {
	if c == nil {
		return def
	}
	if c.Enabled == nil {
		c.Enabled = def.Enabled
	}
	if c.MinFreeSpace == 0 {
		c.MinFreeSpace = def.MinFreeSpace
	}
	if c.CheckInterval <= 0 {
		c.CheckInterval = def.CheckInterval
	}

	return c
}

// Validate reports invalid alert configuration.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("alerts: no configuration")
	}

	var errs []error
	errs = append(errs, c.validateWebhookURLs()...)
	errs = append(errs, c.validateDeliveryTiming()...)
	errs = append(errs, c.UpstreamHealth.validate()...)
	errs = append(errs, c.Disk.validate()...)

	return joinErrors(errs...)
}

func (c *Config) validateWebhookURLs() []error {
	errs := make([]error, 0, len(c.WebhookURLs))
	for i, raw := range c.WebhookURLs {
		if err := validateWebhookURL(raw); err != nil {
			errs = append(errs, fmt.Errorf("webhook_urls[%d]: %w", i, err))
		}
	}

	return errs
}

func (c *Config) validateDeliveryTiming() []error {
	errs := make([]error, 0, 5)
	if d := time.Duration(c.Timeout); d < time.Second || d > time.Minute {
		errs = append(errs, fmt.Errorf("timeout must be between 1s and 1m, got %s", d))
	}
	if c.MaxAttempts < 1 || c.MaxAttempts > 10 {
		errs = append(errs, fmt.Errorf("max_attempts must be between 1 and 10, got %d", c.MaxAttempts))
	}
	if d := time.Duration(c.RetryInitialInterval); d < 100*time.Millisecond || d > time.Minute {
		errs = append(errs, fmt.Errorf("retry_initial_interval must be between 100ms and 1m, got %s", d))
	}
	if d := time.Duration(c.RetryMaxInterval); d < time.Second || d > time.Hour {
		errs = append(errs, fmt.Errorf("retry_max_interval must be between 1s and 1h, got %s", d))
	}
	if time.Duration(c.RetryInitialInterval) > time.Duration(c.RetryMaxInterval) {
		errs = append(errs, fmt.Errorf("retry_initial_interval cannot exceed retry_max_interval"))
	}

	return errs
}

func (c *UpstreamHealthConfig) validate() []error {
	if c == nil {
		return nil
	}

	errs := make([]error, 0, 3)
	if d := time.Duration(c.CheckInterval); d < 10*time.Second || d > time.Hour {
		errs = append(errs, fmt.Errorf("upstream_health.check_interval must be between 10s and 1h, got %s", d))
	}
	if c.FailureThreshold < 1 || c.FailureThreshold > 20 {
		errs = append(errs, fmt.Errorf("upstream_health.failure_threshold must be between 1 and 20, got %d", c.FailureThreshold))
	}
	if d := time.Duration(c.Timeout); d < time.Second || d > 30*time.Second {
		errs = append(errs, fmt.Errorf("upstream_health.timeout must be between 1s and 30s, got %s", d))
	}

	return errs
}

func (c *DiskConfig) validate() []error {
	if c == nil {
		return nil
	}

	errs := make([]error, 0, 2)
	if c.MinFreeSpace == 0 {
		errs = append(errs, fmt.Errorf("disk.min_free_space must be positive"))
	}
	if d := time.Duration(c.CheckInterval); d < 10*time.Second || d > time.Hour {
		errs = append(errs, fmt.Errorf("disk.check_interval must be between 10s and 1h, got %s", d))
	}

	return errs
}

// IsEnabled reports whether alerting is enabled.
func (c *Config) IsEnabled() bool {
	return c != nil && c.Enabled != nil && *c.Enabled
}

// FilterUpdatesEnabled reports whether filter update alerts are enabled.
func (c *Config) FilterUpdatesEnabled() bool {
	return c != nil && c.FilterUpdate != nil && c.FilterUpdate.Enabled != nil && *c.FilterUpdate.Enabled
}

// UpstreamHealthEnabled reports whether upstream health alerts are enabled.
func (c *Config) UpstreamHealthEnabled() bool {
	return c != nil && c.UpstreamHealth != nil && c.UpstreamHealth.Enabled != nil && *c.UpstreamHealth.Enabled
}

// DiskEnabled reports whether disk-space alerts are enabled.
func (c *Config) DiskEnabled() bool {
	return c != nil && c.Disk != nil && c.Disk.Enabled != nil && *c.Disk.Enabled
}

func validateWebhookURL(raw string) (err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("host is empty")
	}
	if len(raw) > 4096 {
		return fmt.Errorf("URL is too long")
	}

	return nil
}

func joinErrors(errs ...error) error {
	if len(errs) == 0 {
		return nil
	}

	msg := make([]string, 0, len(errs))
	for _, err := range errs {
		if err != nil {
			msg = append(msg, err.Error())
		}
	}
	if len(msg) == 0 {
		return nil
	}

	return fmt.Errorf("%s", strings.Join(msg, "; "))
}
