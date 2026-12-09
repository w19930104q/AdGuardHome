package alerts

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"time"
)

// EventType identifies the kind of operational condition.
type EventType string

const (
	// EventFilterUpdateFailed is emitted when one or more filter lists fail
	// to update.
	EventFilterUpdateFailed EventType = "filter_update_failed"

	// EventUpstreamHealthFailed is emitted when configured upstream DNS
	// servers fail consecutive health checks.
	EventUpstreamHealthFailed EventType = "upstream_health_check_failed"

	// EventDiskSpaceLow is emitted when free disk space is below threshold.
	EventDiskSpaceLow EventType = "disk_space_low"
)

// Status is the lifecycle status of an event.
type Status string

const (
	StatusActive    Status = "active"
	StatusRecovered Status = "recovered"
)

// Phase identifies whether a notification reports a firing or recovery.
type Phase string

const (
	PhaseFiring   Phase = "firing"
	PhaseRecovery Phase = "recovery"
)

// Event is the persisted state of one recurring condition.
type Event struct {
	ID string `json:"id"`

	// Key is the stable state key.  It is usually the event type.
	Key string `json:"key"`

	Type   EventType `json:"type"`
	Status Status    `json:"status"`

	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	RecoveredAt *time.Time `json:"recovered_at,omitempty"`

	Count int `json:"count"`

	// LastAlertAt is the time of the most recent firing notification for
	// this event key.
	LastAlertAt time.Time `json:"last_alert_at,omitempty"`

	// Context contains sanitized, event-specific details.
	Context map[string]any `json:"context,omitempty"`

	// LastError contains the most recent sanitized error.
	LastError string `json:"last_error,omitempty"`
}

// EventInput is the input for raising or refreshing an event.
type EventInput struct {
	Type EventType

	// Key optionally overrides the default key equal to Type.
	Key string

	Context map[string]any
	Error   string
}

// Message is the JSON webhook payload.  It never contains credentials because
// all context and error strings are sanitized before construction.
type Message struct {
	SchemaVersion int            `json:"schema_version"`
	ID            string         `json:"id"`
	EventID       string         `json:"event_id"`
	EventType     EventType      `json:"event_type"`
	Phase         Phase          `json:"phase"`
	Title         string         `json:"title"`
	Message       string         `json:"message"`
	OccurredAt    time.Time      `json:"occurred_at"`
	Context       map[string]any `json:"context,omitempty"`
}

const messageSchemaVersion = 1

// NewMessage builds a sanitized webhook message for an event transition.
func NewMessage(ev *Event, phase Phase, occurredAt time.Time, id string) *Message {
	title := eventTitle(ev.Type, phase)
	context := sanitizeContext(ev.Context).(map[string]any)

	return &Message{
		SchemaVersion: messageSchemaVersion,
		ID:            id,
		EventID:       ev.ID,
		EventType:     ev.Type,
		Phase:         phase,
		Title:         title,
		Message:       eventSummary(ev, phase),
		OccurredAt:    occurredAt,
		Context:       context,
	}
}

func eventTitle(typ EventType, phase Phase) string {
	switch typ {
	case EventFilterUpdateFailed:
		if phase == PhaseRecovery {
			return "Filter list updates recovered"
		}

		return "Filter list update failed"
	case EventUpstreamHealthFailed:
		if phase == PhaseRecovery {
			return "Upstream DNS health recovered"
		}

		return "Upstream DNS health check failed"
	case EventDiskSpaceLow:
		if phase == PhaseRecovery {
			return "Disk space recovered"
		}

		return "Disk space is low"
	default:
		if phase == PhaseRecovery {
			return "Alert condition recovered"
		}

		return "Alert condition triggered"
	}
}

func eventSummary(ev *Event, phase Phase) string {
	when := ev.LastSeen.Format(time.RFC3339)
	if phase == PhaseRecovery && ev.RecoveredAt != nil {
		when = ev.RecoveredAt.Format(time.RFC3339)
	}

	switch ev.Type {
	case EventFilterUpdateFailed:
		return filterUpdateSummary(ev, phase, when)
	case EventUpstreamHealthFailed:
		return upstreamHealthSummary(ev, phase, when)
	case EventDiskSpaceLow:
		return diskSpaceSummary(ev, phase, when)
	default:
		return genericSummary(phase, when)
	}
}

func filterUpdateSummary(ev *Event, phase Phase, when string) string {
	if phase == PhaseRecovery {
		return fmt.Sprintf("Filter list updates succeeded at %s.", when)
	}

	failed := contextInt(ev.Context, "failed_count")
	total := contextInt(ev.Context, "total_count")
	if failed > 0 && total > 0 {
		return fmt.Sprintf(
			"%d of %d filter list update(s) failed at %s. See context for details.",
			failed, total, when,
		)
	}

	return fmt.Sprintf("A filter list update failed at %s. See context for details.", when)
}

func upstreamHealthSummary(ev *Event, phase Phase, when string) string {
	if phase == PhaseRecovery {
		return fmt.Sprintf("All monitored upstream DNS servers passed health checks at %s.", when)
	}

	unhealthy := contextInt(ev.Context, "unhealthy_upstreams")
	total := contextInt(ev.Context, "configured_upstreams")
	threshold := contextInt(ev.Context, "failure_threshold")
	if unhealthy > 0 {
		return fmt.Sprintf(
			"%d of %d upstream DNS server(s) failed %d consecutive health check round(s) at %s.",
			unhealthy, total, threshold, when,
		)
	}

	return fmt.Sprintf("Upstream DNS health checks failed at %s.", when)
}

func diskSpaceSummary(ev *Event, phase Phase, when string) string {
	if phase == PhaseRecovery {
		return fmt.Sprintf("Free disk space returned above the threshold at %s.", when)
	}

	path := contextString(ev.Context, "path")
	return fmt.Sprintf("Disk space on %s is below the configured threshold at %s.", path, when)
}

func genericSummary(phase Phase, when string) string {
	if phase == PhaseRecovery {
		return fmt.Sprintf("The alert condition recovered at %s.", when)
	}

	return fmt.Sprintf("An alert condition occurred at %s.", when)
}

func contextInt(ctx map[string]any, key string) int {
	if ctx == nil {
		return 0
	}
	switch v := ctx[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func contextString(ctx map[string]any, key string) string {
	if ctx == nil {
		return ""
	}

	v, _ := ctx[key].(string)
	return v
}

var (
	secretAssignmentPattern = regexp.MustCompile(
		`(?i)(password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|auth[_-]?token|credential)(\s*[=:]\s*)([^\s&,;]+)`,
	)
	urlUserInfoPattern    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)
	urlSecretQueryPattern = regexp.MustCompile(
		`(?i)([?&](?:password|passwd|pwd|secret|token|api[_-]?key|apikey|authorization|auth[_-]?token|credential)=)[^&\s]+`,
	)
	authorizationHeaderPattern = regexp.MustCompile(
		`(?i)(authorization\s*:\s*)(?:bearer|basic|digest|token)\s+[^\s,;]+`,
	)
)

// redactString removes credentials and common secret parameters from text.
func redactString(s string) string {
	if s == "" {
		return ""
	}

	s = urlUserInfoPattern.ReplaceAllString(s, "${1}[REDACTED]@")
	s = urlSecretQueryPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = authorizationHeaderPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = secretAssignmentPattern.ReplaceAllString(s, "${1}${2}[REDACTED]")

	return s
}

// sanitizeContext returns a copy of ctx with strings and nested values
// redacted.
func sanitizeContext(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return redactString(x)
	case error:
		return redactString(x.Error())
	case map[string]any:
		return sanitizeMapAny(x)
	case map[string]string:
		return sanitizeMapString(x)
	case []any:
		return sanitizeSliceAny(x)
	case []string:
		return sanitizeSliceString(x)
	default:
		return v
	}
}

func sanitizeMapAny(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, val := range in {
		out[key] = sanitizeContext(val)
	}

	return out
}

func sanitizeMapString(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, val := range in {
		out[key] = redactString(val)
	}

	return out
}

func sanitizeSliceAny(in []any) []any {
	out := make([]any, len(in))
	for i, val := range in {
		out[i] = sanitizeContext(val)
	}

	return out
}

func sanitizeSliceString(in []string) []string {
	out := make([]string, len(in))
	for i, val := range in {
		out[i] = redactString(val)
	}

	return out
}

func newID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func targetHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "unknown"
	}

	return u.Host
}
