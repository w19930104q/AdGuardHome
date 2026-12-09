package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// DeliveryStatus is the delivery state of one webhook notification.
type DeliveryStatus string

const (
	NotificationQueued    DeliveryStatus = "queued"
	NotificationSending   DeliveryStatus = "sending"
	NotificationSucceeded DeliveryStatus = "succeeded"
	NotificationFailed    DeliveryStatus = "failed"
)

// Notification is one webhook delivery attempt record with retry state.
type Notification struct {
	ID        string    `json:"id"`
	EventKey  string    `json:"event_key"`
	EventType EventType `json:"event_type"`
	Phase     Phase     `json:"phase"`

	// TargetURL is retained for durable retries.  The state file is created
	// with owner-only permissions.  Payloads never include this URL.
	TargetURL  string `json:"target_url"`
	TargetHost string `json:"target_host"`

	Payload Message `json:"payload"`

	Status        DeliveryStatus `json:"status"`
	Attempts      int            `json:"attempts"`
	MaxAttempts   int            `json:"max_attempts"`
	NextAttemptAt time.Time      `json:"next_attempt_at"`
	LastError     string         `json:"last_error,omitempty"`

	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
}

// Sender sends a webhook message.  It is an interface for testing.
type Sender interface {
	Send(ctx context.Context, target string, message *Message) error
}

// HTTPSender posts JSON messages to webhook URLs.
type HTTPSender struct {
	Client *http.Client
	Logger *slog.Logger
}

// Send implements [Sender].
func (s *HTTPSender) Send(ctx context.Context, target string, message *Message) (err error) {
	body, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("encoding webhook payload: %w", err)
	}

	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "AdGuardHome-Alerts/1")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sending webhook request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, redactString(string(responseBody)))
	}

	return nil
}
