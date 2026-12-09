package querylog

import (
	"bytes"
	"encoding/csv"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addExportTestEntry is a helper that adds an entry with the given blocked
// status to l.
func addExportTestEntry(tb testing.TB, l *queryLog, host string, client net.IP, blocked bool) {
	tb.Helper()

	q := dns.Msg{
		Question: []dns.Question{{
			Name:   host + ".",
			Qtype:  dns.TypeA,
			Qclass: dns.ClassINET,
		}},
	}

	a := dns.Msg{
		Question: q.Question,
		Answer: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
			},
			A: testAnswerIPv4,
		}},
	}

	reason := filtering.NotFilteredNotFound
	if blocked {
		reason = filtering.FilteredBlockList
	}

	l.Add(&AddParams{
		Question: &q,
		Answer:   &a,
		Result: &filtering.Result{
			Reason:     reason,
			IsFiltered: blocked,
		},
		ClientIP: client,
	})
}

// exportCSVResponse is a helper that performs an export request with the
// given query values and returns the response recorder.
func exportCSVResponse(
	tb testing.TB,
	l *queryLog,
	q url.Values,
) (w *httptest.ResponseRecorder) {
	tb.Helper()

	u := (&url.URL{
		Path:     "/control/querylog/export",
		RawQuery: q.Encode(),
	}).String()

	ctx := testutil.ContextWithTimeout(tb, testTimeout)
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	w = httptest.NewRecorder()

	l.handleQueryLogExportCSV(w, req)

	return w
}

// parseCSVResponse is a helper that checks the CSV format properties of body
// and returns the parsed records.
func parseCSVResponse(tb testing.TB, body []byte) (records [][]string) {
	tb.Helper()

	require.True(tb, bytes.HasPrefix(body, csvBOM), "response must start with a UTF-8 BOM")
	body = bytes.TrimPrefix(body, csvBOM)

	require.Contains(tb, string(body), "\r\n", "records must end with CRLF")

	r := csv.NewReader(bytes.NewReader(body))
	records, err := r.ReadAll()
	require.NoError(tb, err)
	require.NotEmpty(tb, records)

	assert.Equal(tb, csvHeader, records[0])

	return records
}

// exportDomains is a helper that returns the domains of the exported records
// in the order of appearance.
func exportDomains(tb testing.TB, l *queryLog, q url.Values) (domains []string) {
	tb.Helper()

	w := exportCSVResponse(tb, l, q)
	require.Equal(tb, http.StatusOK, w.Code)

	for _, rec := range parseCSVResponse(tb, w.Body.Bytes())[1:] {
		domains = append(domains, rec[2])
	}

	return domains
}

func TestQuerylog_HandleQueryLogExportCSV(t *testing.T) {
	l := newTestQueryLog(t)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	require.NoError(t, l.flushLogBuffer(ctx))

	// Add entries to the in-memory buffer: one blocked, one not, from
	// different clients.
	addExportTestEntry(t, l, "mem-blocked.org", testClientIPv4, true)
	addExportTestEntry(t, l, "mem-allowed.org", net.IPv4(192, 0, 2, 2), false)

	w := exportCSVResponse(t, l, url.Values{})
	require.Equal(t, http.StatusOK, w.Code)

	assert.Equal(t, "text/csv; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Contains(t, w.Header().Get("Content-Disposition"), "attachment")
	assert.Contains(t, w.Header().Get("Content-Disposition"), ".csv")

	records := parseCSVResponse(t, w.Body.Bytes())

	// Three entries from the file and two from memory.
	require.Len(t, records, 1+5)

	// The records must be sorted from the newest to the oldest.
	wantDomains := []string{
		"mem-allowed.org",
		"mem-blocked.org",
		testDomainRewritten,
		testDomainBlocked,
		testDomainNotFound,
	}
	for i, want := range wantDomains {
		rec := records[i+1]
		require.Len(t, rec, len(csvHeader))

		_, err := time.Parse(time.RFC3339Nano, rec[0])
		assert.NoError(t, err, "time must be in RFC 3339 format")

		assert.Equal(t, want, rec[2])
		assert.Equal(t, "A", rec[3])
		assert.Equal(t, "A "+testAnswerIPv4.String(), rec[4])
	}

	// The newest entry is not blocked and comes from another client.
	assert.Equal(t, "192.0.2.2", records[1][1])
	assert.Equal(t, "false", records[1][5])

	assert.Equal(t, testClientIPv4.String(), records[2][1])
	assert.Equal(t, "true", records[2][5])
}

func TestQuerylog_HandleQueryLogExportCSV_filters(t *testing.T) {
	l := newTestQueryLog(t)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	require.NoError(t, l.flushLogBuffer(ctx))

	addExportTestEntry(t, l, "mem-allowed.org", net.IPv4(192, 0, 2, 2), false)

	all := exportDomains(t, l, url.Values{})
	require.Len(t, all, 4)

	t.Run("by_domain", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{"domain": []string{"BLOCKED"}})
		assert.Equal(t, []string{testDomainBlocked}, got)
	})

	t.Run("by_client", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{"client": []string{"192.0.2.2"}})
		assert.Equal(t, []string{"mem-allowed.org"}, got)
	})

	t.Run("by_domain_and_client", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{
			"domain": []string{"org"},
			"client": []string{testClientIPv4.String()},
		})
		assert.Equal(t, []string{testDomainRewritten, testDomainBlocked, testDomainNotFound}, got)
	})

	// Request the timestamps of the newest and the oldest records to build
	// the time range filters.
	w := exportCSVResponse(t, l, url.Values{})
	records := parseCSVResponse(t, w.Body.Bytes())
	newest := records[1][0]
	oldest := records[len(records)-1][0]

	t.Run("older_than", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{"older_than": []string{newest}})
		assert.Equal(t, all[1:], got)
	})

	t.Run("newer_than", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{"newer_than": []string{oldest}})
		assert.Equal(t, all[:len(all)-1], got)
	})

	t.Run("time_range", func(t *testing.T) {
		got := exportDomains(t, l, url.Values{
			"newer_than": []string{oldest},
			"older_than": []string{newest},
		})
		assert.Equal(t, all[1:len(all)-1], got)
	})

	t.Run("time_range_arbitrary", func(t *testing.T) {
		// The bounds do not match any record's timestamp exactly.
		newestTime, err := time.Parse(time.RFC3339Nano, newest)
		require.NoError(t, err)
		oldestTime, err := time.Parse(time.RFC3339Nano, oldest)
		require.NoError(t, err)

		got := exportDomains(t, l, url.Values{
			"newer_than": []string{oldestTime.Add(-time.Nanosecond).Format(time.RFC3339Nano)},
			"older_than": []string{newestTime.Add(time.Nanosecond).Format(time.RFC3339Nano)},
		})
		assert.Equal(t, all, got)
	})
}

func TestQuerylog_HandleQueryLogExportCSV_badParams(t *testing.T) {
	l := newTestQueryLog(t)

	testCases := []struct {
		name  string
		query url.Values
	}{{
		name:  "bad_older_than",
		query: url.Values{"older_than": []string{"bad"}},
	}, {
		name:  "bad_newer_than",
		query: url.Values{"newer_than": []string{"bad"}},
	}, {
		name: "inverted_range",
		query: url.Values{
			"newer_than": []string{"2026-01-02T00:00:00Z"},
			"older_than": []string{"2026-01-01T00:00:00Z"},
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			w := exportCSVResponse(t, l, tc.query)
			assert.Equal(t, http.StatusBadRequest, w.Code)
		})
	}
}

func TestQuerylog_HandleQueryLogExportCSV_snapshot(t *testing.T) {
	l := newTestQueryLog(t)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	require.NoError(t, l.flushLogBuffer(ctx))

	before := exportDomains(t, l, url.Values{})
	require.Len(t, before, 3)

	// A new export must see the records added after the previous one.
	addExportTestEntry(t, l, "new.org", testClientIPv4, false)

	after := exportDomains(t, l, url.Values{})
	require.Equal(t, append([]string{"new.org"}, before...), after)
}

// blockingWriter is an io.Writer that blocks the first Write call until
// released.  It is used to control the timing of an in-flight export.
type blockingWriter struct {
	buf     bytes.Buffer
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// newBlockingWriter returns a new blockingWriter.
func newBlockingWriter() (w *blockingWriter) {
	return &blockingWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

// Write implements the io.Writer interface for *blockingWriter.
func (w *blockingWriter) Write(p []byte) (n int, err error) {
	w.once.Do(func() {
		close(w.entered)
		<-w.release
	})

	return w.buf.Write(p)
}

func TestQuerylog_HandleQueryLogExportCSV_inFlightSnapshot(t *testing.T) {
	l := newTestQueryLog(t)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	require.NoError(t, l.flushLogBuffer(ctx))

	w := newBlockingWriter()

	exportDone := make(chan error, 1)
	go func() {
		exportDone <- l.exportCSV(ctx, w, &exportParams{})
	}()

	// Wait until the export has taken its snapshot and started writing.
	<-w.entered

	// Records added after the export has started must not appear in it.
	addExportTestEntry(t, l, "in-flight.org", testClientIPv4, false)

	// Adding records must not be blocked by the in-flight export.
	addDone := make(chan struct{})
	go func() {
		defer close(addDone)

		addExportTestEntry(t, l, "in-flight-2.org", testClientIPv4, false)
	}()

	select {
	case <-addDone:
	case <-time.After(10 * time.Second):
		t.Fatal("adding a record is blocked by the export")
	}

	close(w.release)
	require.NoError(t, <-exportDone)

	records := parseCSVResponse(t, w.buf.Bytes())
	require.Len(t, records, 1+3)
	for _, rec := range records[1:] {
		assert.NotContains(t, rec[2], "in-flight")
	}
}

func TestQuerylog_HandleQueryLogExportCSV_concurrent(t *testing.T) {
	l := newTestQueryLog(t)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	require.NoError(t, l.flushLogBuffer(ctx))

	const exportsNum = 2

	bodies := make([][]byte, exportsNum)

	var wg sync.WaitGroup
	wg.Add(exportsNum)
	for i := range exportsNum {
		go func() {
			defer wg.Done()

			w := exportCSVResponse(t, l, url.Values{})
			bodies[i] = w.Body.Bytes()
		}()
	}

	wg.Wait()

	// Both exports must contain the same snapshot of the log.
	require.Equal(t, bodies[0], bodies[1])

	records := parseCSVResponse(t, bodies[0])
	require.Len(t, records, 1+3)
}
