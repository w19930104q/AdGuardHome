package querylog

import (
	"bufio"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/stringutil"
	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// exportBufferSize is the size of the buffered writer used to stream the CSV
// export to the client.  It bounds the amount of memory a single export
// request may use for the response.
const exportBufferSize = 32 * 1024

// exportFlushInterval is the number of records after which the exported data
// is flushed to the client and the request context is checked for
// cancellation.
const exportFlushInterval = 1024

// csvBOM is the UTF-8 byte order mark.  It is written before the CSV header
// so that spreadsheet software, such as Microsoft Excel, detects the encoding
// correctly.
var csvBOM = []byte{0xEF, 0xBB, 0xBF}

// csvHeader is the header row of the exported CSV file.
var csvHeader = []string{
	"Time",
	"Client",
	"Domain",
	"Type",
	"Answer",
	"Blocked",
}

// exportParams are the parameters of the query log CSV export.
type exportParams struct {
	// client, if not empty, filters records by the client's IP address, ID,
	// or name, case-insensitively.  It is a substring match.
	client string

	// domain, if not empty, filters records by the requested domain name,
	// case-insensitively.  It is a substring match.
	domain string

	// domainASCII is the ASCII (punycode) representation of domain, if it
	// differs from domain.  It is used to match IDNA domain names.
	domainASCII string

	// newerThan, if set, filters out records at or before this time.
	newerThan time.Time

	// olderThan, if set, filters out records at or after this time.
	olderThan time.Time
}

// matchTime returns true if the entry's time is within the requested time
// range.  entry must not be nil.
func (p *exportParams) matchTime(entry *logEntry) (ok bool) {
	if !p.olderThan.IsZero() && !entry.Time.Before(p.olderThan) {
		return false
	}

	if !p.newerThan.IsZero() && !entry.Time.After(p.newerThan) {
		return false
	}

	return true
}

// match returns true if the entry matches all the export filters.  entry must
// not be nil.
func (p *exportParams) match(entry *logEntry) (ok bool) {
	if !p.matchTime(entry) {
		return false
	}

	if p.client != "" {
		var name string
		if entry.client != nil {
			name = entry.client.Name
		}

		matched := stringutil.ContainsFold(entry.ClientID, p.client) ||
			stringutil.ContainsFold(name, p.client) ||
			stringutil.ContainsFold(entry.IP.String(), p.client)
		if !matched {
			return false
		}
	}

	if p.domain != "" {
		matched := stringutil.ContainsFold(entry.QHost, p.domain) ||
			(p.domainASCII != "" && stringutil.ContainsFold(entry.QHost, p.domainASCII))
		if !matched {
			return false
		}
	}

	return true
}

// parseExportParams parses the CSV export parameters from the HTTP request's
// query string.  r must not be nil.
func parseExportParams(r *http.Request) (p *exportParams, err error) {
	q := r.URL.Query()

	p = &exportParams{}

	p.olderThan, err = parseExportTime(q, "older_than")
	if err != nil {
		return nil, err
	}

	p.newerThan, err = parseExportTime(q, "newer_than")
	if err != nil {
		return nil, err
	}

	if !p.olderThan.IsZero() && !p.newerThan.IsZero() && !p.newerThan.Before(p.olderThan) {
		return nil, errors.Error("newer_than must be before older_than")
	}

	p.client = strings.TrimSpace(q.Get("client"))

	domain := strings.ToLower(strings.TrimSpace(q.Get("domain")))
	p.domain = domain
	if domain != "" {
		// Convert to punycode to match IDNA domain names, see
		// [queryLog.parseSearchCriterion].
		var ascii string
		if ascii, err = idna.ToASCII(domain); err == nil && ascii != domain {
			p.domainASCII = ascii
		}
	}

	return p, nil
}

// parseExportTime parses an RFC 3339 timestamp from the query parameter name,
// if it is present.
func parseExportTime(q url.Values, name string) (t time.Time, err error) {
	val := q.Get(name)
	if val == "" {
		return time.Time{}, nil
	}

	t, err = time.Parse(time.RFC3339Nano, val)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing %q: %w", name, err)
	}

	return t, nil
}

// handleQueryLogExportCSV is the handler for the GET
// /control/querylog/export HTTP API.  It streams the matching query log
// records to the client as a CSV file.
func (l *queryLog) handleQueryLogExportCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	params, err := parseExportParams(r)
	if err != nil {
		aghhttp.ErrorAndLog(ctx, l.logger, r, w, http.StatusBadRequest, "parsing params: %s", err)

		return
	}

	header := w.Header()
	header.Set("Content-Type", "text/csv; charset=utf-8")
	header.Set(
		"Content-Disposition",
		fmt.Sprintf("attachment; filename=\"querylog-%s.csv\"", time.Now().Format("20060102-150405")),
	)

	err = l.exportCSV(ctx, w, params)
	if err != nil {
		l.logger.ErrorContext(ctx, "exporting query log", slogutil.KeyError, err)
	}
}

// exportCSV writes the query log records matching params to w as a CSV
// document.  It streams the records one by one and never keeps more than the
// current in-memory buffer snapshot and a fixed-size write buffer, so the
// memory usage does not depend on the number of exported records.
//
// The export is a snapshot: records added after the export has started are
// not included.
func (l *queryLog) exportCSV(ctx context.Context, w io.Writer, params *exportParams) (err error) {
	l.confMu.RLock()
	ignored := l.conf.Ignored
	memSize := l.conf.MemSize
	l.confMu.RUnlock()

	anonFunc := l.anonymizer.Load()
	cache := clientCache{}

	// Take a consistent snapshot of the current state: the in-memory buffer
	// entries and the current ends of the log files.  Holding fileFlushLock
	// prevents a concurrent flush from moving entries from the buffer to the
	// file in between, so that no record is duplicated or lost.  The locks
	// are only held while the buffer entries are cloned and the files are
	// opened, so DNS query processing is not blocked while the potentially
	// large export is written out.
	l.fileFlushLock.Lock()
	memEntries := l.exportSnapshot(params, memSize)
	r, err := l.setExportReader(ctx, params.olderThan)
	l.fileFlushLock.Unlock()

	if err != nil {
		l.logger.ErrorContext(ctx, "exporting files", slogutil.KeyError, err)
	}

	if r != nil {
		defer func() {
			if closeErr := r.Close(); closeErr != nil {
				l.logger.ErrorContext(ctx, "closing files", slogutil.KeyError, closeErr)
			}
		}()
	}

	bw := bufio.NewWriterSize(w, exportBufferSize)

	_, err = bw.Write(csvBOM)
	if err != nil {
		return fmt.Errorf("writing bom: %w", err)
	}

	cw := csv.NewWriter(bw)
	// Use CRLF line breaks as required by RFC 4180 for better compatibility
	// with spreadsheet software.
	cw.UseCRLF = true

	err = cw.Write(csvHeader)
	if err != nil {
		return fmt.Errorf("writing header: %w", err)
	}

	// Flush the header right away, so that the client starts receiving the
	// response immediately, even if the export itself takes a long time.
	cw.Flush()
	if err = cw.Error(); err != nil {
		return fmt.Errorf("flushing header: %w", err)
	}

	if err = bw.Flush(); err != nil {
		return fmt.Errorf("flushing header: %w", err)
	}

	n := 0
	writeRow := func(entry *logEntry) (err error) {
		if err = cw.Write(l.csvRow(ctx, entry, anonFunc)); err != nil {
			return fmt.Errorf("writing record: %w", err)
		}

		n++
		if n%exportFlushInterval == 0 {
			if err = ctx.Err(); err != nil {
				return err
			}

			cw.Flush()
			if err = cw.Error(); err != nil {
				return fmt.Errorf("flushing records: %w", err)
			}

			if err = bw.Flush(); err != nil {
				return fmt.Errorf("flushing records: %w", err)
			}

			// Push the data to the client, if possible, to keep the
			// connection alive and the buffers small.
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}

		return nil
	}

	err = l.exportMemory(ctx, memEntries, params, cache, ignored, writeRow)
	if err != nil {
		return err
	}

	err = l.exportFiles(ctx, r, params, cache, ignored, writeRow)
	if err != nil {
		return err
	}

	cw.Flush()
	if err = cw.Error(); err != nil {
		return fmt.Errorf("flushing records: %w", err)
	}

	err = bw.Flush()
	if err != nil {
		return fmt.Errorf("flushing records: %w", err)
	}

	l.logger.DebugContext(ctx, "exported query log", "count", n)

	return nil
}

// setExportReader creates a reader for the query log files positioned so that
// the records older than olderThan are read first.  If the exact position
// cannot be found, for example when olderThan doesn't match any record's
// timestamp, the reader is positioned at the newest record, and the records
// that are too new are skipped while streaming.
func (l *queryLog) setExportReader(
	ctx context.Context,
	olderThan time.Time,
) (r *qLogReader, err error) {
	files := []string{
		l.logFile + ".1",
		l.logFile,
	}

	r, err = newQLogReader(ctx, l.logger, files)
	if err != nil {
		return nil, fmt.Errorf("opening qlog reader: %w", err)
	}

	if olderThan.IsZero() {
		err = r.SeekStart()
	} else {
		err = r.seekRecord(ctx, olderThan)
	}

	if err != nil {
		l.logger.DebugContext(ctx, "cannot seek, reading from the end", "older_than", olderThan)

		err = r.SeekStart()
		if err != nil {
			defer func() { err = errors.WithDeferred(err, r.Close()) }()

			return nil, fmt.Errorf("seeking to start: %w", err)
		}
	}

	return r, nil
}

// csvRow converts a log entry into a CSV record.  entry must not be nil.
func (l *queryLog) csvRow(
	ctx context.Context,
	entry *logEntry,
	anonFunc aghnet.IPMutFunc,
) (row []string) {
	ip := slices.Clone(entry.IP)
	anonFunc(ip)

	return []string{
		entry.Time.Format(time.RFC3339Nano),
		ip.String(),
		entry.QHost,
		entry.QType,
		l.answerString(ctx, entry),
		strconv.FormatBool(entry.Result.IsFiltered),
	}
}

// answerString returns a human-readable representation of the entry's answer.
// It returns the DNS response status if the answer contains no records, and
// an empty string if there is no answer at all.  entry must not be nil.
func (l *queryLog) answerString(ctx context.Context, entry *logEntry) (s string) {
	if len(entry.Answer) == 0 {
		return ""
	}

	msg := &dns.Msg{}
	if err := msg.Unpack(entry.Answer); err != nil {
		l.logger.DebugContext(
			ctx,
			"unpacking answer for export",
			"at", entry.Time,
			slogutil.KeyError, err,
		)

		return ""
	}

	answers := answerToJSON(msg)
	if len(answers) == 0 {
		return dns.RcodeToString[msg.Rcode]
	}

	values := make([]string, 0, len(answers))
	for _, a := range answers {
		values = append(values, a.Type+" "+strings.TrimSpace(a.Value))
	}

	return strings.Join(values, "; ")
}

// exportSnapshot returns a snapshot of the in-memory buffer entries that are
// within the requested time range.  The buffer lock is only held while the
// entries are cloned, so that DNS query processing is not blocked while the
// entries are being matched and written.  l.fileFlushLock is expected to be
// locked.
func (l *queryLog) exportSnapshot(params *exportParams, memSize uint) (entries []*logEntry) {
	// See queryLog.searchMemory.
	if memSize == 0 {
		return nil
	}

	l.bufferLock.RLock()
	defer l.bufferLock.RUnlock()

	l.buffer.ReverseRange(func(entry *logEntry) (cont bool) {
		if params.matchTime(entry) {
			// A shallow clone is enough, since the only thing that is
			// modified afterwards is the client field.
			entries = append(entries, entry.shallowClone())
		}

		return true
	})

	return entries
}

// exportMemory writes the matching records from the in-memory buffer
// snapshot.
func (l *queryLog) exportMemory(
	ctx context.Context,
	entries []*logEntry,
	params *exportParams,
	cache clientCache,
	ignored *aghnet.IgnoreEngine,
	writeRow func(entry *logEntry) (err error),
) (err error) {
	for _, entry := range entries {
		ok, err := l.prepareExportEntry(ctx, entry, params, cache, ignored)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		if err = writeRow(entry); err != nil {
			return err
		}
	}

	return nil
}

// exportFiles streams the matching records from the query log files.  The
// reader reads the files as they were at the moment it was opened, so records
// added afterwards do not affect the result.
func (l *queryLog) exportFiles(
	ctx context.Context,
	r *qLogReader,
	params *exportParams,
	cache clientCache,
	ignored *aghnet.IgnoreEngine,
	writeRow func(entry *logEntry) (err error),
) (err error) {
	if r == nil {
		return nil
	}

	for {
		var line string
		line, err = r.ReadNext()
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("reading entry: %w", err)
		}

		entry := &logEntry{}
		l.decodeLogEntry(ctx, entry, line)

		if !entry.Time.IsZero() && !params.newerThan.IsZero() && !entry.Time.After(params.newerThan) {
			// The records are read from the newest to the oldest, so there
			// will be no more records within the time range.
			return nil
		}

		var ok bool
		ok, err = l.prepareExportEntry(ctx, entry, params, cache, ignored)
		if err != nil {
			return err
		}

		if !ok {
			continue
		}

		if err = writeRow(entry); err != nil {
			return err
		}
	}
}

// prepareExportEntry enriches the entry with the client information and
// returns true if the entry should be exported.  entry must not be nil.
func (l *queryLog) prepareExportEntry(
	ctx context.Context,
	entry *logEntry,
	params *exportParams,
	cache clientCache,
	ignored *aghnet.IgnoreEngine,
) (ok bool, err error) {
	if ignored.Has(entry.QHost) {
		return false, nil
	}

	entry.client, err = l.client(entry.ClientID, entry.IP.String(), cache)
	if err != nil {
		l.logger.ErrorContext(
			ctx,
			"enriching record for export",
			"at", entry.Time,
			"client_ip", entry.IP,
			"client_id", entry.ClientID,
			slogutil.KeyError, err,
		)

		// Go on and try to match anyway.
	}

	if entry.client != nil && entry.client.IgnoreQueryLog {
		return false, nil
	}

	return params.match(entry), nil
}
