package parsers

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Cloud audit trails exported as CSV, recognised by their header row:
//
//   - the unified audit log, from Purview's export or Search-UnifiedAuditLog
//     piped to Export-Csv: any columns, among them AuditData, which holds
//     the record as JSON. CreationDate is written in the exporter's own
//     format ("6/14/2023 1:14:02 PM"), so the time is AuditData's
//     CreationTime, UTC by definition.
//   - Entra ID's sign-ins as the admin centre downloads them: "Date (UTC)",
//     "Request ID", "IP address" and the rest, read as Graph gives them.

const maxCloudCSVRow = 64 << 20

// cloudCSVKind says which export a CSV text is, from its header row
// (after a byte order mark and the "#TYPE" line Export-Csv may write): "ual",
// "entra" or "".
func cloudCSVKind(head []byte) string {
	head = bytes.TrimPrefix(head, []byte{0xEF, 0xBB, 0xBF})
	if bytes.HasPrefix(head, []byte("#TYPE")) {
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			head = head[i+1:]
		}
	}
	i := bytes.IndexByte(head, '\n')
	if i < 0 {
		return ""
	}
	r := csv.NewReader(bytes.NewReader(head[:i+1]))
	r.LazyQuotes = true
	cols, err := r.Read()
	if err != nil {
		return ""
	}
	set := map[string]bool{}
	for _, c := range cols {
		set[strings.TrimSpace(c)] = true
	}
	switch {
	case set["AuditData"] && (set["CreationDate"] || set["Operations"] || set["Operation"] || set["RecordType"]):
		return "ual"
	case set["Date (UTC)"] && set["Request ID"] && set["IP address"] && (set["Status"] || set["Sign-in error code"]):
		return "entra"
	}
	return ""
}

// rowLimit fails a read once more than max bytes have gone into one row, so
// a hostile file cannot make the CSV reader hold an endless field.
type rowLimit struct {
	r   io.Reader
	n   int
	max int
}

var errRowTooLong = errors.New("a row longer than 64 MiB")

func (l *rowLimit) Read(p []byte) (int, error) {
	if l.n > l.max {
		return 0, errRowTooLong
	}
	n, err := l.r.Read(p)
	l.n += n
	return n, err
}

// entraCSVColumns are the admin centre's columns, by the Graph name each
// stands for.
var entraCSVColumns = map[string]string{
	"Date (UTC)": "createdDateTime", "Request ID": "id", "Correlation ID": "correlationId", "User ID": "userId", "User": "userDisplayName",
	"Username": "userPrincipalName", "Application": "appDisplayName", "Application ID": "appId", "Resource": "resourceDisplayName",
	"Resource ID": "resourceId", "IP address": "ipAddress", "Location": "location", "Client app": "clientAppUsed", "User agent": "userAgent",
	"Conditional Access": "conditionalAccessStatus", "Authentication requirement": "authenticationRequirement", "Home tenant ID": "homeTenantId",
	"Resource tenant ID": "resourceTenantId",
}

func parseCloudCSV(ctx *Context, br *bufio.Reader, kind string) error {
	if b, _ := br.Peek(3); bytes.Equal(b, []byte{0xEF, 0xBB, 0xBF}) {
		br.Discard(3)
	}
	if b, _ := br.Peek(5); string(b) == "#TYPE" {
		if _, err := br.ReadString('\n'); err != nil {
			return err
		}
	}
	lim := &rowLimit{r: br, max: maxCloudCSVRow}
	r := csv.NewReader(lim)
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return err
	}
	for i := range header {
		header[i] = strings.TrimSpace(header[i])
	}
	emitted, skipped, bad := 0, 0, 0
	for row := 1; ; row++ {
		lim.n = 0
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if errors.Is(err, errRowTooLong) {
			ctx.Warn("row %d is longer than 64 MiB; the file is read no further", row)
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				bad++
				continue
			}
			ctx.Warn("the CSV could not be read past row %d: %v", row, err)
			break
		}
		m := map[string]any{}
		for i, v := range rec {
			if i < len(header) && header[i] != "" {
				m[header[i]] = v
			}
		}
		ref := fmt.Sprintf("row %d", row)
		var ev Event
		ok := false
		switch kind {
		case "ual":
			if inner := m365Wrapped(m); inner != nil {
				ev, ok = m365Event(ctx, inner, ref+" (AuditData)")
			}
		case "entra":
			ev, ok = entraCSVEvent(ctx, m, ref)
		}
		if !ok {
			skipped++
			continue
		}
		if err := ctx.Emit(ev); err != nil {
			return err
		}
		emitted++
	}
	if bad > 0 {
		ctx.Warn("%d row(s) of the CSV could not be read and were skipped", bad)
	}
	if skipped > 0 {
		ctx.Warn("%d row(s) had no record or time that could be read and are not on the timeline", skipped)
	}
	if emitted == 0 {
		return ErrNothingExtracted
	}
	return nil
}

// entraCSVEvent reads a row of the admin centre's sign-in download as the
// sign-in Graph gives, keeping the row as the record.
func entraCSVEvent(ctx *Context, row map[string]any, ref string) (Event, bool) {
	g := map[string]any{}
	for col, v := range row {
		if k, ok := entraCSVColumns[col]; ok {
			g[k] = v
		}
	}
	status := str(row["Status"])
	code := str(row["Sign-in error code"])
	if code == "" {
		code = "0"
		if status != "" && !strings.EqualFold(status, "Success") {
			code = status // failure or interrupted, with no code given
		}
	}
	g["status"] = map[string]any{"errorCode": code, "failureReason": row["Failure reason"]}
	g["deviceDetail"] = map[string]any{"deviceId": row["Device ID"], "operatingSystem": row["Operating System"], "browser": row["Browser"]}
	ev, ok := entraSignInEvent(ctx, g, ref, "")
	if !ok {
		return ev, false
	}
	delete(ev.Fields, "record_prefix")
	delete(ev.Fields, "record_truncated")
	ev.Fields["record"] = row
	setField(ev.Fields, "status", status)
	setField(ev.Fields, "mfa_result", str(row["Multifactor authentication result"]))
	return ev, true
}
