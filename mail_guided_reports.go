//go:build !ios_extension && !sidecar_http

// The existing report read is client-authenticated and checked on each
// page. Only the administering device opens the network's sealed copies.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// No report or key crosses the local mail interface.
type mailGuidedApi interface {
	MailStatus(context.Context) (*MailNetworkStatus, error)
	GetMailRecords(context.Context, bool) (*MailRecords, error)
	mailGuidedReports(ctx context.Context, since int64, cursor string, limit int64, allowed func() bool) (*mailGuidedPage, error)
}

// The report and aggregate cursors advance independently in one response.
type mailGuidedPage struct {
	Complaints []*mailGuidedHome  `json:"complaints"`
	Aggregates []*mailGuidedCount `json:"aggregates"`
	Cursor     string             `json:"cursor"`
}

// A sealed copy names its first domain. Its report id is inside the seal.
type mailGuidedHome struct {
	ComplaintId string `json:"complaint_id"`
	Reporter    string `json:"reporter"`
	Type        string `json:"type"`
	Arrival     int64  `json:"arrival_time"`
	Domain      string `json:"domain"`
	Sealed      []byte `json:"sealed_report"`
}

// These rows are an index of received reports. Their counts omit external
// sources and never establish that a sender aligned.
type mailGuidedCount struct {
	Reporter   string `json:"reporter"`
	ReportId   string `json:"report_id"`
	Kind       string `json:"kind"`
	Day        int64  `json:"day"`
	Arrival    int64  `json:"arrival_time"`
	Domain     string `json:"domain"`
	PolicyType string `json:"policy_type"`
	Messages   uint64 `json:"message_count"`
	Dkim       uint64 `json:"dkim_pass_count"`
	Spf        uint64 `json:"spf_pass_count"`
}

// Bind a page to the standing client. Never log a cursor or report body.
func (self *SidecarApi) mailGuidedReports(ctx context.Context, since int64, cursor string, limit int64, allowed func() bool) (*mailGuidedPage, error) {
	if since < 0 || limit <= 0 || !allowed() {
		return nil, ErrMailRecordsApproval
	}
	query := url.Values{}
	query.Set("since", strconv.FormatInt(since, 10))
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	answer := &mailGuidedPage{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route: "GET /smtp/reports", method: http.MethodGet, operation: "smtp_reports",
		url: self.settings.ApiUrl + "/smtp/reports?" + query.Encode(), bearer: true, responseMaxByteCount: limit,
		beforeSend: func() error {
			if !allowed() {
				return ErrMailRecordsApproval
			}
			return nil
		},
	}, nil, answer)
	if err != nil || !allowed() {
		return nil, ErrMailRecordsApproval
	}
	return answer, nil
}

// One sending operator can report on several customers. Scope a report
// identity to the requested domain before joining the two projections.
type mailGuidedId struct {
	reporter string
	reportId string
}

// Only this small summary outlives one opened copy.
type mailGuidedSummary struct {
	id       string
	begin    int64
	end      int64
	messages uint64
	dkimOnly uint64
	spfOnly  uint64
	both     uint64
	aligned  bool
	level    string
	aspf     string
	arrival  int64
}

// Check consistency only after the sealed evidence proves every source
// aligned. Intake counts each passing mechanism independently, so messages
// can pass both. Derive the overlap by subtraction to avoid overflow.
func (self *mailGuidedSummary) includes(row *mailGuidedCount) bool {
	if !self.aligned || row.Messages > self.messages || row.Dkim > row.Messages || row.Spf > row.Messages {
		return false
	}
	dkimOnly := row.Messages - row.Spf
	spfOnly := row.Messages - row.Dkim
	return dkimOnly <= self.dkimOnly && spfOnly <= self.spfOnly &&
		dkimOnly <= row.Dkim && row.Dkim-dkimOnly <= self.both
}

// Try only generations the current reader may open, newest first.
// A report predating a legitimate rotation may need a predecessor key.
func (self *MailClient) guidedOpen(ctx context.Context, gkm GkmClient, newest *EvsRepoKey, home *mailGuidedHome, allowed func() bool) []byte {
	settings := self.settings.Guided
	for attempt := 0; attempt < settings.Generations && uint64(attempt) < newest.Generation(); attempt++ {
		if ctx.Err() != nil || !allowed() {
			return nil
		}
		key := newest
		if attempt != 0 {
			generation := newest.Generation() - uint64(attempt)
			older, err := gkm.RepoKey(ctx, newest.RepoId(), generation)
			if err != nil || older == nil || older.RepoId() != newest.RepoId() || older.Generation() != generation || !allowed() {
				return nil
			}
			key = older
		}
		private, err := key.DropKeyPair()
		if err != nil || !allowed() {
			return nil
		}
		raw, err := OpenMailReport(private, self.networkId, time.UnixMilli(home.Arrival), home.Sealed, settings.Report.ChunkBytes)
		if err == nil {
			return raw
		}
	}
	return nil
}

// The earliest full day has to follow both deployment and verification.
// A smaller override must never authorize a shorter history.
func (self *MailGuidedSettings) firstDay(now time.Time) time.Time {
	if self.Days < DefaultMailGuidedSettings().Days {
		return time.Time{}
	}
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -self.Days)
}

// Consume a complete rolling window of UTC days. Require both identities,
// exact report dates and positive aligned traffic on every day. A partial
// current day cannot complete yesterday or excuse a newer failed source.
func (self *MailClient) guidedEvidence(ctx context.Context, api mailGuidedApi, gkm GkmClient, key *EvsRepoKey, offer *GuidedMailPolicy, now time.Time, allowed func() bool) ([32]byte, bool) {
	var unavailable [32]byte
	settings := self.settings.Guided
	if settings.Pages <= 0 || settings.PageBytes <= 0 || settings.Report == nil || settings.Report.ChunkBytes <= 0 {
		return unavailable, false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	start := settings.firstDay(now)
	if start.IsZero() || !start.Before(today) || settings.CoverageSince.IsZero() || settings.CoverageSince.After(start) {
		return unavailable, false
	}
	counts := map[mailGuidedId]*mailGuidedCount{}
	homes := map[mailGuidedId]*mailGuidedSummary{}
	seen := map[string]bool{}
	cursors := map[string]bool{}
	cursor := ""
	evidence := sha256.New()
	digest := json.NewEncoder(evidence)
	digest.Encode(offer)
	digest.Encode(offer.policy)
	digest.Encode(offer.verifiedSince)
	digest.Encode(settings.CoverageSince.UTC())
	digest.Encode(key.Commitment())
	digest.Encode(key.Generation())
	digest.Encode(start.UnixMilli())
	for page := 0; ; page++ {
		if page >= settings.Pages || cursors[cursor] || ctx.Err() != nil || !allowed() {
			return unavailable, false
		}
		cursors[cursor] = true
		reply, err := api.mailGuidedReports(ctx, start.UnixMilli(), cursor, settings.PageBytes, allowed)
		if err != nil || reply == nil || !allowed() {
			return unavailable, false
		}
		for _, row := range reply.Aggregates {
			if row == nil || row.Kind == "" || row.Domain == "" {
				return unavailable, false
			}
			if row.Kind != "dmarc" || row.Domain != offer.Domain {
				continue
			}
			id := mailGuidedId{reporter: row.Reporter, reportId: row.ReportId}
			if row.Reporter == "" || row.ReportId == "" || row.PolicyType != "" || row.Day < start.UnixMilli() || row.Day > today.UnixMilli() ||
				row.Arrival < row.Day || row.Arrival > now.UnixMilli() || counts[id] != nil {
				return unavailable, false
			}
			counts[id] = row
			digest.Encode(row)
		}
		for _, home := range reply.Complaints {
			if home == nil || home.Type == "" {
				return unavailable, false
			}
			if home.Type == "rua" && home.Domain == "" {
				return unavailable, false
			}
			if home.Type != "rua" || home.Domain != offer.Domain {
				continue
			}
			complaintId, err := ParseId(home.ComplaintId)
			if home.Reporter == "" || err != nil || complaintId == (Id{}) || complaintId.String() != home.ComplaintId || seen[home.ComplaintId] || home.Arrival < start.UnixMilli() ||
				home.Arrival > now.UnixMilli() || len(home.Sealed) == 0 {
				return unavailable, false
			}
			seen[home.ComplaintId] = true
			raw := self.guidedOpen(ctx, gkm, key, home, allowed)
			if len(raw) == 0 {
				return unavailable, false
			}
			report := settings.summary(raw, offer.Domain, home.Reporter)
			clear(raw)
			if report == nil || !allowed() {
				return unavailable, false
			}
			// A late report for a prior day can have a home inside the window
			// while the service's aggregate index starts at the first requested day.
			if report.end <= start.UnixMilli() {
				continue
			}
			id := mailGuidedId{reporter: home.Reporter, reportId: report.id}
			if homes[id] != nil || report.end-time.Second.Milliseconds() > home.Arrival || !report.aligned || report.level != offer.Current || report.aspf != offer.aspf {
				return unavailable, false
			}
			report.arrival = home.Arrival
			homes[id] = report
			digest.Encode(home.ComplaintId)
			digest.Encode(sha256.Sum256(home.Sealed))
		}
		if reply.Cursor == "" {
			break
		}
		cursor = reply.Cursor
	}
	if len(homes) != len(counts) {
		return unavailable, false
	}
	covered := map[int64]bool{}
	for id, row := range counts {
		report := homes[id]
		if report == nil || report.arrival != row.Arrival || report.begin != row.Day || !report.includes(row) {
			return unavailable, false
		}
		day := time.UnixMilli(row.Day).UTC()
		if !day.Equal(day.Truncate(24*time.Hour)) || report.end != day.AddDate(0, 0, 1).UnixMilli() {
			return unavailable, false
		}
		covered[row.Day] = true
	}
	for day := start; day.Before(today); day = day.AddDate(0, 0, 1) {
		if !covered[day.UnixMilli()] {
			return unavailable, false
		}
	}
	return [32]byte(evidence.Sum(nil)), allowed()
}
