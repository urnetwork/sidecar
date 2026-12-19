//go:build !ios_extension

// Public DNS observations for the authenticated network. No private key,
// mailbox identifier or untrusted provider redirect enters a repair request.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The result of checking a network, with a detached list of proposed changes.
type MailRecords struct {
	Domains []*MailDomain `json:"domains"`
	Fixes   []string      `json:"fixes"`
	// Bound locally to the preview. The server cannot authorize a key replacement.
	Preview string `json:"preview,omitempty"`
}

// A label, alias, scope or verified customer domain.
type MailDomain struct {
	Departed     int64               `json:"departed,omitempty"`
	Management   string              `json:"management,omitempty"`
	Stage        string              `json:"stage,omitempty"`
	Since        int64               `json:"since,omitempty"`
	Hold         string              `json:"hold,omitempty"`
	Observations []*MailRecordChange `json:"observations,omitempty"`
	History      []*MailRecordChange `json:"history,omitempty"`
	Domain       string              `json:"domain"`
	Kind         string              `json:"kind"`
	Prompt       string              `json:"prompt"`
	Device       string              `json:"device"`
	Checked      int64               `json:"checked"`
	Records      []*MailRecord       `json:"records"`

	// Current uninterrupted customer verification in UTC milliseconds.
	// Only active, unmanaged customer domains visible to an admin supply it.
	VerifiedSince int64 `json:"verified_since,omitempty"`
}

// One authoritative finding and, where applicable, a repair on this device.
type MailRecord struct {
	Owner   string `json:"owner"`
	Type    string `json:"type"`
	State   string `json:"state"`
	Reason  string `json:"reason"`
	Want    string `json:"want"`
	Have    string `json:"have"`
	FixedBy string `json:"fixed_by,omitempty"`
	Fixed   int64  `json:"fixed,omitempty"`
	// Only a locally observed substitution supplies a replacement preview.
	Replacement string `json:"replacement,omitempty"`
}

// The daemon's recipient network and action. A replacement needs its own approval.
type MailRecordsRequest struct {
	Network string `json:"network,omitempty"`
	Action  string `json:"action"`
	Preview string `json:"preview,omitempty"`
}

var ErrMailRecordsApproval = errors.New("mail records changed or need approval on this device")

// The network-scoped reads and repair trigger. Available without an SMTP role.
type mailRecordsApi interface {
	GetMailRecords(context.Context, bool) (*MailRecords, error)
	CheckMailRecords(context.Context) (*MailRecords, error)
	RepairMailRecords(context.Context) (*MailRecords, error)
}

// Reads the latest results, requesting refresh only where the results are stale.
func (self *SidecarApi) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	path := "/mail/records"
	if check {
		path += "?check=1"
	}
	return self.requestMailRecords(ctx, http.MethodGet, path, "mail_records")
}

// Explicit Check now uses the server's per-network throttle.
func (self *SidecarApi) CheckMailRecords(ctx context.Context) (*MailRecords, error) {
	return self.requestMailRecords(ctx, http.MethodPost, "/mail/records/check", "mail_records_check")
}

// Schedules reconciliation from the network's own state. No DNS value is caller supplied.
func (self *SidecarApi) RepairMailRecords(ctx context.Context) (*MailRecords, error) {
	return self.requestMailRecords(ctx, http.MethodPost, "/mail/records/repair", "mail_records_repair")
}

// Reject the entire response on malformed observations or device-only authorization data.
func (self *SidecarApi) requestMailRecords(ctx context.Context, method, path, operation string) (*MailRecords, error) {
	route, _, _ := strings.Cut(path, "?")
	answer := &MailRecords{}
	if err := self.sendJson(ctx, &sidecarApiRequest{
		route: method + " " + route, method: method, operation: operation, url: self.settings.ApiUrl + path, bearer: true,
	}, nil, answer); err != nil {
		return nil, err
	}
	if answer.Domains == nil || answer.Fixes == nil || answer.Preview != "" {
		return nil, ErrSidecarApiReply
	}
	settings := DefaultMailRecordHistorySettings()
	now := self.apiNow()
	domainCounts := map[string]int{}
	for _, domain := range answer.Domains {
		if domain != nil {
			domainCounts[domain.Domain]++
		}
	}
	for _, domain := range answer.Domains {
		if domain == nil || !isNetworkLabelRoot(strings.TrimSuffix(domain.Domain, ".")) ||
			!slices.Contains([]string{"label", "alias", "scope", "custom"}, domain.Kind) ||
			!slices.Contains([]string{"hidden", "fix", "another_device", "ask_admin", "checking", "ours"}, domain.Prompt) ||
			domain.Checked <= 0 || domain.Records == nil {
			return nil, ErrSidecarApiReply
		}
		if domain.VerifiedSince < 0 || domain.VerifiedSince > domain.Checked || domain.VerifiedSince > 0 &&
			(domain.Kind != "custom" || domain.Prompt == "ask_admin" || domain.Departed != 0 || domain.Management != "" ||
				domain.Stage != "" || domain.Hold != "" || domain.Since != 0) {
			return nil, ErrSidecarApiReply
		}
		for _, row := range domain.Records {
			if row == nil || row.Replacement != "" || row.Owner == "" || strings.IndexFunc(row.Owner, unicode.IsControl) >= 0 ||
				!slices.Contains([]string{"MX", "TXT", "A", "AAAA", "CNAME", "TLSA", "NS"}, row.Type) ||
				!slices.Contains([]string{"ok", "propagating", "missing", "wrong", "unreachable", "bogus", "by_design", "note"}, row.State) {
				return nil, ErrSidecarApiReply
			}
		}
		if domain.Device != "" && (domain.Kind == "custom" || (domain.Prompt != "fix" && domain.Prompt != "another_device") ||
			strings.TrimSpace(domain.Device) != domain.Device || strings.IndexFunc(domain.Device, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0) {
			return nil, ErrSidecarApiReply
		}
		if !domain.validHistory() || len(domain.Observations) > 0 && domainCounts[domain.Domain] != 1 || !domain.mergeObservations(settings, now) {
			return nil, ErrSidecarApiReply
		}
	}
	return answer, nil
}

// Validate both the time window and the size of the enrolled history view.
// Both endpoints use these wire limits. Nonpositive values disable observations.
type MailRecordHistorySettings struct {
	// UTC calendar days retained for checks and visible repairs.
	HistoryDays int
	// Latest changes per record, so a flapping host cannot hide its siblings.
	ObservationLimit int
}

// Match the thirty-day mail settings view while bounding each record independently.
func DefaultMailRecordHistorySettings() *MailRecordHistorySettings {
	return &MailRecordHistorySettings{HistoryDays: 30, ObservationLimit: 32}
}

// Merge only validated transitions into the established device view. A check
// cannot claim a repair or an admin action through this optional field.
func (self *MailDomain) mergeObservations(settings *MailRecordHistorySettings, now time.Time) bool {
	if len(self.Observations) == 0 {
		return true
	}
	if self.Departed != 0 || settings.HistoryDays <= 0 || settings.ObservationLimit <= 0 {
		return false
	}
	type target struct{ owner, rrtype string }
	type sequence struct {
		count  int
		latest *MailRecordChange
	}
	visible := map[target]*sequence{}
	for _, row := range self.Records {
		key := target{owner: row.Owner, rrtype: row.Type}
		if _, exists := visible[key]; exists {
			visible[key] = nil
		} else {
			visible[key] = &sequence{}
		}
	}
	cutoff := now.UTC().AddDate(0, 0, -settings.HistoryDays).UnixMilli()
	for _, observation := range self.Observations {
		// HTTP Date establishes the server clock to whole seconds.
		if observation == nil || observation.Time <= 0 || observation.Time < cutoff ||
			observation.Time > self.Checked || time.UnixMilli(observation.Time).Unix() > now.Unix() {
			return false
		}
		events := visible[target{owner: observation.Owner, rrtype: observation.Type}]
		if events == nil || events.count >= settings.ObservationLimit ||
			events.latest != nil && (events.latest.Time <= observation.Time || events.latest.Action == observation.Action) {
			return false
		}
		switch observation.Action {
		case "check.ok", "check.propagating", "check.missing", "check.wrong",
			"check.unreachable", "check.bogus", "check.by_design", "check.note":
		case "check.dmarc_weakened":
			if self.Kind != "custom" || self.Prompt == "ask_admin" || observation.Type != "TXT" ||
				observation.Owner != "_dmarc."+strings.TrimSuffix(self.Domain, ".")+"." {
				return false
			}
		default:
			return false
		}
		events.count++
		events.latest = observation
	}
	self.History = append(self.History, self.Observations...)
	self.Observations = nil
	slices.SortStableFunc(self.History, func(a, b *MailRecordChange) int {
		return cmp.Compare(b.Time, a.Time)
	})
	return true
}

// One visible check, repair or managed-policy event. Owner is the public record name.
type MailRecordChange struct {
	Owner  string `json:"owner"`
	Type   string `json:"type"`
	Action string `json:"action"`
	Time   int64  `json:"time"`
}

// Keep the API's new projection tied to currently visible records. Nothing from an audit request,
// actor or unrelated network is an allowed history label.
func (self *MailDomain) validHistory() bool {
	if self.Departed < 0 || self.Since < 0 || !slices.Contains([]string{"", "managed", "leaving"}, self.Management) ||
		!slices.Contains([]string{"", "none", "quarantine", "reject"}, self.Stage) {
		return false
	}
	managed := self.Management != "" || self.Stage != "" || self.Since != 0 || self.Hold != ""
	if self.Kind != "custom" && (self.Departed > 0 || managed) || self.Departed > 0 && (managed || len(self.History) > 0) {
		return false
	}
	if managed && (self.Management == "" || !mailRecordsHold(self.Hold)) {
		return false
	}
	if len(self.History) == 0 {
		return true
	}
	type record struct{ owner, rrtype string }
	visible := map[record]int{}
	for _, row := range self.Records {
		if row == nil {
			return false
		}
		visible[record{owner: row.Owner, rrtype: row.Type}]++
	}
	for _, event := range self.History {
		if event == nil || event.Time <= 0 || visible[record{owner: event.Owner, rrtype: event.Type}] != 1 {
			return false
		}
		if event.Action == "repair" {
			continue
		}
		change, stage, ok := strings.Cut(event.Action, ".")
		if !ok || self.Kind != "custom" || event.Owner != "_dmarc."+strings.TrimSuffix(self.Domain, ".")+"." ||
			!slices.Contains([]string{"none", "quarantine", "reject"}, stage) ||
			!slices.Contains([]string{"manage", "leave", "removed", "changed", "reports", "unsigned", "resume", "step", "stop"}, change) {
			return false
		}
	}
	return true
}

// Accept only a bounded aggregate from the current management status.
func mailRecordsHold(value string) bool {
	switch value {
	case "", "cache", "waiting_for_reports", "removed":
		return true
	}
	parts := strings.Split(value, " ")
	if len(parts) != 3 || parts[0] != "unsigned" {
		return false
	}
	count, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || count == 0 {
		return false
	}
	prefix, err := netip.ParsePrefix(parts[2])
	if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() == 24
	}
	return prefix.Bits() == 48
}
