//go:build !ios_extension

// Public DNS observations for the authenticated network. No private key,
// mailbox identifier or untrusted provider redirect enters a repair request.
package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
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
	Domain  string        `json:"domain"`
	Kind    string        `json:"kind"`
	Prompt  string        `json:"prompt"`
	Device  string        `json:"device"`
	Checked int64         `json:"checked"`
	Records []*MailRecord `json:"records"`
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
	for _, domain := range answer.Domains {
		if domain == nil || !isNetworkLabelRoot(strings.TrimSuffix(domain.Domain, ".")) ||
			!slices.Contains([]string{"label", "alias", "scope", "custom"}, domain.Kind) ||
			!slices.Contains([]string{"hidden", "fix", "another_device", "ask_admin", "checking", "ours"}, domain.Prompt) ||
			domain.Checked <= 0 || domain.Records == nil {
			return nil, ErrSidecarApiReply
		}
		for _, row := range domain.Records {
			if row == nil || row.Replacement != "" || row.Owner == "" || strings.IndexFunc(row.Owner, unicode.IsControl) >= 0 ||
				!slices.Contains([]string{"MX", "TXT", "A", "AAAA", "CNAME", "TLSA", "NS"}, row.Type) ||
				!slices.Contains([]string{"ok", "propagating", "missing", "wrong", "unreachable", "bogus", "by_design", "note"}, row.State) {
				return nil, ErrSidecarApiReply
			}
		}
	}
	return answer, nil
}
