//go:build !ios_extension

// §21's types every leg decodes: GET /abuse/status's body, which a sidecar reads with its own client
// token and the page Worker reads too, so nothing here names a connect type or operator-core. A
// network's §21.7 standing is in api_abuse_standing.go, operator-core's, and in its sidecar_http twin
// (QD-856). host_abuse.go holds ServiceHost.Abuse, which only hosted engines read.
//
// The status tells a network nothing about a hold or a barred case. A hold has no field here
// (D-ABUSE-8), and api lists no action of a case that a sealing order or a CSAM case bars, so such a
// case shows the network its standing alone (plan-ABUSE-small-readings #6). TestAbuseStatusHoldsNoHoldField
// holds every field to that. A change of state reaches a client as a §6 core, sock or mail hint
// (§21.16), which carries none of it: the client takes a hint as a prompt to refetch this, never as
// the state itself.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// GET /abuse/status's body (§21.16): the caller's own network's standing, whether it is verified,
// and the actions on it that have not ended.
type AbuseStatus struct {
	Standing AbuseStanding `json:"standing"`
	// network_verified (§21.7): a payment method, or the owner's verified phone or email, Apple and
	// Google sign-ins counting. Public names and internet mail need it.
	Verified bool `json:"verified"`
	// Neither lifted nor past their own end, oldest first. Empty for a network with none, and for one
	// whose every action belongs to a barred case.
	Actions []*AbuseStatusAction `json:"actions"`
	// When the network may first mail the internet, in milliseconds since the epoch, while time alone is in the way
	// (§14.7, §21.7). 0 where it already may, where something else is in the way, and from an api that gives no time.
	InternetMailTimeMs int64 `json:"internet_mail_time_ms,omitempty"`
}

// An empty list where Actions is nil, so the body holds a list whoever built it, never null.
func (self AbuseStatus) MarshalJSON() ([]byte, error) {
	// a type with the same fields and none of the methods, so this does not call itself
	type abuseStatusBody AbuseStatus
	body := abuseStatusBody(self)
	if body.Actions == nil {
		body.Actions = []*AbuseStatusAction{}
	}
	return json.Marshal(body)
}

// One action on the network, as §21.8's notice names it to its Owners and Admins: its case, category
// and target, and what it does until when. Never a reporter, a join key, a reviewer or a reason,
// which stay with api-14's rows and the abuse role.
type AbuseStatusAction struct {
	ActionId Id `json:"action_id"`
	// The case an Owner or Admin appeals (POST /abuse/appeal), and reads in GET /abuse/cases.
	CaseId Id `json:"case_id"`
	// §21.4's row, as abuse_case stores it, such as phishing or copyright.
	Category string `json:"category"`
	// What the action does, as abuse_action stores it, such as host_kill, label_kill, zone_suspend,
	// mail_halt or network_suspend.
	Kind string `json:"kind"`
	// The unit it acts on: a host, a label, a sending domain or the network (§21.4's principle 1).
	Target string `json:"target"`
	// pending while a machine's action waits for review (§21.8), which holds it meanwhile, then
	// upheld.
	ReviewState string `json:"review_state"`
	// When it was taken, in ms since the epoch.
	CreateTimeMs int64 `json:"create_time_ms"`
	// When it ends by itself, in ms since the epoch. 0: only a lift ends it.
	UntilTimeMs int64 `json:"until_time_ms"`
}

// The route as errors name it.
const abuseStatusRoute = "GET /abuse/status"

// GET /abuse/status (§21.16; Client class, on §7.4's strict_exp allowlist), with the jwt as bearer:
// the token's own network's status. Never on a packet path. An answer with no standing, or with an
// action missing its id, its case or its kind, is not the route's and is ErrSidecarApiReply. A
// standing this build does not know comes back as it was sent, for the caller to read through Known.
func (self *SidecarApi) AbuseStatus(ctx context.Context) (*AbuseStatus, error) {
	status := &AbuseStatus{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     abuseStatusRoute,
		operation: "abuse_status",
		method:    "GET",
		url:       self.settings.ApiUrl + "/abuse/status",
		bearer:    true,
	}, nil, status)
	if err != nil {
		return nil, err
	}
	if status.Standing == "" {
		return nil, fmt.Errorf("sidecar api %s: %w: no standing", abuseStatusRoute, ErrSidecarApiReply)
	}
	for _, action := range status.Actions {
		if action == nil || action.ActionId == (Id{}) || action.CaseId == (Id{}) || action.Kind == "" {
			return nil, fmt.Errorf("sidecar api %s: %w: an action with no id, case or kind", abuseStatusRoute, ErrSidecarApiReply)
		}
	}
	if status.Actions == nil {
		status.Actions = []*AbuseStatusAction{}
	}
	return status, nil
}

// POST /abuse/mail-report's body (§21.8's Burner's reports): one message's header block, base64 in JSON.
type abuseMailReportArgs struct {
	Headers []byte `json:"headers"`
}

// POST /abuse/mail-report's answer, the same whether or not the headers named a sending network.
type abuseMailReportResult struct {
	Received bool `json:"received"`
}

// The route as errors name it.
const abuseMailReportRoute = "POST /abuse/mail-report"

// What ends a header block (RFC 5322), and the two ways a parser that takes a bare line feed reads the same end, after
// which the message's text follows (mail_auth_headers.go).
var (
	abuseMailReportBlankLine      = []byte("\r\n\r\n")
	abuseMailReportBareBlankLines = [][]byte{[]byte("\n\n"), []byte("\n\r\n")}
)

// Whether headers is one header block and nothing past it: whole through its blank line, a CRLF one, with no empty line
// before it however a sender ended its lines, so no reader of the message takes a byte of it for the message's text. Both
// ends of the route hold to it: the device sends nothing else, and api refuses anything else unread.
func AbuseMailReportHeadersWhole(headers []byte) bool {
	end := bytes.Index(headers, abuseMailReportBlankLine)
	if end <= 0 || end+len(abuseMailReportBlankLine) != len(headers) {
		return false
	}
	// the block's own end, "\r\n\r\n", holds no empty line but its last
	section := headers[:len(headers)-1]
	return !slices.ContainsFunc(abuseMailReportBareBlankLines, func(blankLine []byte) bool { return bytes.Contains(section, blankLine) })
}

// POST /abuse/mail-report (§21.8, §21.16; Client class, on §7.4's strict_exp allowlist), with the jwt as bearer: the
// headers of one message URnetwork carried that a person reported as spam (mail_spam_report.go). Refuses, before
// sending, anything but one header block that ends in its blank line, so no byte of a message's text can leave by
// this route. The answer never says whether the headers named a network.
func (self *SidecarApi) AbuseMailReport(ctx context.Context, headers []byte) error {
	if !AbuseMailReportHeadersWhole(headers) {
		return fmt.Errorf("sidecar api %s: %w", abuseMailReportRoute, ErrSidecarApiArgs)
	}
	result := &abuseMailReportResult{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     abuseMailReportRoute,
		operation: "abuse_mail_report",
		method:    "POST",
		url:       self.settings.ApiUrl + "/abuse/mail-report",
		bearer:    true,
	}, &abuseMailReportArgs{Headers: headers}, result)
	if err != nil {
		return err
	}
	if !result.Received {
		return fmt.Errorf("sidecar api %s: %w", abuseMailReportRoute, ErrSidecarApiReply)
	}
	return nil
}
