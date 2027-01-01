//go:build !ios_extension && !sidecar_http

// ur support report <code> (DESIGN-COMPUTE §28.4): FB section 10.3's enumerated report, unchanged. The auto tier's
// closed schema, which the sidecar fills and in which a caller chooses only the code, so no text of anyone's rides it:
//
//	report  registry, component, code and severity, from the support log's registry; occurrences, FB's buckets
//	        (1, 2-9, 10-99, 100+), and first_seen_day, from this process's ring, which must hold the code
//	client  ur's version, format-checked, the OS and arch; the harness and its version where one runs here
//	sender  the person, or an agent's opaque reference (support_auto_ref.go), never the name its free-text messages carry
//
// posted like any message from the outbox under its client_ref, tier auto, with its support:urnetwork version. The
// person's report, at a terminal no run binds and confirmed on /dev/tty, goes on the person's limits. An agent's, and
// sidecar's own of a failure, needs FB section 5's feedback.auto grant, a person's per network or per agent with an
// expiry, off until they turn it on: support_auto.go holds the grant, the auto tier's own limits and sidecar's own
// reports. An agent's with no grant is refused grant_required. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"time"
)

// What Report takes.
type SupportReportArgs struct {
	// The person's, or an agent's: a harness's process, an MCP session or the Harness.
	Surface SupportSurface
	Sender  *SupportSender
	// The code as the registry names it, component.code.
	Code string
	// What the report's client fields say of the host; its version is format-checked.
	Host *SupportLogBundleHost
	// The run the caller's process belongs to, whose harness and version the report names; nil for none.
	Run *RunFile
}

// FB section 10.3's report fields.
type SupportReportFields struct {
	Registry     int    `json:"registry"`
	Component    string `json:"component"`
	Code         string `json:"code"`
	Severity     string `json:"severity"`
	Occurrences  string `json:"occurrences"`
	FirstSeenDay string `json:"first_seen_day"`
}

// FB section 10.3's client fields, each enumerated or format-checked.
type SupportReportClient struct {
	Version        string `json:"version"`
	Os             string `json:"os"`
	Arch           string `json:"arch"`
	Harness        string `json:"harness,omitempty"`
	HarnessVersion string `json:"harness_version,omitempty"`
}

// An enumerated report as it leaves the device: FB section 10.3's schema, with the client_ref, the sender and the
// support:urnetwork version every message carries (§28.10).
type SupportReportBody struct {
	V          int                  `json:"v"`
	Product    string               `json:"product"`
	ClientRef  string               `json:"client_ref"`
	Tier       SupportTier          `json:"tier"`
	Report     *SupportReportFields `json:"report"`
	Client     *SupportReportClient `json:"client"`
	Sender     *SupportBodySender   `json:"sender"`
	Disclosure uint32               `json:"disclosure"`
}

// The code the registry names name, false for none.
func supportLogCodeNamed(name string) (SupportLogCode, bool) {
	for _, code := range SupportLogCodes() {
		if code.String() == name {
			return code, true
		}
	}
	return 0, false
}

// One enumerated report: the release's switch, the network's support, the grant, the disclosure, the code and its
// occurrences in the ring, the limits, then the outbox; it answers at once, queued.
func (self *SupportClient) Report(ctx context.Context, args *SupportReportArgs) (*SupportSendResult, error) {
	result, err := self.report(ctx, args)
	if args != nil {
		self.logAgentFailure(args.Surface, "report", err)
	}
	return result, err
}

// Report's steps.
func (self *SupportClient) report(ctx context.Context, args *SupportReportArgs) (*SupportSendResult, error) {
	if args == nil {
		return nil, errors.New("support: no report")
	}
	person := args.Surface == SupportSurfacePerson
	if !person && (args.Sender == nil || args.Sender.AgentName == "") {
		return nil, errors.New("support: an agent's report names its agent")
	}
	if !self.settings.ServiceEnabled {
		return nil, supportUnavailable("the release's switch is off")
	}
	self.turnTo()
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return nil, err
	}
	sendArgs := &SupportSendArgs{Surface: args.Surface, Sender: args.Sender}
	sources := self.currentSources()
	if !person {
		// the grant, and the auto tier's own limits
		return self.reportAsAgent(ctx, owner, sources, args)
	}

	// network: on, persons and auto_only each carry enumerated reports
	network, err := sources.networkSettings()
	if err != nil {
		return nil, err
	}
	switch {
	case network.Paused:
		return nil, self.refuse(sendArgs, supportRefused(SupportRefusalPaused))
	case network.Egress == SupportEgressOff:
		return nil, self.refuse(sendArgs, supportRefused(SupportRefusalSupportOff))
	}

	// disclosure, grace 0
	disclosureVersion, refusal := sources.approvedDisclosure()
	if refusal != nil {
		return nil, self.refuse(sendArgs, refusal)
	}
	scope, err := initialSupportScope(sources.Policy, true)
	if err != nil {
		return nil, self.refuse(sendArgs, supportRefused(SupportRefusalNoHost))
	}

	// the code, which the ring must hold
	failure, ok := self.reportedCode(args.Code)
	if !ok {
		return nil, self.refuse(sendArgs, supportRefused(SupportRefusalNotFound))
	}

	// limits, then the outbox
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	state, err := self.loadStateFor(ctx, owner)
	if err != nil {
		return nil, err
	}
	if refusal := self.limitRefusal(state, "", false); refusal != nil {
		return nil, self.refuse(sendArgs, refusal)
	}
	body, err := self.reportBody(failure, args.Host, args.Run, &SupportBodySender{Person: true}, disclosureVersion)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("support report: %w", err)
	}
	item := &supportOutboxItem{
		ClientRef:     body.ClientRef,
		Body:          encoded,
		Tier:          SupportTierAuto,
		Approved:      SupportApprovedNone,
		CreatedMillis: self.clock.Now().UnixMilli(),
		State:         supportOutboxPending,
		Disclosure:    disclosureVersion,
		Scope:         scope,
	}
	if err := self.enqueue(ctx, owner, item, [][]byte{nil}, nil); err != nil {
		return nil, err
	}
	self.logQueued(sendArgs, item, SupportLogDeciderNone)
	return &SupportSendResult{Outcome: SupportOutcomeQueued, ClientRef: body.ClientRef}, nil
}

// The registry's code named name, as the ring holds it: how often, and when first and last. False for a name that is no
// code's, and for a code the ring does not hold.
func (self *SupportClient) reportedCode(name string) (*supportLogFailure, bool) {
	code, ok := supportLogCodeNamed(name)
	if !ok {
		return nil, false
	}
	count, first := self.log.Occurrences(code)
	if count == 0 {
		return nil, false
	}
	return &supportLogFailure{code: code, count: count, first: first, last: self.clock.Now().Unix()}, true
}

// One report of failure as it leaves, under a client_ref of its own: every field from the registry, the ring's counts,
// the host's release and platform, and sender, which holds no text of anyone's.
func (self *SupportClient) reportBody(failure *supportLogFailure, host *SupportLogBundleHost, run *RunFile, sender *SupportBodySender, disclosureVersion uint32) (*SupportReportBody, error) {
	component, name, severity, ok := supportLogRegistry.code(failure.code)
	if !ok {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	clientRef, err := newSupportClientRef()
	if err != nil {
		return nil, err
	}
	version := ""
	if host != nil && host.Version != "" {
		version = "invalid"
		if supportLogVersionValid(host.Version, self.settings) {
			version = host.Version
		}
	}
	countBuckets := supportLogRegistry.countBuckets
	return &SupportReportBody{
		V:         supportBodyVersion,
		Product:   SupportProductUrnetwork,
		ClientRef: supportClientRefText(clientRef),
		Tier:      SupportTierAuto,
		Report: &SupportReportFields{
			Registry:     supportLogRegistry.version,
			Component:    component,
			Code:         name,
			Severity:     supportLogSeverityNames[severity],
			Occurrences:  supportLogBucketLabel(countBuckets, supportLogBucketIndex(countBuckets, uint64(failure.count))),
			FirstSeenDay: time.Unix(failure.first, 0).UTC().Format(time.DateOnly),
		},
		Client:     self.reportClient(version, run),
		Sender:     sender,
		Disclosure: disclosureVersion,
	}, nil
}

// A report's client fields: ur's version, and the harness run names. A name or a version of another form than the
// schema's is left out, so no text of a harness's rides a report, and a report is never refused for it.
func (self *SupportClient) reportClient(version string, run *RunFile) *SupportReportClient {
	client := &SupportReportClient{Version: version, Os: runtime.GOOS, Arch: runtime.GOARCH}
	if run == nil || !supportHarnessPattern().MatchString(run.Harness) {
		return client
	}
	client.Harness = run.Harness
	if supportLogVersionValid(run.HarnessVersion, self.settings) {
		client.HarnessVersion = run.HarnessVersion
	}
	return client
}

// What a person reads of an enumerated report in the conversation and the vault, from its body: its code, severity,
// occurrences and first day; "" for a body that is no report.
func supportReportSummary(encoded []byte) string {
	body := &SupportReportBody{}
	if err := json.Unmarshal(encoded, body); err != nil {
		return ""
	}
	return body.Report.summary()
}

// What a person reads of a report's fields; "" for none.
func (self *SupportReportFields) summary() string {
	if self == nil {
		return ""
	}
	return fmt.Sprintf("enumerated report %s.%s (%s): %s occurrences since %s", self.Component, self.Code, self.Severity,
		self.Occurrences, self.FirstSeenDay)
}

// What a person reads of the message an event brings: its text, or what its enumerated report says.
func (self *SupportServiceEvent) message() string {
	if self.Body == "" {
		return self.Report.summary()
	}
	return self.Body
}
