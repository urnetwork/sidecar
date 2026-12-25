//go:build !ios_extension

// What an approver's device shows of one request (MCP-M3-07; D-MCP-17, R-MCP-7): only the daemon-built CanonicalAction
// fields, each by its record.proto name, as the action the person approves, and the agent's summary and the action's
// preview apart, labeled untrusted, so an agent cannot carry trusted rdata, an alias or a path in prose. The request
// it renders came through ParseStoredApprovalRequest, which recomputed payload_sha256 and action_id over the stored
// bytes and refused a version this build does not know (RecordApprovals.Pending), so nothing is shown that was not
// checked.
//
// The request's uses, the count of distinct actions its agent asks the approval to cover (QD-1010), is daemon-built
// too and under request_sha256: it shows by that name after the request's other fields wherever the request sets it,
// 1 for any action but a template, and the render carries it as Uses, the count an approval signs as shown.
//
// Two more sets of daemon-built values show as the action, by QD-740 and QD-772. The request's socket_name,
// local_port, weight and alpn, which left CanonicalAction for the ApprovalRequest and which request_sha256 covers,
// show by those names after the action's fields: a listen's name comes from the opened request, and the device that
// renders it reads it against the action's grant_dst before it approves (record_approval_decide.go), a render whose
// name did not read so saying it takes no approval. A dial or route grant's sealed_detail never shows as its
// ciphertext: the approver's device opens it (CanonicalActionDetailOpener: Sidecar.OpenActionDetail, under the
// context the action's own clear fields derive, QD-771) and RenderApprovalRequestDetail shows what it holds, each
// field named sealed_detail.<name>; a render of an action whose detail was not opened says so, and such a request
// takes no approval (record_approval_decide.go), so a prefix or a port is never approved unseen.
//
// A kind whose fields alone do not say what approving it gives up also shows a sentence built around those fields,
// never from an agent's text: mail_tls_unauthenticated's names its domain and that an active URnetwork edge could read
// the mail (QD-729, §2.8 EX4), egress_change's its subject's route, by its mode and exits (QD-799), and
// bridge_expose's the machine and port, the subnets or the internet the device lets others reach through it (§17.9).
//
// Every string shown passes ApprovalPrintable, which drops C0 and C1 controls and the bidi controls, so a value cannot
// move the terminal's cursor, end a line early or reorder what follows it (§16.6's ur approve row). Bytes show as
// lowercase hex, numbers in decimal, and an audience, app mode, visitors-pay mode or egress mode by its proto name
// beside its number.
//
// A version-5 action (DESIGN-COMPUTE §16.3) renders through RenderApprovalRequestCompute (approval_compute_render.go):
// its nested messages field by field, every string escaped visibly rather than dropped (ApprovalUntrustedText), a
// send's or a body's whole text in a section of its own, and what the device could not show whole or check named as a
// reason it takes no approval. Versions 1 to 4 render here as before, byte for byte, and so does version 6, a
// publish's, with its open_routes and its visitor_pays by name (owner decisions 811, 812), each a field of its own,
// and version 7, a re-file's, with its predecessor_grant_id and publish_generation in hex beside them (QD-1867), so
// the card names the exact grant the approval replaces. A re-file shows its open_routes and visitor_pays whether set or
// not: it may clear what its predecessor allowed, which the person must read to agree to.
//
// Package-level functions are safe for concurrent use; a render is a value nothing changes. On every leg but the
// ios_extension legs.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// CanonicalAction's field numbers a render sets apart: what every action carries, and the preview it shows untrusted.
const (
	approvalRenderPreviewField  protoreflect.FieldNumber = 4
	approvalRenderAudienceField protoreflect.FieldNumber = 7
	approvalRenderAppModeField  protoreflect.FieldNumber = 33
)

// What names a field an opened sealed_detail holds, ahead of its record.proto name.
const approvalRenderSealedPrefix = "sealed_detail."

// What a render of versions 1 to 4 shows for a field it cannot show as one value: a nested message, which only version
// 5 holds and RenderApprovalRequestCompute shows field by field.
const approvalRenderUnshownValue = "(not shown by this build)"

// The action holds a field this device's render cannot show whole, so it approves nothing it did not show (D-MCP-17).
var ErrApprovalUnshown = errors.New("the action holds a field this device cannot show, so it is not approved here")

// One daemon-built field of a request's action.
type ApprovalRenderField struct {
	// record.proto's name for it, such as dns_value.
	Name string
	// Printable: a string as written, a list joined by ", ", bytes in lowercase hex, a number in decimal.
	Value string
}

// What an approver's device shows of one request.
type ApprovalRender struct {
	ApprovalId Id
	Kind       SidecarActionKind
	// record.proto's name for the kind, lowercased past its prefix: dns_set, mail_send.
	KindName string
	Version  uint32
	// A multi-use template: each use's action equals its non-empty fields, its recipients among those listed, and leaves
	// empty what its kind's row binds and it leaves empty, so an egress_change template whose meaning names no
	// requirement of default egress covers no use that requires it (QD-1060).
	Template bool
	// How many distinct actions the request asks the approval to cover (ApprovalRequest.uses; QD-1010), which an
	// approval signs as shown: 1 for any action but a template, a template's 2 or more, and 0 for a version-1
	// template, whose request names none.
	Uses uint32
	// What approving the action allows, in words around its daemon-built fields, for a kind whose fields alone do
	// not say it; empty for the rest. Printable.
	Meaning string
	// Each field the action sets, in field order, kind, version, scope, preview and sealed_detail aside, then the
	// request's socket_name, local_port, weight and alpn where set, then its uses where set, then what an opened
	// sealed_detail holds, each named sealed_detail.<name>: the action the person approves.
	Fields []*ApprovalRenderField
	// The action carries a sealed_detail, and whether Fields holds what it opened to. Sealed and not opened, the
	// device shows the rest and takes no approval.
	Sealed bool
	Opened bool
	// A listen's socket_name did not read as its action's grant_dst on this device (QD-772): an application name it
	// holds no K_sock to derive the token path of, or a name naming another socket than grant_dst does. The device
	// shows the rest and takes no approval. Set by the approver's device, which reads the name.
	NameUnread bool
	// The action holds a field this render cannot show whole: for versions 1 to 4 a nested message, which shows as
	// approvalRenderUnshownValue (approvalRenderShowsWhole); for version 5 whatever Compute.Withheld names. The device
	// shows the rest and takes no approval.
	Unshown bool
	// What a version-5 render adds (RenderApprovalRequestCompute): kind 19's disclosure line, the sections holding a
	// send's, a body's or a message's whole text, flags, and why the device takes no approval. Nil for versions 1 to 4.
	Compute *ApprovalComputeRender
	// The agent's own words and the daemon's preview, untrusted, printable.
	Summary string
	Preview string
	// Who asks, from which run and agent, the zero Id for none.
	RequesterSidecarId Id
	RunId              Id
	AgentId            Id
	Risk               SidecarRisk
	// Filed in a tainted run (TS1).
	Tainted bool
	// The entry carrying it is flagged.
	Flagged   bool
	NotAfter  time.Time
	Approvers []Id
}

// Whether r is one ApprovalPrintable drops: C0 and DEL, C1, and the bidi controls (Unicode's
// Bidi_Control property: ALM, LRM, RLM, LRE to RLO, LRI to PDI).
func approvalRenderDropped(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, 0x80 <= r && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, 0x202a <= r && r <= 0x202e, 0x2066 <= r && r <= 0x2069:
		return true
	}
	return false
}

// text with every C0, C1 and bidi control dropped, and each byte that is not UTF-8 shown as U+FFFD: what an approver's
// terminal or screen may print of an untrusted string.
func ApprovalPrintable(text string) string {
	builder := strings.Builder{}
	for len(text) != 0 {
		r, size := utf8.DecodeRuneInString(text)
		text = text[size:]
		if r == utf8.RuneError && size == 1 {
			builder.WriteRune(utf8.RuneError)
			continue
		}
		if !approvalRenderDropped(r) {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

// record.proto's name for a kind, lowercased past its prefix, or its number for one record.proto does not name.
func approvalKindName(kind SidecarActionKind) string {
	name, ok := protocol.SidecarActionKind_name[int32(kind)]
	if !ok {
		return strconv.FormatUint(uint64(kind), 10)
	}
	return strings.ToLower(strings.TrimPrefix(name, "SIDECAR_ACTION_KIND_"))
}

// What approving action allows, in words around its daemon-built fields: mail_tls_unauthenticated's sentence
// (QD-729), egress_change's (QD-799), bridge_expose's (bridgeExposeMeaning) and a share's, which half it is and the
// other network (QD-820), and empty for a kind whose fields say it themselves.
func approvalRenderMeaning(action *protocol.CanonicalAction) string {
	if aclHarnessGrantAction(action) {
		return fmt.Sprintf("Allow device %x to manage existing agents on %s until %s. They can prompt, steer or stop agents using the sponsor’s budget. They cannot launch agents or open a shell.", action.GetSubject(), action.GetGrantDst()[0], time.UnixMilli(action.GetExpiresMillis()).UTC().Format(time.RFC3339Nano))
	}
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionMailTlsUnauthenticated:
		return fmt.Sprintf("Send mail to %s through a mail server that cannot be authenticated: an active URnetwork edge could read it",
			ApprovalPrintable(action.GetHost()))
	case SidecarActionEgressChange:
		subject := hex.EncodeToString(action.GetSubject())
		switch bridge.BridgeEgressMode(action.GetEgressMode()) {
		case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
			return fmt.Sprintf("Let sidecar %s reach the internet through public egress again", subject)
		case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
			meaning := fmt.Sprintf("Send sidecar %s's internet traffic only through %s, and refuse it public egress",
				subject, ApprovalPrintable(strings.Join(action.GetGrantDst(), ", ")))
			if action.GetRequireDefaultEgress() {
				// its own clause (QD-1060)
				meaning += ", and require its devices to keep default egress on"
			}
			return meaning
		case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:
			return fmt.Sprintf("Give sidecar %s no route to the internet", subject)
		}
	case SidecarActionExpose:
		return bridgeExposeMeaning(action)
	case SidecarActionForward:
		// a share's grant (§8.11; QD-820): the other network, which the fields below name again by id
		if shareNetworkId := action.GetShareNetworkId(); len(shareNetworkId) != 0 {
			network := hex.EncodeToString(shareNetworkId)
			if !slices.ContainsFunc(action.GetGrantDst(), func(dst string) bool { return dst != "network:"+network }) {
				// its outbound half: every destination is the other network
				return fmt.Sprintf("Share with another network: let sidecar %s reach network %s", hex.EncodeToString(action.GetSubject()), network)
			}
			return fmt.Sprintf("Share with another network: let network %s reach %s", network,
				ApprovalPrintable(strings.Join(action.GetGrantDst(), ", ")))
		}
	}
	return ""
}

// What approving a bridge_expose allows (§17.9): the internet through the device, its subnets, or one port, on the
// machine the map dials. A map's request filed by a device older than its host says that it does not name the machine,
// since that device may dial any it reaches.
func bridgeExposeMeaning(action *protocol.CanonicalAction) string {
	device := hex.EncodeToString(action.GetTargetSidecarId())
	const reachers = "Let the devices your network's policy allows"
	cidrs := action.GetCidrs()
	switch {
	case slices.Contains(cidrs, "0.0.0.0/0"):
		return fmt.Sprintf("%s reach the internet through sidecar %s", reachers, device)
	case len(cidrs) != 0:
		return fmt.Sprintf("%s reach %s through sidecar %s", reachers, ApprovalPrintable(strings.Join(cidrs, ", ")), device)
	}
	what := "a port"
	if port := action.GetTargetPort(); port != 0 {
		what = fmt.Sprintf("port %d", port)
	}
	host, protocolName, named := strings.Cut(action.GetHost(), "/")
	if named {
		what = fmt.Sprintf("%s over %s", what, ApprovalPrintable(protocolName))
	}
	switch host {
	case "":
		return fmt.Sprintf("%s reach %s through sidecar %s, on a machine the request does not name", reachers, what, device)
	case "127.0.0.1", "::1":
		return fmt.Sprintf("%s reach %s of sidecar %s itself", reachers, what, device)
	}
	return fmt.Sprintf("%s reach %s of %s, another machine sidecar %s reaches", reachers, what, ApprovalPrintable(host), device)
}

// Whether every field an action of versions 1 to 4 sets shows as one value: none holds a nested message, which only
// version 5 declares, so an approver takes no approval of an action that holds one. A version-5 action's render says
// itself whether it showed the action whole (ApprovalRender.Whole).
func approvalRenderShowsWhole(action *protocol.CanonicalAction) bool {
	whole := true
	action.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		whole = !approvalRenderNested(field)
		return whole
	})
	return whole
}

// Whether field holds messages, which a render cannot show as one value.
func approvalRenderNested(field protoreflect.FieldDescriptor) bool {
	return field.Kind() == protoreflect.MessageKind || field.Kind() == protoreflect.GroupKind
}

// One field's value, printable; a nested message's approvalRenderUnshownValue.
func approvalRenderValue(field protoreflect.FieldDescriptor, value protoreflect.Value) string {
	if approvalRenderNested(field) {
		return approvalRenderUnshownValue
	}
	scalar := func(value protoreflect.Value) string {
		switch field.Kind() {
		case protoreflect.StringKind:
			return ApprovalPrintable(value.String())
		case protoreflect.BytesKind:
			return hex.EncodeToString(value.Bytes())
		case protoreflect.BoolKind:
			return strconv.FormatBool(value.Bool())
		case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
			protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind:
			return strconv.FormatInt(value.Int(), 10)
		}
		return strconv.FormatUint(value.Uint(), 10)
	}
	if field.IsList() {
		list := value.List()
		values := make([]string, 0, list.Len())
		for i := 0; i < list.Len(); i += 1 {
			values = append(values, scalar(list.Get(i)))
		}
		return strings.Join(values, ", ")
	}
	text := scalar(value)
	if field.ContainingMessage().Name() != "CanonicalAction" {
		return text
	}
	switch field.Number() {
	case approvalRenderAudienceField:
		if name, ok := protocol.AclAudience_name[int32(value.Uint())]; ok {
			text += " (" + strings.ToLower(strings.TrimPrefix(name, "ACL_AUDIENCE_")) + ")"
		}
	case approvalRenderAppModeField:
		if name, ok := protocol.AclAppMode_name[int32(value.Uint())]; ok {
			text += " (" + strings.ToLower(strings.TrimPrefix(name, "ACL_APP_MODE_")) + ")"
		}
	case canonicalActionFieldVisitorPays:
		if name, ok := protocol.AclVisitorPays_name[int32(value.Uint())]; ok {
			text += " (" + strings.ToLower(strings.TrimPrefix(name, "ACL_VISITOR_PAYS_")) + ")"
		}
	case canonicalActionFieldEgressMode:
		if name, ok := bridge.BridgeEgressMode_name[int32(value.Uint())]; ok {
			text += " (" + strings.ToLower(strings.TrimPrefix(name, "BRIDGE_EGRESS_MODE_")) + ")"
		}
	}
	return text
}

// The render of a request as Pending parsed it, its action's sealed_detail, where it carries one, not opened.
func RenderApprovalRequest(request *StoredApprovalRequest) *ApprovalRender {
	return RenderApprovalRequestDetail(request, nil)
}

// What every render of request shows whatever its version: who asks, the kind, the agent's words and the preview,
// untrusted and printable, its expiry and approvers, and the uses it names. Neither the meaning nor the fields.
func approvalRenderHead(request *StoredApprovalRequest) *ApprovalRender {
	action := request.Action.Action
	render := &ApprovalRender{
		ApprovalId:         request.ApprovalId(),
		Kind:               SidecarActionKind(action.GetKind()),
		KindName:           approvalKindName(SidecarActionKind(action.GetKind())),
		Version:            action.GetVersion(),
		Template:           action.GetScope(),
		Summary:            ApprovalPrintable(request.Request.GetSummary()),
		Preview:            ApprovalPrintable(action.GetPreview()),
		RequesterSidecarId: recordIdOf(request.Request.GetRequesterSidecarId()),
		RunId:              recordIdOf(request.Request.GetRunId()),
		AgentId:            recordIdOf(request.Request.GetAgentId()),
		Risk:               SidecarRisk(request.Request.GetRisk()),
		Tainted:            request.Request.GetTainted(),
		NotAfter:           time.UnixMilli(request.Request.GetNotAfterMillis()),
	}
	render.Uses, _ = request.Uses()
	for _, approver := range request.Request.GetApprovers() {
		render.Approvers = append(render.Approvers, recordIdOf(approver))
	}
	return render
}

// The render of a request as Pending parsed it, with what its action's sealed_detail opened to on this device
// (OpenCanonicalActionDetail, which held it to the action); nil for an action that carries none, or one this device
// could not open. A version-5 action renders through RenderApprovalRequestCompute with no detail opened and no
// disclosure line, so it takes no approval where it needs either; ApprovalApprover passes both.
func RenderApprovalRequestDetail(request *StoredApprovalRequest, detail *protocol.CanonicalActionDetail) *ApprovalRender {
	action := request.Action.Action
	if action.GetVersion() == canonicalActionVersionCompute {
		return RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request})
	}
	render := approvalRenderHead(request)
	render.Meaning = approvalRenderMeaning(action)
	if request.Request.GetVersion() == approvalRequestVersion3 {
		if SidecarActionKind(action.GetKind()) == SidecarActionMail {
			render.Meaning = "Approving sends this message. " + render.Meaning
		} else {
			render.Meaning = "Approving creates this address. " + render.Meaning
		}
	}
	message := action.ProtoReflect()
	for _, number := range setFieldNumbers(message) {
		switch number {
		case canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldScope, approvalRenderPreviewField:
			continue
		case canonicalActionFieldSealedDetail:
			// ciphertext says nothing to a person: its opened fields follow, or the render says it stayed sealed
			render.Sealed = true
			continue
		}
		field := message.Descriptor().Fields().ByNumber(number)
		if approvalRenderNested(field) {
			// only version 5 declares a nested field, which RenderApprovalRequestCompute shows: named and not approved here
			render.Unshown = true
		}
		render.Fields = append(render.Fields, &ApprovalRenderField{
			Name:  string(field.Name()),
			Value: approvalRenderValue(field, message.Get(field)),
		})
	}
	if action.GetVersion() == canonicalActionVersionTlsRefile {
		// what the re-file clears
		if !action.GetOpenRoutes() {
			render.Fields = append(render.Fields, &ApprovalRenderField{Name: "open_routes", Value: "false"})
		}
		if action.GetVisitorPays() == uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED) {
			// the wire's default, which is off
			render.Fields = append(render.Fields, &ApprovalRenderField{Name: "visitor_pays", Value: "0 (off)"})
		}
	}
	// the request's own daemon-built fields, which the parse held to the action's kind
	requestMessage := request.Request.ProtoReflect()
	for _, number := range append(slices.Clone(approvalRequestDetailFields), approvalRequestFieldUses) {
		field := requestMessage.Descriptor().Fields().ByNumber(number)
		if requestMessage.Has(field) {
			render.Fields = append(render.Fields, &ApprovalRenderField{
				Name:  string(field.Name()),
				Value: approvalRenderValue(field, requestMessage.Get(field)),
			})
		}
	}
	if render.Sealed && detail != nil {
		render.Opened = true
		detailMessage := detail.ProtoReflect()
		for _, number := range setFieldNumbers(detailMessage) {
			field := detailMessage.Descriptor().Fields().ByNumber(number)
			render.Fields = append(render.Fields, &ApprovalRenderField{
				Name:  approvalRenderSealedPrefix + string(field.Name()),
				Value: approvalRenderValue(field, detailMessage.Get(field)),
			})
		}
	}
	return render
}

// Whether the device showed the action whole, so it may approve it: nothing unshown, nothing withheld, and a sealed
// detail opened.
func (self *ApprovalRender) Whole() bool {
	if self.Unshown || (self.Sealed && !self.Opened) || self.NameUnread {
		return false
	}
	return self.Compute == nil || len(self.Compute.Withheld) == 0
}

// What ur approve prints: the kind and what approving it allows where the render says, the action's fields, then who
// asks, then the untrusted text under its own heading. Every line is printable. A version-5 render adds kind 19's
// disclosure line after the heading, each section after the fields, line by line under a bar, its flags, and each
// reason it takes no approval.
func (self *ApprovalRender) Text() string {
	lines := []string{}
	heading := fmt.Sprintf("request %s: %s", self.ApprovalId, self.KindName)
	switch {
	case self.Template && 0 < self.Uses:
		heading += fmt.Sprintf(", a template for up to %d uses, each of which must match it", self.Uses)
	case self.Template:
		heading += ", a template each use must match"
	}
	if self.Meaning != "" {
		heading += ". " + self.Meaning
	}
	lines = append(lines, heading+". The action, as this daemon built it:")
	if self.Compute != nil && self.Compute.DisclosureId != "" {
		disclosure := self.Compute.Disclosure
		if disclosure == "" {
			disclosure = "(does not render on this device)"
		}
		lines = append(lines, fmt.Sprintf("  disclosure %s: %s (ur disclosures shows its text)", self.Compute.DisclosureId, disclosure))
	}
	for _, field := range self.Fields {
		lines = append(lines, fmt.Sprintf("  %s: %s", field.Name, field.Value))
	}
	if self.Compute != nil {
		for _, section := range self.Compute.Sections {
			lines = append(lines, fmt.Sprintf("  %s, %s, untrusted text, each line after a bar:", section.Name, section.Title))
			for _, line := range section.Lines {
				lines = append(lines, "    | "+line)
			}
		}
		for _, flag := range self.Compute.Flags {
			lines = append(lines, "  note: "+flag)
		}
		for _, withheld := range self.Compute.Withheld {
			lines = append(lines, "  "+withheld+", so it takes no approval here")
		}
		if self.Compute.Auto != nil {
			lines = append(lines, self.Compute.Auto.Lines()...)
		}
	}
	if self.Sealed && !self.Opened && self.Compute == nil {
		lines = append(lines, "  sealed_detail: its prefixes and ports did not open on this device, so it takes no approval here")
	}
	if self.NameUnread {
		lines = append(lines, "  socket_name: it does not read as the action's grant_dst on this device, so it takes no approval here")
	}
	if self.Unshown && self.Compute == nil {
		lines = append(lines, "  this build cannot show every field of the action, so it takes no approval here")
	}
	asked := fmt.Sprintf("asked by sidecar %s", self.RequesterSidecarId)
	if self.RunId != (Id{}) {
		asked += fmt.Sprintf(", run %s", self.RunId)
	}
	if self.AgentId != (Id{}) {
		asked += fmt.Sprintf(", agent %s", self.AgentId)
	}
	lines = append(lines, asked)
	state := fmt.Sprintf("expires %s", self.NotAfter.UTC().Format(time.RFC3339))
	if self.Risk == SidecarRiskHigh {
		state += "; high risk"
	}
	if self.Tainted {
		state += "; the run read untrusted data"
	}
	if self.Flagged {
		state += "; its entry is flagged"
	}
	lines = append(lines, state)
	if self.Summary != "" || self.Preview != "" {
		lines = append(lines, "untrusted text the agent wrote, which is not the action:")
		var pull []string
		if self.Kind == SidecarActionServiceWrite {
			pull = programPullCardLines(self.Summary)
		}
		if 0 < len(pull) {
			lines = append(lines, "  summary: "+pull[0])
			for _, line := range pull[1:] {
				lines = append(lines, "  "+line)
			}
		} else if self.Summary != "" {
			lines = append(lines, "  summary: "+self.Summary)
		}
		if self.Preview != "" {
			lines = append(lines, "  preview: "+self.Preview)
		}
	}
	return strings.Join(lines, "\n")
}
