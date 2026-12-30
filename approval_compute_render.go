//go:build !ios_extension

// How an approver's device shows a version-5 action (DESIGN-COMPUTE §16.3's "Canonical text shows" column, §25.10's
// kind 26, §28.8's kind 27; D-MCP-17, IC-16, IC-20; CACL-M12-02), in the one render ur approve, the daemon's approval
// methods and the sdk's approvals all show through ApprovalRender.Text(). RenderApprovalRequestDetail hands a version-5
// action here, so versions 1 to 4 render as before, byte for byte.
//
//	fields     each field the action sets, a nested message field by field under its record.proto names
//	           (enclave.shape, send.target_agent, calendar_events[1].title), never through the scalar path, which would
//	           misread a message; every string escaped by ApprovalUntrustedText, bytes in lowercase hex, numbers in
//	           decimal, an amount in nano-USD also in dollars, and a numbered value by its name beside its number
//	sections   kind 24's whole send (its text and stdin), kind 26's whole body and kind 27's whole message each in a
//	           section of its own, line by line (ApprovalUntrustedLines), never in the 2 KiB preview
//	detail     the opened CanonicalActionDetail5 (Sidecar.OpenActionDetail5) as sealed_detail.<name>; a detail that did
//	           not open takes no approval, as version 4's does
//	auto       field 70's basis and rule numbers among the fields, and for a tainted request the check's card
//	           (approval_auto_card.go's SafetyAskCard, SAFE-M13-11): "your automatic check did not approve this", the
//	           rules in words, and on the device that runs the run the reason and the offer
//	meaning    a sentence built around daemon-built fields, never from an agent's text, for each kind (see
//	           approvalComputeMeaning), and kind 19's provider disclosure line, which opens its text, from CTRUST's
//	           registry (ApprovalComputeDisclosureLines)
//	withheld   what the device could not show whole or check, each a reason it takes no approval: a string past
//	           ApprovalComputeRenderSettings.TextMaxByteCount or a list past ListMaxCount, a sealed detail that did not
//	           open, kind 19's disclosure line where no registry renders it, kind 23's host that is not its URL's in
//	           punycode, kind 25's events, whose per-event cards are MAILCAL-M13-06's, kind 27's files, which only the
//	           support conversation's card shows whole, and kind 24's release, whose versions' writer, taint and text
//	           need the release's version reader
//
// A channel-4 decision's rendering is SafetyDecisionNote's (safety_render.go). The render is a value nothing changes.
// Package-level functions are safe for concurrent use. On every leg but the ios_extension legs, as
// record_approval_render.go is.

package sidecar

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// Every Cathedral card shows the owner's badge in place of a TEE label
// (Q-CATH-8), including approvals read on a vault-only device.
const EnclaveCathedralBadge = "Cathedral: URnetwork and Cathedral can run commands inside"

// CO-116 language on a brokered, attested machine without independent
// custody evidence. The sealed action's provider cannot opt out.
// The same words on the offer, launch and approval.
const enclaveAnonymousHolderWarning = "Whoever holds this machine could read everything your devices hold, by an attack no check can detect."

// A network indexer's additional exposure before personal mailbox access.
const enclaveAnonymousIndexerWarning = "Its holder could read every member’s mail it receives."

// The version-5 render's bounds (QD-702). The package-level render reads DefaultApprovalComputeRenderSettings(), as
// the action rules read DefaultCanonicalActionSettings(); threading each device's own instance through is the review
// phase's settings sweep (QD-706).
type ApprovalComputeRenderSettings struct {
	// The most bytes one string of a version-5 action may hold for the render to show it whole: 64 KiB, twice the
	// 32 KiB a send's stdin and a call's body may hold (§16.3, §25.10). A longer one is shown cut and takes no
	// approval, since a person approves only what they were shown whole.
	TextMaxByteCount int
	// The most entries one repeated field may hold for the render to show it whole: 256. A longer list takes no
	// approval.
	ListMaxCount int
}

// The render's defaults, the only place one is set.
func DefaultApprovalComputeRenderSettings() *ApprovalComputeRenderSettings {
	return &ApprovalComputeRenderSettings{
		TextMaxByteCount: 64 * 1024,
		ListMaxCount:     256,
	}
}

// What renders a disclosure's summary line on this device: CTRUST's registry (CTRUST-M11-01's
// ComputeDisclosureRegistry.Line), in the person's locale. An error, or no source at all, renders none, and a card that
// the line opens (§16.3) then takes no approval until the device holds it (ApprovalRender.AwaitsDisclosure). Safe for
// concurrent use.
type ApprovalComputeDisclosureLines interface {
	ApprovalDisclosureLine(id string) (string, error)
}

// What builds a Sidecar's disclosure lines: CTRUST's file registers one from an init function
// (registerApprovalComputeDisclosureLines). Nil until it does.
var approvalComputeDisclosureLinesSource func(sidecar *Sidecar) ApprovalComputeDisclosureLines

// Registers what gives a Sidecar's disclosure lines, from an init function in CTRUST's file. A second registration, or
// a nil one, is a build error, which panics as registerComputeComponent does.
func registerApprovalComputeDisclosureLines(source func(sidecar *Sidecar) ApprovalComputeDisclosureLines) {
	if source == nil || approvalComputeDisclosureLinesSource != nil {
		panic("approval disclosure lines registered twice or as nil")
	}
	approvalComputeDisclosureLinesSource = source
}

// This sidecar's disclosure lines, nil where no registry is registered.
func (self *Sidecar) approvalComputeDisclosureLines() ApprovalComputeDisclosureLines {
	if self == nil || approvalComputeDisclosureLinesSource == nil {
		return nil
	}
	return approvalComputeDisclosureLinesSource(self)
}

// One section of a version-5 render: a field's whole text apart from the fields.
type ApprovalComputeSection struct {
	// record.proto's path of the field it shows: send.text, send.stdin, service_call.body, support.text.
	Name string
	// What it is, in the daemon's words.
	Title string
	// Its lines, each escaped (ApprovalUntrustedLines).
	Lines []string
}

// What a version-5 render adds to ApprovalRender (CACL-M12-02).
type ApprovalComputeRender struct {
	// Kind 19's provider disclosure, by its id (enclave:<provider>) and its summary line, which opens its text; empty
	// for every other kind, and the line empty where it did not render.
	DisclosureId string
	Disclosure   string
	// The whole send, body or message, each in its own section.
	Sections []*ApprovalComputeSection
	// What approving it exposes, each a sentence of Meaning or of a line by its id: an app says it above the buttons.
	Exposures []*ApprovalNote
	// What the person should notice beside the action, each a sentence by its id: a value holding characters the render
	// escaped, a calendar event's warning.
	Flags []*ApprovalNote
	// Why this device takes no approval of the action, each a sentence by its id; empty where it showed the action whole.
	Withheld []*ApprovalNote
	// A tainted request whose field 70 the card shows: the check did not approve it, field 70's rules in words, and
	// on the device that runs the run the reason and, where it is not_acknowledged, the offer (approval_auto_card.go).
	// Nil for any other request.
	Auto *SafetyAskCard
}

// The inputs of a version-5 render.
type ApprovalComputeRenderArgs struct {
	// The request as Pending parsed it, its action at version 5.
	Request *StoredApprovalRequest
	// What its sealed_detail opened to on this device (Sidecar.OpenActionDetail5): nil for an action that carries none,
	// or one that did not open, which then takes no approval.
	Detail *protocol.CanonicalActionDetail5
	// Kind 19's disclosure line's source, and kind 29's for each disclosure its standing approval acknowledges; nil
	// renders none, and a kind-19 card, or a kind-29 card acknowledging one, takes no approval.
	Disclosures ApprovalComputeDisclosureLines
	// What an import's model costs by this device's own catalog, in words; empty where it lists no such model. The
	// signed action names the model and no price of it.
	ImportPrice string
	// The installed import a kind 22's enclave belongs to, by the name in the person's own vault; empty for any other
	// enclave, and on a device that can't read it. The signed action never names an import, since the broker reads it.
	ImportName string
	// Nil reads DefaultApprovalComputeRenderSettings().
	Settings *ApprovalComputeRenderSettings
	// The reason this device's check journaled for the request's ask (§27.6's number), with RunningDevice set where
	// this device runs the run; 0 and false elsewhere, where the card shows field 70's rules alone (§27.9).
	AutoReason    uint32
	RunningDevice bool
}

// What a version-5 render withholds of kind 25, whose events the calendar's card shows, one card each with its switch
// (MAILCAL-M13-06's approval_compute_calendar.go), on an approver's device that builds it.
const approvalComputeCalendarCardsWithheld = "a calendar write's events are shown one card each, with its switch, only by the calendar's card"

// The fields a version-5 render shows as sections, by message and field name.
var approvalComputeSectionFields = map[string]string{
	"SendFields.text":                 "the whole of what is sent",
	"SendFields.stdin":                "the whole of the command's stdin",
	"ServiceCallFields.body":          "the whole body the call sends",
	"SupportFields.text":              "the whole message",
	"CalendarEventAction.description": "the event's whole description",
	"DeviceActionFields.body":         "the whole action body",
}

// The fields that hold nano-USD, by message and field name.
var approvalComputeUsdFields = []string{"EnclaveFields.price_per_hour", "EnclaveFields.reserve_nano_usd", "BudgetFields.amount", "BudgetFields.current", "ImportFields.budget_month",
	"CanonicalAction.spend_limit_nano_usd"}

// The fields that hold unix seconds, by message and field name.
var approvalComputeSecondsFields = []string{"BundleManifest.first", "BundleManifest.last"}

// The names of the numbered values version 5's uint32 fields carry, by message and field name (§16.3, §23.9, §25.10,
// §27.9, §28.8; QD-1391's direct).
var approvalComputeValueNames = map[string]map[uint64]string{
	"EnclaveFields.reserve_month":   {uint64(enclaveReserveOn): "on", uint64(enclaveReserveOff): "off"},
	"CanonicalAction.egress_mode":   {1: "auto", 2: "exits", 3: "none", uint64(approvalComputeEgressModeDirect): "direct"},
	"BudgetFields.period":           {1: "day", 2: "month", 3: "run"},
	"SendFields.mode":               {1: "prompt", 2: "steer", 3: "follow_up"},
	"ContextFields.act":             {1: "continue", 2: "cross"},
	"CalendarEventAction.operation": {1: "add", 2: "change", 3: "remove"},
	"ServiceCallFields.class":       {1: "write", 2: "send"},
	"AutoFields.basis":              {1: "taint", 2: "always"},
	"CanonicalActionDetail5.role":   {1: "agents", 2: "indexer"},
	"SupportFields.kind":            {1: "bug", 2: "feature", 3: "question", 4: "praise", 5: "security", 6: "other", 7: "review", 8: "fix_check"},
	"SupportFields.worked":          {uint64(supportWorkedNumberYes): "yes", uint64(supportWorkedNumberNo): "no"},
	"SupportFields.readers":         {supportReaderPerson: "a person", supportReaderTriage: "a person and authorized AI triage", supportReaderOwn: "a person and URnetwork's own AI"},
	"FileFields.type":               {1: "text", 2: "png", 3: "jpeg"},
}

// An amount of nano-USD in dollars, exactly: at least two places, more only where the amount needs them.
func approvalComputeUsd(nanoUsd uint64) string {
	fraction := strings.TrimRight(fmt.Sprintf("%09d", nanoUsd%1_000_000_000), "0")
	for len(fraction) < 2 {
		fraction += "0"
	}
	return "$" + strconv.FormatUint(nanoUsd/1_000_000_000, 10) + "." + fraction
}

// One render's working state.
type approvalComputeRenderer struct {
	settings *ApprovalComputeRenderSettings
	action   *protocol.CanonicalAction
	render   *ApprovalRender
	compute  *ApprovalComputeRender
	// the fields by path, for the meaning
	shown map[string]string
	// kinds 29's and 28's bodies as renderDeviceActionCard read them back, nil where none did
	programStanding *ProgramStandingApproval
	programShare    *ProgramShareApproval
	// which entry of a list the next lines belong to, from 1; 0 outside one, and where it holds one entry
	entry int
}

// Adds a reason the action takes no approval here: its id, an ApprovalNote* one, and its English sentence.
func (self *approvalComputeRenderer) withhold(id string, format string, a ...any) {
	self.compute.Withheld = approvalNotesWith(self.compute.Withheld, approvalNoteSaying(id, fmt.Sprintf(format, a...)))
}

// Names what approving the action exposes, and returns its sentence as the meaning goes on from it.
func (self *approvalComputeRenderer) expose(note *ApprovalNote) string {
	self.compute.Exposures = approvalNotesWith(self.compute.Exposures, note)
	return strings.TrimSuffix(note.Text, ".")
}

// Flags the field name, whose text holds characters the render escaped.
func (self *approvalComputeRenderer) hidden(name string) {
	self.compute.Flags = approvalNotesWith(self.compute.Flags,
		approvalNoteSaying(ApprovalNoteRequestHidden, name+" holds characters shown escaped as \\u{...}"))
}

// Adds one field.
func (self *approvalComputeRenderer) field(name string, value string) {
	self.render.Fields = append(self.render.Fields, &ApprovalRenderField{Name: name, Value: value})
	self.shown[name] = value
}

// A string escaped as one line, past the bound cut and withheld, a value holding escaped characters flagged.
func (self *approvalComputeRenderer) text(name string, text string) string {
	if self.settings.TextMaxByteCount < len(text) {
		self.withhold(ApprovalNoteRequestLong, "%s holds %d bytes, more than this device shows whole", name, len(text))
		text = text[:self.settings.TextMaxByteCount]
	}
	if ApprovalUntrustedHidden(text) {
		self.hidden(name)
	}
	return ApprovalUntrustedText(text)
}

// A section of its own, its text whole line by line, or cut and withheld past the bound.
func (self *approvalComputeRenderer) section(name string, title string, text string) {
	if self.settings.TextMaxByteCount < len(text) {
		self.withhold(ApprovalNoteRequestLong, "%s holds %d bytes, more than this device shows whole", name, len(text))
		text = text[:self.settings.TextMaxByteCount]
	}
	if ApprovalUntrustedHidden(strings.ReplaceAll(text, "\n", "")) {
		self.hidden(name)
	}
	self.compute.Sections = append(self.compute.Sections, &ApprovalComputeSection{Name: name, Title: title, Lines: ApprovalUntrustedLines(text)})
	self.shown[name] = text
}

// The page's line, by its id, for the section just added: outside text, whole.
func (self *approvalComputeRenderer) sectionLine(id string) {
	section := self.compute.Sections[len(self.compute.Sections)-1]
	line := approvalLineSaying(id, section.Name, approvalContent(id, strings.Join(section.Lines, "\n")))
	line.Outside, line.Entry = true, self.entry
	self.render.Lines = append(self.render.Lines, line)
}

// Adds a field of the render's own, which no field of the action holds, and its line.
func (self *approvalComputeRenderer) fieldSaying(id string, name string, text string, value *ApprovalNoteValue) {
	self.field(name, text)
	line := approvalLineSaying(id, name, value)
	line.Entry = self.entry
	self.render.Lines = append(self.render.Lines, line)
}

// One scalar value as the render shows it, by its message and field.
func (self *approvalComputeRenderer) scalar(name string, key string, field protoreflect.FieldDescriptor, value protoreflect.Value) string {
	switch field.Kind() {
	case protoreflect.StringKind:
		if key == "DeviceActionFields.title" && self.action.GetKind() == uint32(SidecarActionTaintedSend) &&
			value.String() == approvalHarnessReviewTitle {
			return approvalHarnessReviewWords
		}
		return self.text(name, value.String())
	case protoreflect.BytesKind:
		return hex.EncodeToString(value.Bytes())
	case protoreflect.BoolKind:
		return strconv.FormatBool(value.Bool())
	case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
		protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind:
		text := strconv.FormatInt(value.Int(), 10)
		if slices.Contains(approvalComputeSecondsFields, key) {
			text += " (" + time.Unix(value.Int(), 0).UTC().Format(time.RFC3339) + ")"
		}
		return text
	case protoreflect.EnumKind:
		number := value.Enum()
		text := strconv.FormatInt(int64(number), 10)
		if enumValue := field.Enum().Values().ByNumber(number); enumValue != nil {
			text += " (" + strings.ToLower(string(enumValue.Name())) + ")"
		}
		return text
	}
	number := value.Uint()
	text := strconv.FormatUint(number, 10)
	if slices.Contains(approvalComputeUsdFields, key) {
		return approvalComputeUsd(number) + " (" + text + " nano-USD)"
	}
	if names, ok := approvalComputeValueNames[key]; ok {
		if name, named := names[number]; named {
			return text + " (" + name + ")"
		}
		return text + " (unnamed)"
	}
	return text
}

// One field of message, which a render shows under name: a section, a nested message field by field, a list entry by
// entry, or a scalar.
func (self *approvalComputeRenderer) value(name string, field protoreflect.FieldDescriptor, value protoreflect.Value) {
	key := string(field.ContainingMessage().Name()) + "." + string(field.Name())
	nested := field.Kind() == protoreflect.MessageKind || field.Kind() == protoreflect.GroupKind
	if field.IsMap() {
		// version 5 declares no map; a parse would have refused one
		self.withhold(ApprovalNoteRequestNewer, "%s is a map this device does not show", name)
		return
	}
	if field.IsList() {
		list := value.List()
		if self.settings.ListMaxCount < list.Len() {
			self.withhold(ApprovalNoteRequestLong, "%s holds %d entries, more than this device shows whole", name, list.Len())
			return
		}
		if key == "DeviceActionFields.lines" || key == "DeviceActionFields.taint_reasons" {
			values, texts := []protoreflect.Value{}, []string{}
			for i := 0; i < list.Len(); i += 1 {
				lineName := fmt.Sprintf("%s[%d]", name, i)
				text := self.text(lineName, list.Get(i).String())
				self.field(lineName, text)
				values, texts = append(values, list.Get(i)), append(texts, text)
			}
			self.render.addLine(name, field, values, texts).Entry = self.entry
			return
		}
		if !nested {
			values, texts := make([]protoreflect.Value, 0, list.Len()), make([]string, 0, list.Len())
			for i := 0; i < list.Len(); i += 1 {
				values, texts = append(values, list.Get(i)), append(texts, self.scalar(fmt.Sprintf("%s[%d]", name, i), key, field, list.Get(i)))
			}
			self.field(name, strings.Join(texts, ", "))
			self.render.addLine(name, field, values, texts).Entry = self.entry
			return
		}
		first := 0
		if key == "CanonicalAction.calendar_events" {
			// a person types an event's number, which counts from 1 (calendarEventNumber)
			first = 1
		}
		for i := 0; i < list.Len(); i += 1 {
			if 1 < list.Len() {
				self.entry = i + 1
			}
			self.message(fmt.Sprintf("%s[%d]", name, first+i), list.Get(i).Message())
		}
		self.entry = 0
		return
	}
	if nested {
		self.message(name, value.Message())
		return
	}
	if title, ok := approvalComputeSectionFields[key]; ok {
		form, _ := approvalLineFormOf(self.render.Kind, field)
		switch field.Kind() {
		case protoreflect.StringKind:
			self.section(name, title, value.String())
			if !form.said {
				self.sectionLine(form.id)
			}
			return
		case protoreflect.BytesKind:
			self.section(name, title, string(value.Bytes()))
			self.sectionLine(form.id)
			return
		}
	}
	text := self.scalar(name, key, field, value)
	self.field(name, text)
	self.render.addLine(name, field, []protoreflect.Value{value}, []string{text}).Entry = self.entry
}

// A nested message field by field, under prefix.
func (self *approvalComputeRenderer) message(prefix string, message protoreflect.Message) {
	for _, number := range setFieldNumbers(message) {
		field := message.Descriptor().Fields().ByNumber(number)
		self.value(prefix+"."+string(field.Name()), field, message.Get(field))
	}
}

// The render of a request whose action is at version 5, as the file header says.
func RenderApprovalRequestCompute(args *ApprovalComputeRenderArgs) *ApprovalRender {
	request := args.Request
	action := request.Action.Action
	settings := args.Settings
	if settings == nil {
		settings = DefaultApprovalComputeRenderSettings()
	}
	render := approvalRenderHead(request)
	render.Compute = &ApprovalComputeRender{}
	renderer := &approvalComputeRenderer{
		settings: settings,
		action:   action,
		render:   render,
		compute:  render.Compute,
		shown:    map[string]string{},
	}
	if action.GetVersion() != canonicalActionVersionCompute {
		renderer.withhold(ApprovalNoteRequestNewer, "the action is at version %d, not version 5", action.GetVersion())
	}
	message := action.ProtoReflect()
	for _, number := range setFieldNumbers(message) {
		switch number {
		case canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldScope, approvalRenderPreviewField:
			continue
		case canonicalActionFieldSealedDetail:
			render.Sealed = true
			continue
		}
		field := message.Descriptor().Fields().ByNumber(number)
		renderer.value(string(field.Name()), field, message.Get(field))
	}
	render.addUnsetLines(message)
	// the request's own daemon-built fields, its uses among them
	requestMessage := request.Request.ProtoReflect()
	for _, number := range append(slices.Clone(approvalRequestDetailFields), approvalRequestFieldUses) {
		field := requestMessage.Descriptor().Fields().ByNumber(number)
		if requestMessage.Has(field) {
			render.addField(string(field.Name()), field, requestMessage.Get(field))
		}
	}
	if render.Sealed {
		if args.Detail == nil {
			renderer.withhold(ApprovalNoteRequestSealed, "its sealed detail did not open on this device")
		} else {
			render.Opened = true
			renderer.message(strings.TrimSuffix(approvalRenderSealedPrefix, "."), args.Detail.ProtoReflect())
			if args.Detail.GetImport() != nil {
				if CheckCanonicalActionDetail5(action, args.Detail) != nil {
					renderer.withhold(ApprovalNoteRequestMismatch, "the sealed import is incomplete or differs from its enclave")
				}
				var line string
				if args.Disclosures != nil {
					line, _ = args.Disclosures.ApprovalDisclosureLine("import:enclave")
				}
				if line == "" {
					renderer.withhold(ApprovalNoteDisclosureMissing, "the import disclosure is unavailable")
				} else {
					shown := renderer.text("import.disclosure", line)
					renderer.fieldSaying(ApprovalLineDisclosure, "import.disclosure", shown, approvalContent(ApprovalLineDisclosure, shown))
				}
			}
		}
	}
	renderer.kindChecks(request, args.Disclosures)
	render.Compute.Auto = SafetyAskCardOf(request, args.AutoReason, args.RunningDevice)
	render.Meaning, render.Meanings = renderer.meaning(args), approvalMeaningNotes(request, args.Detail)
	if request.Request.GetVersion() == approvalRequestVersion3 {
		render.Meaning = "Approving sends this request. " + render.Meaning
	}
	if approvalScheduledScope(action) {
		render.Meaning = "This action needs your approval under the program’s schedule. " + render.Meaning
	}
	render.Unshown = 0 < len(render.Compute.Withheld)
	return render
}

// The specific exposure the network's mail setup and the approving
// device must both show for the dedicated host (§11.10, Q-CATH-9).
const enclaveIndexerCathedralMailWarning = "Cathedral and anyone with URnetwork's account key can read this mail, including password reset messages."

// What each kind's card needs beyond its fields: kind 19's disclosure line, kind 23's host held to its URL, and the
// kinds whose card this render does not build.
func (self *approvalComputeRenderer) kindChecks(request *StoredApprovalRequest, disclosures ApprovalComputeDisclosureLines) {
	action := self.action
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionEnclaveCreate:
		provider := action.GetEnclave().GetProvider()
		self.compute.DisclosureId = "enclave:" + provider
		if disclosures == nil {
			self.withhold(ApprovalNoteDisclosureMissing, "the provider's disclosure line, which opens this card, does not render on this device")
			return
		}
		line, err := disclosures.ApprovalDisclosureLine(self.compute.DisclosureId)
		if err != nil || line == "" {
			self.withhold(ApprovalNoteDisclosureMissing, "the provider's disclosure line, which opens this card, does not render on this device")
			return
		}
		self.compute.Disclosure = self.text("disclosure", line)
		self.render.Lines = append(self.render.Lines, approvalLineSaying(ApprovalLineDisclosure, "disclosure", approvalContent(ApprovalLineDisclosure, self.compute.Disclosure)))
	case SidecarActionFetchUnlistedUrl, SidecarActionMailUnsubscribe:
		host, converted := ApprovalUntrustedUrlHost(action.GetUrl())
		switch {
		case host == "":
			self.withhold(ApprovalNoteLinkUnknown, "the URL names no host this device can read")
		case !converted:
			self.withhold(ApprovalNoteLinkHost, "the URL's host does not convert to punycode, so the host it reaches cannot be shown")
		case host != action.GetHost():
			self.withhold(ApprovalNoteRequestMismatch, "the action's host is not its URL's host in punycode")
		default:
			// the host field's line says it
			self.field("url.host", host)
		}
	case SidecarActionTaintedSend:
		if action.GetDeviceAction() != nil {
			if err := approvalHarnessReviewCheck(action); err != nil {
				self.withhold(ApprovalNoteRequestMismatch, "the attached task does not bind its complete review")
				return
			}
			self.deviceLines(approvalHarnessPageLines(action.GetDeviceAction().GetLines()), "device_action.title", "device_action.lines")
			return
		}
		send := action.GetSend()
		if 0 < len(send.GetRefs()) && send.GetText() == "" && send.GetStdin() == "" {
			// a release: its versions' writer, taint and whole text are what the card shows (§16.3)
			self.release(request, disclosures)
		}
	case SidecarActionCalendarWrite:
		// the calendar's card (approval_compute_calendar.go) replaces this where the approver's device builds it
		self.withhold(ApprovalNoteRequestNewer, approvalComputeCalendarCardsWithheld)
	case SidecarActionSupportSend:
		if 0 < len(action.GetSupport().GetFiles()) {
			// the file cards (approval_compute_support_files.go) replace this where the device holds the files
			self.withhold(ApprovalNoteSupportFiles, approvalComputeSupportFilesWithheld)
		}
	case SidecarActionDeliveryReview:
		review, err := parseDeliveryReviewAction(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the delivery preview does not match the failed review")
			return
		}
		self.deviceLines(review.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionGitRepositoryUse:
		use, err := parseGitRepositoryUse(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the card doesn't say what its action does")
			return
		}
		self.deviceLines(use.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionGitPush:
		push, err := parseGitPush(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the card doesn't say what its push does")
			return
		}
		self.deviceLines(push.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionAssistantUse:
		use, err := parseAssistantUse(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the card doesn't say what its assistant may do")
			return
		}
		self.deviceLines(use.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionGivenFolderChange:
		change, err := parseGivenFolderChange(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the card doesn't say what its change does")
			return
		}
		self.deviceLines(change.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionRepositoryCreate:
		create, err := parseRepositoryCreate(action.GetDeviceAction())
		if err != nil {
			self.withhold(ApprovalNoteRequestMismatch, "the card doesn't say which repository it makes")
			return
		}
		self.deviceLines(create.pageLines(), "device_action.title", "device_action.target", "device_action.lines", "device_action.body")
	case SidecarActionProgramShare, SidecarActionProgramSchedule, SidecarActionThreadsFinish:
		// the body read back under its tool, its lines and disclosures (approval_compute_device_action_render.go)
		self.renderDeviceActionCard(disclosures)
	}
}

// A shown value or its stand-in, for a sentence.
func (self *approvalComputeRenderer) named(path string, otherwise string) string {
	if value := self.shown[path]; value != "" {
		return value
	}
	return otherwise
}

// What approving the action allows, in words around its daemon-built fields, never from an agent's text (§16.3).
func (self *approvalComputeRenderer) meaning(args *ApprovalComputeRenderArgs) string {
	action, detail := self.action, args.Detail
	enclave := action.GetEnclave()
	enclaveName := func() string {
		if enclave.GetName() != "" {
			return "enclave " + self.named("enclave.name", "")
		}
		return "enclave " + hex.EncodeToString(enclave.GetEnclaveId())
	}
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionEgressChange:
		meaning := approvalRenderMeaning(action)
		if meaning == "" {
			meaning = "Change sidecar " + hex.EncodeToString(action.GetSubject()) + "'s egress"
		}
		return meaning + ", after it took tainted input there"
	case SidecarActionEnclaveCreate:
		name := "an enclave whose name did not open on this device"
		if detail != nil {
			name = "enclave " + self.named("sealed_detail.name", "")
		}
		price := "at " + approvalComputeUsd(enclave.GetPricePerHour()) + " an hour"
		if enclave.GetRegion() != "" {
			if enclave.GetPricePerHour() == 0 {
				price = "price unavailable"
			}
			price += ", billed by your cloud"
		}
		meaning := fmt.Sprintf("Create %s on %s (label %s), shape %s, %s, its default egress %s", name,
			self.named("enclave.provider", "no provider"), self.named("enclave.label", "none"),
			self.named("enclave.shape", "none"), price,
			self.named("egress_mode", "unset"))
		if enclave.GetRegion() != "" {
			meaning += ", in region " + self.named("enclave.region", "")
		}
		switch enclave.GetReserveMonth() {
		case enclaveReserveOn:
			meaning += ", and reserves " + approvalComputeUsd(enclave.GetReserveNanoUsd()) + " for 30 days"
		case enclaveReserveOff:
			meaning += ", with no month reserved"
		}
		if enclave.GetProvider() == EnclaveProviderCathedral && enclave.GetLabel() == "" {
			meaning += ". " + self.expose(approvalNoteSaying(ApprovalNoteCathedralCommands, EnclaveCathedralBadge))
		} else if enclave.GetRegion() == "" && enclave.GetLabel() != "" {
			meaning += ". anonymous holder · " + self.expose(approvalNoteSaying(ApprovalNoteHolderReads, enclaveAnonymousHolderWarning))
			if detail.GetRole() == approvalComputeDetailRoleIndexer {
				meaning += ". " + self.expose(approvalNoteSaying(ApprovalNoteHolderReadsMail, enclaveAnonymousIndexerWarning))
			}
		}
		if fields := detail.GetImport(); fields != nil {
			price := approvalNoteSaying(ApprovalNoteImportPriceUnread, "This device can't read its model's price.")
			if args.ImportPrice != "" {
				price = approvalNoteSaying(ApprovalNoteImportPrice, "Its model costs "+args.ImportPrice+".", approvalContent("price", args.ImportPrice))
			}
			meaning += fmt.Sprintf(". The import has a monthly budget of %s. Nothing while stopped. %s", approvalComputeUsd(fields.BudgetMonth), self.expose(price))
			for _, note := range importReachNotes(fields.Egress) {
				meaning += ". " + self.expose(note)
			}
		}
		if detail.GetRole() == approvalComputeDetailRoleIndexer {
			meaning += ". " + self.expose(approvalNoteSaying(ApprovalNoteIndexerReadsMail, "It will read every member's incoming mail and the mailboxes members grant it"))
			if self.compute.DisclosureId == "enclave:cathedral" && enclave.GetLabel() == "" {
				self.expose(approvalNoteSaying(ApprovalNoteCathedralReadsMail, enclaveIndexerCathedralMailWarning))
				meaning += ". " + enclaveIndexerCathedralMailWarning
			}
		}
		return meaning
	case SidecarActionEnclaveEgressDirect:
		return fmt.Sprintf("Turn off %s's default egress: its traffic leaves through the provider, and the miner sees its traffic's metadata",
			enclaveName())
	case SidecarActionComputeBudgetRaise:
		budget := action.GetBudget()
		whose := "a budget"
		switch {
		case len(budget.GetAgentId()) != 0 && len(detail.GetGrantId()) != 0:
			whose = "gateway grant " + hex.EncodeToString(detail.GetGrantId()) + "'s budget, and that of its agent " +
				hex.EncodeToString(budget.GetAgentId()) + ","
		case len(budget.GetAgentId()) != 0:
			whose = "agent " + hex.EncodeToString(budget.GetAgentId()) + "'s budget"
		case len(detail.GetGrantId()) != 0:
			whose = "gateway grant " + hex.EncodeToString(detail.GetGrantId()) + "'s budget"
		case detail == nil:
			whose = "a budget whose grant did not open on this device"
		}
		period := map[uint32]string{approvalComputeBudgetPeriodDay: "a day", approvalComputeBudgetPeriodMonth: "a month",
			approvalComputeBudgetPeriodRun: "a run"}[budget.GetPeriod()]
		return fmt.Sprintf("Raise %s to %s %s, from %s", whose, approvalComputeUsd(budget.GetAmount()), period,
			approvalComputeUsd(budget.GetCurrent()))
	case SidecarActionEnclaveDelete:
		meaning := fmt.Sprintf("Remove %s (label %s): its running incarnation is revoked and its machine destroyed with everything on it, its settings are erased and its cards retired",
			enclaveName(), self.named("enclave.label", "none"))
		if args.ImportName != "" {
			meaning += ". It runs your import " + ApprovalUntrustedText(args.ImportName) + ". " + strings.TrimSuffix(importRemovalLine, ".")
		}
		return meaning
	case SidecarActionFetchUnlistedUrl:
		if approvalScheduledScope(action) {
			return fmt.Sprintf("Fetch %s at host %s", self.named("url", ""), self.named("url.host", self.named("host", "")))
		}
		if words := self.fillWords(); words != "" {
			// the value is what the person decides about: its host may be one the run may fetch from
			return fmt.Sprintf("Fetch %s, at host %s. %s", self.named("url", ""), self.named("url.host", self.named("host", "")), words)
		}
		return fmt.Sprintf("Fetch %s, at host %s: the agent composed this URL, and it appeared in nothing the run may fetch from",
			self.named("url", ""), self.named("url.host", self.named("host", "")))
	case SidecarActionTaintedSend:
		if action.GetDeviceAction() != nil {
			return "Send this whole task to a connected harness under your plan and the permissions of that device"
		}
		return self.sendMeaning()
	case SidecarActionMailUnsubscribe:
		return fmt.Sprintf("Unsubscribe from the list at host %s: one POST of List-Unsubscribe=One-Click to %s, through an exit of URnetwork's network, for the message this approval names; the list learns only that its address unsubscribes",
			self.named("url.host", self.named("host", "")), self.named("url", ""))
	case SidecarActionCalendarWrite:
		meaning := fmt.Sprintf("Write %d events to calendar %s at %s", len(action.GetCalendarEvents()),
			self.named("calendar_name", ""), self.named("calendar_host", ""))
		if approvalAsksSessionYes(action) {
			meaning += ". " + approvalMeaningSentences[ApprovalNoteDoesCalendarSession]
		}
		return meaning
	case SidecarActionServiceWrite:
		call := action.GetServiceCall()
		effect := "it changes the person's own data"
		if call.GetClass() == approvalComputeServiceClassSend {
			effect = "it reaches other people"
		}
		target := "https://" + self.named("host", "") + self.named("service_call.path", "")
		if call.GetQuery() != "" {
			target += "?" + self.named("service_call.query", "")
		}
		return fmt.Sprintf("Send %s %s through connection %s to %s as %s: %s", self.named("service_call.method", ""),
			target, self.named("service_call.label", ""), self.named("service_call.service", ""),
			self.named("service_call.account", ""), effect)
	case SidecarActionSupportSend:
		meaning := "Send this message to support"
		if notice := supportReaderNote(action.GetSupport().GetReaders()); notice != nil {
			meaning = self.expose(notice) + ". " + meaning
		} else {
			meaning = "Send this message to URnetwork's support: " + self.expose(approvalNoteSaying(ApprovalNoteSupportReaders,
				"URnetwork's support, and the subprocessors its disclosure names, will read it"))
		}
		if entry := action.GetSupport().GetEntry(); entry != "" {
			meaning += ", continuing item " + self.named("support.entry", "")
		}
		return meaning
	case SidecarActionProgramShare:
		if meaning, ok := self.deviceActionMeaning(); ok {
			return meaning
		}
		return "Share a program"
	case SidecarActionDeliveryReview:
		return "Send this action despite the failed review, subject to its usual approvals"
	case SidecarActionThreadsFinish:
		return "Finish open work as shown in this plan"
	case SidecarActionGitRepositoryUse:
		return "Let an agent use the repository " + self.named("device_action.target", "")
	case SidecarActionGitPush:
		return "Make this push to " + self.named("device_action.target", "")
	case SidecarActionAssistantUse:
		return "Let an assistant outside URnetwork use this computer's tools: " + self.named("device_action.target", "")
	case SidecarActionGivenFolderChange:
		return "Change a file in " + self.named("device_action.target", "")
	case SidecarActionRepositoryCreate:
		return "Make a new repository named " + self.named("device_action.target", "")
	case SidecarActionProgramSchedule:
		if meaning, ok := self.deviceActionMeaning(); ok {
			return meaning
		}
		return "Give a program schedule standing approval"
	}
	return ""
}

// What a kind-23 request carries of the values the person redacted, each by its kind and where it goes (§37.8's tainted
// row); empty where its action does not hold the secret rule, which its builder sets on each request that carries one.
func (self *approvalComputeRenderer) fillWords() string {
	action := self.action
	if !slices.Contains(action.GetAuto().GetRules(), approvalComputeAutoRuleSecret) {
		return ""
	}
	kinds := ScrubServiceKinds(action.GetUrl(), nil)
	if len(kinds) == 0 {
		return ""
	}
	return fmt.Sprintf("It sends the %s value you redacted to %s, its own service: ur puts the value back in place of its marker, for this request alone",
		strings.Join(kinds, " and "), self.named("url.host", self.named("host", "")))
}

// Kind 24's sentence: what is sent, by which tool, to whom, and a continuation's or crossing's counts.
func (self *approvalComputeRenderer) sendMeaning() string {
	action := self.action
	send := action.GetSend()
	var to string
	switch {
	case action.GetEnclave() != nil:
		mode := self.named("egress_mode", "an unnamed egress")
		to = fmt.Sprintf("into enclave %s (label %s, egress %s)",
			self.named("enclave.name", hex.EncodeToString(action.GetEnclave().GetEnclaveId())), self.named("enclave.label", "none"), mode)
	case len(send.GetTargetMemberId()) != 0:
		to = fmt.Sprintf("to member %s's agent %s", hex.EncodeToString(send.GetTargetMemberId()),
			self.named("send.target_agent", hex.EncodeToString(send.GetTargetAgentId())))
	default:
		to = "to sidecar " + hex.EncodeToString(action.GetSubject())
	}
	what := "a message"
	switch send.GetMode() {
	case 1:
		what = "a prompt"
	case 2:
		what = "a steer"
	case approvalComputeSendModeFollowUp:
		what = "a follow-up"
	}
	if send.GetStdin() != "" || send.GetCwd() != "" {
		what = "a command"
	}
	meaning := fmt.Sprintf("Send %s with %s %s", what, self.named("tool", "an unnamed tool"), to)
	if !approvalScheduledScope(action) {
		meaning += ", from a run tainted by " + self.named("taint_reasons", "no reason given")
	}
	if context := action.GetContext(); context != nil {
		act := "Continue"
		if context.GetAct() == approvalComputeContextActCross {
			act = "Cross with"
		}
		meaning = fmt.Sprintf("%s run %s at its node %s, %s: %d nodes, %d flagged and %d untrusted; its context holds %d mail messages, %d calendar events, %d fetched pages and %d connected services' results",
			act, hex.EncodeToString(context.GetRunId()), hex.EncodeToString(context.GetEntryId()), to, context.GetNodes(),
			context.GetFlagged(), context.GetUntrusted(), context.GetMailMessages(), context.GetCalendarEvents(),
			context.GetFetchedPages(), context.GetServiceResults())
	}
	return meaning
}
