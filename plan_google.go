//go:build !ios_extension && !sidecar_http

// Managed Google AI plans (§46). An offer is a particular device's
// session, never a broker entry. A run consumes one whole task. Sidecar
// has no Google token, API endpoint, keyring or home directory input.
package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only a verified release and account conformance can open this route.
// Owner items 13 and 14 remain outstanding. The machine and transport
// fixtures exercise the same host contract without installing a live one.
const googlePlanReleaseEnabled = false

// The stable identity of a managed session in an attached offer.
const GooglePlanSession = "plan:google"

// Refusals are closed strings. No ACP, terminal or runtime error is shown.
var (
	ErrGooglePlanMachineEgress = errors.New("Antigravity calls Google from the computer it runs on")
	ErrGooglePlanGateway       = errors.New("Google's terms bar other apps from using Antigravity as a model")
	ErrGooglePlanOwner         = errors.New("not_own_device")
	ErrGooglePlanMachine       = errors.New("choose a connected machine for your Google AI plan")
	ErrGooglePlanVersion       = errors.New("Update Antigravity")
	ErrGooglePlanRestart       = errors.New("Sign in again: your enclave restarted")
	ErrGooglePlanStopped       = errors.New("start the enclave before using your Google AI plan")
	ErrGooglePlanPermission    = errors.New("only the person who sent the task can answer this permission")
	ErrGooglePlanProtocol      = errors.New("Antigravity did not complete the task")
	ErrGooglePlanLimit         = errors.New("plan_limit")
	ErrGooglePlanWake          = errors.New("the agent has reached its hourly run limit")
)

// The managed plan has no direct sign-in, API, renewal or token fields.
func googlePlanDefinition(definition *PlanDefinition) bool {
	if definition == nil || definition.Id != PlanIdGoogle || definition.On == nil || definition.ModelFamilies != nil || definition.ModelStrengths != nil ||
		definition.Runtime != "agy" || definition.Text != GooglePlanSession ||
		definition.Name != "" && definition.Name != "Google AI" || definition.Disclosure != "" {
		return false
	}
	if _, ok := googlePlanVersion(definition.LeastVersion); !ok {
		return false
	}
	return reflect.DeepEqual(definition.SignIn, PlanSignIn{}) && reflect.DeepEqual(definition.Hosts, PlanHosts{}) &&
		reflect.DeepEqual(definition.Api, PlanApi{}) && reflect.DeepEqual(definition.Renewal, PlanRenewal{}) &&
		reflect.DeepEqual(definition.Errors, PlanErrorCodes{})
}

// Only three nonnegative base-ten components. Compare numerically, so
// 1.5.2 never satisfies the 1.5.22 usage requirement.
func googlePlanVersion(text string) ([3]int, bool) {
	var result [3]int
	parts := strings.Split(text, ".")
	if len(parts) != len(result) {
		return result, false
	}
	for index, part := range parts {
		value, err := strconv.ParseUint(part, 10, 31)
		if err != nil || strconv.FormatUint(value, 10) != part {
			return result, false
		}
		result[index] = int(value)
	}
	return result, true
}

// Both a known release and a well-formed signed minimum are required.
func googlePlanAtLeast(version, minimum string) bool {
	have, valid := googlePlanVersion(version)
	want, known := googlePlanVersion(minimum)
	return valid && known && slices.Compare(have[:], want[:]) >= 0
}

// The bounded machine behavior, independently configurable in fixtures.
type GooglePlanSettings struct {
	// Concurrent sessions per machine. A non-positive count refuses runs.
	Concurrent int
	// Agent starts per rolling hour. Zero disables agent requests.
	Wakes int
	// An idle process exits even if a thread can be loaded later.
	ProcessIdle time.Duration
	// Lifetime of an idle thread's ability to load its session.
	SessionIdle time.Duration
	// Minimum interval between visible progress updates.
	ProgressEvery time.Duration
	// Machine heartbeat and in-run usage refresh interval.
	RefreshEvery time.Duration
	// Offer age after which a machine greys and then disappears.
	GreyAfter time.Duration
	DropAfter time.Duration
	// Maximum bytes of any ACP frame or accumulated task text.
	FrameMaxByteCount int
	// Minimum free plan-container storage before enclave installation.
	InstallMinByteCount int64
}

// §46.7–12's limits, including K-131 and the agent wake allowance.
func DefaultGooglePlanSettings() *GooglePlanSettings {
	return &GooglePlanSettings{Concurrent: 2, Wakes: 20, ProcessIdle: 10 * time.Minute, SessionIdle: 30 * time.Minute,
		ProgressEvery: 5 * time.Second, RefreshEvery: 5 * time.Minute, GreyAfter: 15 * time.Minute, DropAfter: 24 * time.Hour,
		FrameMaxByteCount: 1 << 20, InstallMinByteCount: 5 << 28}
}

// One model option, and only the efforts reported for it.
type GooglePlanModel struct {
	Id      string        `json:"id"`
	Name    string        `json:"name"`
	Efforts []InferEffort `json:"efforts"`
	By      string        `json:"by"`
}

// The share remaining in a window. Google supplies no request counts.
type GooglePlanLimit struct {
	Group  string    `json:"group"`
	Window string    `json:"window"`
	Left   float64   `json:"left"`
	Resets time.Time `json:"resets"`
}

// A device on the relevant member's signed configuration. This also lets
// an admitted agents' enclave act for its sponsor, never an indexer or
// an unrelated tagged runner.
func GooglePlanOwnDevice(state *ConfigState, device, member Id, now time.Time) bool {
	if state == nil || device == (Id{}) || member == (Id{}) || state.Suspended(device) {
		return false
	}
	row, standing := state.standingSidecar(device, now.UnixMilli())
	if !standing || configRowReadOnly(row) {
		return false
	}
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	if admission, ok := ConfigRowEnclaveAdmission(row); ok {
		return admission.Agents && admission.MemberId == member && acl.EvsMember(device, member, now)
	}
	return configRowMemberDevice(row) && acl.ConsentedFor(device, member)
}

// One signed personal-vault offer. Its machine id and time come from the
// verified writer, never from the ACP transport. ManagedHost is a label.
type GooglePlanOffer struct {
	Session        string            `json:"session"`
	Harness        string            `json:"harness"`
	Kind           string            `json:"kind"`
	Label          string            `json:"label"`
	MachineId      Id                `json:"machine_id"`
	ManagedHost    string            `json:"host"`
	Enclave        bool              `json:"enclave,omitempty"`
	Incarnation    Id                `json:"incarnation,omitempty"`
	UpdatedAtMs    int64             `json:"updated_at_ms"`
	Version        string            `json:"version"`
	Account        string            `json:"account"`
	Plan           string            `json:"plan,omitempty"`
	Workspace      bool              `json:"workspace,omitempty"`
	Credits        bool              `json:"credits,omitempty"`
	Models         []GooglePlanModel `json:"models"`
	Limits         []GooglePlanLimit `json:"limits,omitempty"`
	Queued         int               `json:"queued"`
	Running        int               `json:"running"`
	Unavailable    string            `json:"unavailable,omitempty"`
	ReadOnly       bool              `json:"read_only,omitempty"`
	SandboxEnabled bool              `json:"sandbox_enabled"`
}

// The plan's own machine is its only possible network exit.
func (self *GooglePlanOffer) exit() ModelEgress {
	if self.Enclave {
		return ModelEgress("enclave:" + self.ManagedHost)
	}
	return ModelEgressDevice
}

// How old the offer is at now, the sequencer's time (statementClock), which the machine dates it by too. Neither may have
// read that time yet, so one from ahead is as old as it is far from now: a list and a task then judge it alike.
func (self *GooglePlanOffer) age(now time.Time) time.Duration {
	return now.Sub(time.UnixMilli(self.UpdatedAtMs)).Abs()
}

// Check a signed offer again before using it. A stale row stays visible
// but cannot authorize moving a task to another machine.
func (self *GooglePlanOffer) eligible(now time.Time, minimum string, settings *GooglePlanSettings) error {
	if self == nil || self.Session != GooglePlanSession || self.Kind != "managed" || self.Harness != "agy" || self.MachineId == (Id{}) ||
		self.Account == "" || self.ManagedHost == "" || self.UpdatedAtMs <= 0 ||
		self.Enclave && self.Incarnation == (Id{}) || self.Unavailable != "" || self.age(now) >= settings.GreyAfter {
		return ErrGooglePlanMachine
	}
	if !googlePlanAtLeast(self.Version, minimum) {
		return ErrGooglePlanVersion
	}
	return nil
}

// A connected local machine, the person's last explicit choice, or their
// explicit answer. No automatic move past an unavailable selection.
func GooglePlanChoose(offers []*GooglePlanOffer, local, last, explicit Id) (*GooglePlanOffer, error) {
	find := func(id Id) *GooglePlanOffer {
		for _, offer := range offers {
			if offer != nil && id != (Id{}) && offer.MachineId == id {
				return offer
			}
		}
		return nil
	}
	if explicit != (Id{}) {
		if offer := find(explicit); offer != nil {
			return offer, nil
		}
		return nil, ErrGooglePlanMachine
	}
	if offer := find(local); offer != nil {
		return offer, nil
	}
	if offer := find(last); offer != nil {
		return offer, nil
	}
	return nil, ErrGooglePlanMachine
}

// The caller's one request. There is deliberately no prior conversation,
// system prompt, tool definition, approval token or gateway binding.
type GooglePlanTask struct {
	MachineId   Id
	RunId       Id
	Model       string
	Effort      InferEffort
	Task        string
	Folder      string
	AcceptEdits bool
}

// A sanitized datum on the originating thread. A permission never has
// an option for all future calls. The person answers once on that device.
type GooglePlanEvent struct {
	RunId          Id
	Kind           string
	Text           string
	Input          int64
	Output         int64
	Untrusted      bool
	ContextPartial bool
}

// Host-side delivery of whole tasks. The attached-session transport binds
// the sender and the verified offer writer independently on every call.
type GooglePlanLink interface {
	Offers(context.Context) ([]*GooglePlanOffer, error)
	Begin(context.Context, string) (*GooglePlanChallenge, error)
	SendCode(context.Context, string, string) error
	Disconnect(context.Context, string) error
	Run(context.Context, *GooglePlanTask) (*GooglePlanEvent, error)
	Steer(context.Context, Id, Id, string) error
	Stop(context.Context, Id, Id) error
}

// A sign-in presentation only. No OAuth verifier, login or Google token.
type GooglePlanChallenge struct {
	Host      string `json:"host"`
	Url       string `json:"url,omitempty"`
	Install   string `json:"install,omitempty"`
	NeedsCode bool   `json:"needs_code,omitempty"`
}

// One provider registration. Replacing or removing it is atomic.
type googlePlanRegistration struct {
	link GooglePlanLink
}

// The transport registration remains closed until owner conformance.
// Neither a picker nor a successful policy parse can enable a live run.
func (self *Sidecar) InstallGooglePlanLink(link GooglePlanLink) (func(), error) {
	if !googlePlanReleaseEnabled || link == nil {
		return nil, ErrPlanSigninDark
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	registration := &googlePlanRegistration{link: link}
	if !plans.google.CompareAndSwap(nil, registration) {
		return nil, ErrGooglePlanMachine
	}
	return func() { plans.google.CompareAndSwap(registration, nil) }, nil
}

// The active host, if this network actually provides one.
func (self *Sidecar) googlePlanLink() GooglePlanLink {
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err == nil {
		if registration := plans.google.Load(); registration != nil {
			return registration.link
		}
	}
	return nil
}

// Read a fresh signed enablement and the personal disclosure, including
// its grace. No Team acknowledgment or machine-local preference overrides it.
func (self *Sidecar) googlePlanPolicy(ctx context.Context) (*PlanDefinition, error) {
	source, err := self.PlanDefinitionSource()
	if err != nil {
		return nil, err
	}
	definitions, err := source.PlanDefinitions()
	if err != nil {
		return nil, err
	}
	definition := definitions.Get(PlanIdGoogle)
	if definition == nil || !googlePlanDefinition(definition) {
		return nil, ErrPlanOff
	}
	check, err := self.PlanDisclosureCheck()
	if err != nil {
		return nil, err
	}
	if err := check.RequireConnect(ctx, PlanIdGoogle, ""); err != nil {
		return nil, err
	}
	return definition, nil
}

// The caller and the recipient can apply the same allow, Team, TEE and
// egress checks. Neither one is allowed to relax the other's decision.
func googlePlanAllows(key *HarnessModelsKeyRead, network *ComputeNetworkModels, model string, offer *GooglePlanOffer) error {
	if offer == nil || !strings.HasPrefix(model, PlanIdGoogle+"-") {
		return ErrGooglePlanMachine
	}
	if err := NewComputeModelGate(network, key, nil).Allows(model, ComputeLabelNone); err != nil {
		return err
	}
	if network != nil && network.Egress != "" && !network.Egress.allows(offer.exit()) {
		return ErrGooglePlanMachineEgress
	}
	if key != nil && key.Key != nil {
		if selected := key.Key.Egress[PlanIdGoogle]; selected != "" && selected != offer.exit() {
			return ErrGooglePlanMachineEgress
		}
	}
	return nil
}

// Separate two offers for the same task model by the authenticated
// machine id. The human label stays display-only and cannot route a run.
func (self *InferModelsEntry) managedPlanDestination() (string, string) {
	if self == nil || self.Kind != InferCatalogKindPlan || self.Provider != PlanIdGoogle {
		return "", ""
	}
	machine, err := ParseId(self.ManagedMachineId)
	if err != nil || machine == (Id{}) || machine.String() != self.ManagedMachineId {
		return "", ""
	}
	host := strings.TrimSpace(HarnessSanitizeLine(self.ManagedHost))
	if host == "" {
		return "", ""
	}
	return machine.String(), host
}

// Managed choices enter the display list after inference resolves its own
// catalog. They cannot reach ordinary calls, pairs or the local gateway.
func (self *Sidecar) appendGooglePlanModels(ctx context.Context, filter *InferModelsFilter, listing *InferModelsListing) {
	if filter != nil && (filter.Local || filter.Tee || filter.Provider != "" && filter.Provider != PlanIdGoogle) {
		return
	}
	link := self.googlePlanLink()
	if link == nil {
		return
	}
	definition, err := self.googlePlanPolicy(ctx)
	if err != nil {
		return
	}
	offers, err := link.Offers(ctx)
	if err != nil {
		return
	}
	view, err := self.ComputePolicy()
	if err != nil {
		return
	}
	key, err := self.ModelsKey(ctx)
	if err != nil {
		return
	}
	settings := DefaultGooglePlanSettings()
	now := self.statementTime()
	for _, offer := range offers {
		if offer == nil || offer.age(now) >= settings.DropAfter {
			continue
		}
		for _, model := range offer.Models {
			if model.By != "session" || len(model.Efforts) == 0 {
				continue
			}
			alias := PlanIdGoogle + "-" + model.Id
			row := &InferModelsEntry{Alias: alias, Provider: PlanIdGoogle, Kind: InferCatalogKindPlan, PlanName: "your Google AI plan", ModelsAtMs: offer.UpdatedAtMs, Label: ComputeLabelNone, ManagedHost: offer.ManagedHost, ManagedMachineId: offer.MachineId.String(), DisclosureId: GooglePlanSession}
			for _, effort := range model.Efforts {
				if !googlePlanEffort(effort) {
					continue
				}
				name := alias + "-" + string(effort)
				if _, err := InferParseModelName(name, DefaultInferSettings()); err != nil {
					continue
				}
				row.Names = append(row.Names, name)
				row.Efforts = append(row.Efforts, effort)
			}
			if len(row.Names) == 0 {
				continue
			}
			row.Name, row.DefaultEffort = row.Names[0], row.Efforts[0]
			if strings.Contains(strings.ToLower(model.Id), "claude") {
				row.ManagedNotice = "Anthropic's terms apply too"
			}
			if err := offer.eligible(now, definition.LeastVersion, settings); err != nil {
				row.Unavailable = err.Error()
			} else if err := googlePlanAllows(key, view.NetworkModels(), row.Name, offer); err != nil {
				row.Unavailable = err.Error()
			}
			listing.Entries = append(listing.Entries, row)
		}
	}
}

// The options the managed UI and ACP adapter can both represent.
func googlePlanEffort(effort InferEffort) bool {
	switch effort {
	case InferEffortLow, InferEffortMedium, InferEffortHigh, InferEffortXhigh, InferEffortMax:
		return true
	}
	return false
}
