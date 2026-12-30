//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's model and inference methods (DESIGN-COMPUTE §6.3-§6.5, §15.1, §15.3; INFER-M11-08): what `ur models`,
// `ur infer` and a remote-mode app's Models() call, on desktop legs only, each on its call's network (§5.8's rule):
//
//	models.list       the catalog for this device and policy by canonical name (InferModelsListing), filtered by
//	                  --local, --tee or --provider
//	models.pull       a local model and, on a desktop, its engine's files, through the instance's one InferPull: a pull
//	                  runs in the daemon until it ends, whoever asked; follow streams its progress as
//	                  models.pull.progress notifications and answers once it ends (ur models pull), else the call
//	                  answers its state at once, which an app polls (Models().Pull); a pull that ended is answered once
//	models.remove     a local model's files, every state of them
//	models.settings   the person's models key, as this device reads it (§16.4; InferModelsSettings); a control-mode
//	                  egress preview also identifies the network the daemon resolved for those settings (§30.8)
//	models.set        a change to the models key: a Confirm method, the person's act on /dev/tty or in an app's UI,
//	                  refused to a caller with a harness process among its ancestors (DESIGN §5.8), written through
//	                  CACL's writer (Sidecar.SetModelsKey) and never through MCP; egress writes require the explicit id
//	models.egresses   what this device may choose for where its remote model calls leave, each choice with what the
//	                  company would see and why a refused one is refused (§30.8; Sidecar.ModelEgresses), a read
//	infer.run         one prompt through the router in a run the daemon opens for it, its events streamed as
//	                  infer.event notifications, its call recorded as a model_call through InferModelCall (R-INFER-6),
//	                  so ur infer's calls are recorded outside the Harness too; it runs as long as the model takes,
//	                  past the request's bound, and ends when its caller's session does; an agent's program reaches a
//	                  model on this device alone, since the run carries none of its own run's marks (§25.10)
//
// A refusal the router answers, disclosure_required naming its disclosure among them, is infer.run's reply rather than
// an rpc error, so ur infer can take the person's acknowledgment and ask again. ur native-host relays none of these.
// Params are read strictly. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The methods and their notifications.
const (
	DaemonMethodModelsList     = "models.list"
	DaemonMethodModelsPull     = "models.pull"
	DaemonMethodModelsRemove   = "models.remove"
	DaemonMethodModelsSettings = "models.settings"
	// The page on who can read a person's work (Sidecar.ModelTiersPage).
	DaemonMethodModelTiersPage = "models.tiers.page"
	DaemonMethodModelsSet      = "models.set"
	DaemonMethodModelsEgresses = "models.egresses"
	DaemonMethodInferRun       = "infer.run"

	DaemonNotifyModelsPullProgress = "models.pull.progress"
	DaemonNotifyInferEvent         = "infer.event"
)

// A pull's states, InferPulls'.
const (
	DaemonModelsPullRunning = InferPullRunning
	DaemonModelsPullDone    = InferPullDone
	DaemonModelsPullFailed  = InferPullFailed
)

// The harness name of the run infer.run opens.
const daemonInferRunHarness = "ur-infer"

// models.list's params.
type DaemonModelsListParams struct {
	Network string `json:"network,omitempty"`
	InferModelsFilter
}

// models.pull's params.
type DaemonModelsPullParams struct {
	Network string `json:"network,omitempty"`
	// A local model's canonical name or alias.
	Name string `json:"name"`
	// Stream the pull's progress and answer once it ends; else answer its state at once.
	Follow bool `json:"follow,omitempty"`
}

// models.pull's reply, and each of its notifications: where the pull is, InferPulls' status.
type DaemonModelsPullReply = InferPullStatus

// models.remove's params.
type DaemonModelsRemoveParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
}

// Params naming the call's network alone.
type DaemonModelsParams struct {
	Network string `json:"network,omitempty"`
}

// models.tiers.page's params: the call's network and the person's locale, empty for English.
type DaemonModelTiersPageParams struct {
	Network string `json:"network,omitempty"`
	Locale  string `json:"locale,omitempty"`
}

// The settings lookup, with an optional egress preview for a control caller.
type DaemonModelsSettingsParams struct {
	DaemonModelsParams
	EgressPreview bool `json:"egress_preview,omitempty"`
}

// The settings and the daemon-resolved network they came from.
type DaemonModelsEgressPreview struct {
	NetworkId Id `json:"network_id"`
	InferModelsSettings
}

// models.set's params: the change.
type DaemonModelsSetParams struct {
	Network string `json:"network,omitempty"`
	InferModelsChange
}

// models.egresses's reply: the choices Sidecar.ModelEgresses lists on the call's network.
type DaemonModelsEgressesReply struct {
	Choices []ModelEgressChoice `json:"choices"`
}

// infer.run's params.
type DaemonInferRunParams struct {
	Network string `json:"network,omitempty"`
	// A canonical name or an alias (§6.3).
	Model string `json:"model"`
	// The person's prompt, the call's one user message.
	Prompt string `json:"prompt"`
	// An alias's effort, none to max; empty for the model's default.
	Reasoning string `json:"reasoning,omitempty"`
}

// infer.run's reply: the run it opened, none for an agent's call that was refused before one; the canonical name the call
// ran under, its usage, and its error, the router's refusal or the call's failure; whether its model_call was recorded,
// or why not; and what no check shows of the machine that answered, for whoever shows the answer to say beside it.
type DaemonInferRunReply struct {
	RunId       Id          `json:"run_id"`
	Model       string      `json:"model,omitempty"`
	Usage       *InferUsage `json:"usage,omitempty"`
	Error       *InferError `json:"error,omitempty"`
	Recorded    bool        `json:"recorded"`
	RecordError string      `json:"record_error,omitempty"`

	GpuNotes []AttestGpuNote `json:"gpu_notes,omitempty"`
}

// What the methods act through.
type DaemonInferArgs struct {
	// Model and engine files for listing, removal and a pull when Pulls is nil.
	Pull *InferPull
	// The daemon-owned pull coordinator, shared by the methods and the daemon's lifecycle.
	Pulls *InferPulls
	// The context for a coordinator created by DaemonInferMethods.
	Ctx context.Context
	// Progress settings for a coordinator created by DaemonInferMethods. Nil uses the defaults.
	Settings *InferSettings
}

// The params of a call that do not decode, or of an unbound call: the text names nothing they held.
var errDaemonInferParams = errors.New("the model params do not decode")

// No pull on this daemon: its state is not on a disk.
var errDaemonInferNoPull = errors.New("this daemon pulls no model: its state is not on a disk")

// models.set where a harness process is among the caller's ancestors (DESIGN §5.8), or where the daemon cannot name the
// caller.
var errDaemonModelsSetUnderHarness = errors.New("the models key is the person's to set, never under a harness process (§16.4)")

// models.set without the person's confirmation.
var errDaemonModelsSetUnconfirmed = errors.New("models.set is a person's act, confirmed on /dev/tty or in an app")

// An egress change whose explicit network is absent or differs from the call's resolved network.
var errDaemonModelsEgressNetwork = errors.New("model egress changes require the resolved network id")

// models.pull on pulls, nil where the daemon pulls nothing: name's pull joined or started; with follow, its news
// streamed as notifications until it ends and the end answered, else its status now. A caller that leaves leaves the
// pull running.
func daemonModelsPull(ctx context.Context, pulls *InferPulls, call *DaemonCall, params *DaemonModelsPullParams) (*DaemonModelsPullReply, error) {
	if pulls == nil {
		return nil, errDaemonInferNoPull
	}
	if params.Name == "" {
		return nil, fmt.Errorf("%w: no model", errDaemonInferParams)
	}
	if !params.Follow {
		return pulls.Status(params.Name), nil
	}
	// gigabytes take longer than any request may: its bound stands still while the pull is followed, which ends with the
	// pull or with the caller's session
	followCtx, stopWait := call.PersonWait(ctx)
	defer stopWait()
	end, err := pulls.Follow(followCtx, params.Name, call.SessionDone, func(status *InferPullStatus) error {
		if call.Notify == nil {
			return nil
		}
		return call.Notify(DaemonNotifyModelsPullProgress, status)
	})
	if err != nil && ctx.Err() != nil {
		// the daemon stops and its pulls with it: the end a pull cut short has, which names how it resumes
		return &DaemonModelsPullReply{Name: params.Name, State: DaemonModelsPullFailed,
			Error: &InferPullError{Code: string(InferErrorCanceled), Message: "the daemon stopped"}}, nil
	}
	return end, err
}

// Whether the call's process has a harness process among its ancestors, of the runs of any network the daemon hosts, so an
// agent is none the less one where its call names another of the person's networks; true where the daemon cannot name the
// caller, the closed reading. The call's own network is asked by itself too, for a call that no daemon dispatched.
func daemonInferUnderHarness(ctx context.Context, call *DaemonCall) bool {
	if call.Hello == nil || call.Hello.PeerPid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.UnderHarness(ctx) || call.Sidecar.HarnessAncestor(ctx, int(call.Hello.PeerPid))
}

// What infer.run acts through: a Sidecar's router, its run store and its record's writer, and its clock; a test's in
// place of them.
type daemonInferRunHost struct {
	router  func() (InferRouter, error)
	openRun func(ctx context.Context, run *RunFile) error
	writer  func() (RecordWriter, error)
	clock   Clock
	// Whether an agent's program makes the call, true where nobody can say; nil for a person's.
	underHarness func(ctx context.Context) bool
}

// infer.run's host on sidecar.
func daemonInferRunHostOf(sidecar *Sidecar) *daemonInferRunHost {
	return &daemonInferRunHost{
		router: sidecar.InferRouter,
		openRun: func(ctx context.Context, run *RunFile) error {
			runs, err := sidecar.Runs()
			if err != nil {
				return err
			}
			return runs.Create(ctx, run)
		},
		writer: func() (RecordWriter, error) {
			record, err := sidecar.Record()
			if err != nil {
				return nil, err
			}
			return record.Writer(), nil
		},
		clock: sidecar.clock,
	}
}

// infer.run on host: a run opened, the prompt run, each event handed to notify, the call recorded. That run carries none
// of the marks of an agent's own (§25.10), so an agent reaches a model on this device alone, and is refused any other
// before a run opens. A name of this device's never resolves to a remote model (inferRouter.baseForModel).
func daemonInferRun(ctx context.Context, host *daemonInferRunHost, params *DaemonInferRunParams, notify func(method string, params any) error) (*DaemonInferRunReply, error) {
	if params.Model == "" || params.Prompt == "" {
		return nil, fmt.Errorf("%w: a model and a prompt", errDaemonInferParams)
	}
	router, err := host.router()
	if err != nil {
		return nil, err
	}
	// the call is recorded or it does not run (R-INFER-6): the record's writer and the run first
	writer, err := host.writer()
	if err != nil {
		return nil, fmt.Errorf("no record to keep the call in: %w", err)
	}
	clock := clockOrReal(host.clock)
	runId := NewId()
	reply := &DaemonInferRunReply{}
	request := &InferRequest{
		Model:     params.Model,
		Reasoning: params.Reasoning,
		Messages:  []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: params.Prompt}}}},
		RunId:     &runId,
		// asked for by its own model, and not under an agent (below)
		planWork: &planWork{},
		// one call a person asked for, run by no Harness
		outsideHarness: true,
	}
	// what the call ran as, for its record: the catalog resolves it as the router does
	var resolved *InferCall
	catalog, unresolved := inferCatalogForModel(ctx, router, params.Model)
	if unresolved == nil {
		if resolution, err := catalog.Resolve(params.Model, params.Reasoning); err != nil {
			unresolved = err
			if native, ok := router.(*inferRouter); ok {
				unresolved = native.refusal(catalog, params.Model, err)
			}
		} else {
			resolved = &InferCall{Request: request, Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name}
			reply.Model = resolution.Name
		}
	}
	if host.underHarness != nil && host.underHarness(ctx) {
		switch {
		case resolved == nil:
			reply.Error = inferErrorOf(unresolved)
			return reply, nil
		case resolved.Entry.Kind != InferCatalogKindLocal:
			reply.Error = &InferError{Code: InferErrorModelRefused, Model: resolved.Name,
				Message: "an agent can use only a model on this device this way: ur models --local lists them"}
			return reply, nil
		}
	}
	if err := host.openRun(ctx, &RunFile{RunId: runId, Harness: daemonInferRunHarness}); err != nil {
		return nil, fmt.Errorf("no run to record the call in: %w", err)
	}
	reply.RunId = runId
	startedAt := clock.Now()
	var events <-chan *InferEvent
	if native, ok := router.(*inferRouter); ok {
		var checked *InferCall
		checked, events, err = native.inferWithCall(ctx, request)
		if checked != nil {
			// The policy used to check and dispatch wins over the preliminary catalog.
			resolved, reply.Model = checked, checked.Name
		}
	} else {
		events, err = router.Infer(ctx, request)
	}
	if err != nil {
		reply.Error = inferErrorOf(err)
		return reply, nil
	}
	tee := resolved != nil && resolved.Entry.Kind == InferCatalogKindTee
	var attestation *protocol.AttestationResult
	var sawOutput, invalidAttestation bool
	var ownRequestId Id
	for event := range events {
		if event.requestId != (Id{}) {
			ownRequestId = event.requestId
		}
		switch event.Kind {
		case InferEventUsage:
			reply.Usage = event.Usage
		case InferEventError:
			reply.Error = event.Error
		case InferEventText, InferEventReasoning, InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
			sawOutput = true
		case InferEventAttestation:
			if !tee {
				break
			}
			switch {
			case event.Attest == nil:
				invalidAttestation = true
			case attestation != nil:
				invalidAttestation = invalidAttestation || !proto.Equal(attestation, event.Attest)
			case sawOutput:
				invalidAttestation = true
			default:
				// Keep the router's verified result independently of later notifications.
				attestation = proto.Clone(event.Attest).(*protocol.AttestationResult)
			}
		}
		if notify != nil {
			notify(DaemonNotifyInferEvent, event)
		}
	}
	reply.GpuNotes = AttestGpuNotes(attestation)
	if resolved == nil {
		reply.RecordError = "the call's model did not resolve for its record"
		return reply, nil
	}
	if invalidAttestation {
		reply.RecordError = fmt.Sprintf("%v: invalid, conflicting or late TEE attestation", ErrInferModelCallInvalid)
		return reply, nil
	}
	if attestation != nil && !daemonInferTeeAttestationMatches(resolved, attestation) {
		reply.RecordError = fmt.Sprintf("%v: attestation does not match the resolved TEE model", ErrInferModelCallInvalid)
		return reply, nil
	}
	// a remote call's charge names the id its events and its usage carry; a call no broker charges gets one here
	requestId := ""
	if ownRequestId == (Id{}) && (reply.Usage == nil || reply.Usage.requestId == (Id{})) {
		requestId = NewId().String()
	}
	body, err := InferModelCall(&InferModelCallArgs{
		Call:         resolved,
		RequestId:    requestId,
		ownRequestId: ownRequestId,
		Usage:        reply.Usage,
		Attestation:  attestation,
		StartedAt:    startedAt,
		Duration:     clock.Now().Sub(startedAt),
	})
	if err == nil {
		_, err = writer.Append(&RecordDraft{
			Kind:   RecordKindModelCall,
			Source: RecordSourceObserved,
			RunId:  &runId,
			Body:   body,
		})
	}
	if err != nil {
		reply.RecordError = err.Error()
		return reply, nil
	}
	reply.Recorded = true
	return reply, nil
}

// Binds a verified router result to the call's actual checked policy, not a
// possibly older catalog snapshot. The remote path verifies the evidence.
func daemonInferTeeAttestationMatches(call *InferCall, result *protocol.AttestationResult) bool {
	policy := call.Policy
	if policy == nil || policy.Version == 0 || policy.Version != result.GetPolicyVersion() ||
		call.Entry.Provider != result.GetProvider() {
		return false
	}
	provider := policy.Provider(call.Entry.Provider)
	if provider == nil {
		return false
	}
	providerModelId := provider.ProviderModelId(call.Entry.Model)
	if providerModelId == "" || providerModelId != result.GetProviderModelId() || result.GetProfileId() == "" ||
		provider.Profile(result.GetProfileId()) == nil || policy.ProfileRevoked(result.GetProfileId()) {
		return false
	}
	label := ComputeLabel(result.GetLabel())
	if !label.Tee() || !label.Meets(call.Floor) {
		return false
	}
	if label != provider.Label {
		// The path has already verified the instance's custody against that registry.
		if label != ComputeLabelA2 || provider.Label != ComputeLabelA1 || !slices.ContainsFunc(policy.Custody, func(custody *ComputePolicyCustody) bool {
			return custody != nil && custody.Provider == provider.Id
		}) {
			return false
		}
	}
	return result.GetVerifiedMillis() > 0 && result.GetScheme() != "" && result.GetInstanceId() != "" &&
		result.GetVerifier() != "" && len(result.GetEvidenceSha256()) == sha256.Size && len(result.GetKeySha256()) == sha256.Size
}

// The daemon's model and inference methods over args (the file comment). The daemon's composition registers them
// with RegisterMethod.
func DaemonInferMethods(args *DaemonInferArgs) []*DaemonMethod {
	if args == nil {
		args = &DaemonInferArgs{}
	}
	pulls := args.Pulls
	if pulls == nil && args.Pull != nil {
		ctx := args.Ctx
		if ctx == nil {
			ctx = context.Background()
		}
		pulls = NewInferPulls(ctx, args.Pull.Pull, args.Settings)
	}
	// the params, strictly, and the call's Sidecar
	open := func(call *DaemonCall, params any) error {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return fmt.Errorf("%w: %w", errDaemonInferParams, err)
		}
		if call.Sidecar == nil {
			return fmt.Errorf("%w: no network's sidecar", errDaemonInferParams)
		}
		return nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodModelsList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelsListParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				listing, err := call.Sidecar.InferModels(ctx, &params.InferModelsFilter, args.Pull)
				if err == nil && (call.Hello == nil || call.Hello.Agent != "" || call.Agent != nil || daemonInferUnderHarness(ctx, call)) {
					listing.hideKeys()
				}
				return listing, err
			},
		},
		{
			Name:    DaemonMethodModelsPull,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelsPullParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				return daemonModelsPull(ctx, pulls, call, params)
			},
		},
		{
			Name:    DaemonMethodModelsRemove,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelsRemoveParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				if args.Pull == nil {
					return nil, errDaemonInferNoPull
				}
				if err := args.Pull.Remove(ctx, params.Name); err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
		{
			Name:    DaemonMethodModelsSettings,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelsSettingsParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				if params.EgressPreview && (call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.NetworkId == (Id{})) {
					return nil, errDaemonModelsEgressNetwork
				}
				settings, err := call.Sidecar.InferModelsSettings(ctx)
				if err != nil || !params.EgressPreview {
					return settings, err
				}
				return &DaemonModelsEgressPreview{NetworkId: call.NetworkId, InferModelsSettings: *settings}, nil
			},
		},
		{
			Name:    DaemonMethodModelTiersPage,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelTiersPageParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.ModelTiersPage(ctx, params.Locale)
			},
		},
		{
			Name:    DaemonMethodModelsSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed {
					return nil, errDaemonModelsSetUnconfirmed
				}
				params := &DaemonModelsSetParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				if params.Egress != nil {
					networkId, err := ParseId(params.Network)
					if err != nil || networkId == (Id{}) || networkId != call.NetworkId {
						return nil, errDaemonModelsEgressNetwork
					}
				}
				if daemonInferUnderHarness(ctx, call) {
					return nil, errDaemonModelsSetUnderHarness
				}
				return call.Sidecar.InferSetModels(ctx, &params.InferModelsChange)
			},
		},
		{
			Name:    DaemonMethodModelsEgresses,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonModelsParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				choices, err := call.Sidecar.ModelEgresses()
				if err != nil {
					return nil, err
				}
				return &DaemonModelsEgressesReply{Choices: choices}, nil
			},
		},
		{
			Name:    DaemonMethodInferRun,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonInferRunParams{}
				if err := open(call, params); err != nil {
					return nil, err
				}
				// this waits for a model, not for a person: a local one may take minutes to load and to answer, so the
				// request's bound stands still, and the call ends when its caller's session does
				ctx, end := call.PersonWait(ctx)
				defer end()
				host := daemonInferRunHostOf(call.Sidecar)
				host.underHarness = func(ctx context.Context) bool { return daemonInferUnderHarness(ctx, call) }
				return daemonInferRun(ctx, host, params, call.Notify)
			},
		},
	}
}
