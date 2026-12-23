//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The control session's attached task calls (§15.1, §15.3). A confirmed
// request is the person's only on a process lineage the daemon can verify.

package sidecar

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
)

// A network-scoped action. No caller identity, session credentials, claimed
// approval, or harness provenance are passed along with its actual inputs.
type DaemonRunsParams struct {
	Network string          `json:"network,omitempty"`
	Request json.RawMessage `json:"request,omitempty"`
}

// Control calls only. MCP and hook traffic is served by the specific adapters,
// never by this app's personal endpoint.
func DaemonRunsMethods(backends *DaemonAgentsBackends) []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, name := range []string{"runs.offers", "runs.list", "runs.start", "runs.steer", "runs.stop", "runs.answer"} {
		methods = append(methods, &DaemonMethod{
			Name: name, Network: true, Confirm: name == "runs.answer",
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
					return nil, ErrDaemonAgentsUnconfirmed
				}
				params := &DaemonRunsParams{}
				if len(call.Params) > 0 && (jsontext.Value(call.Params).Kind() != '{' || jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)) != nil) {
					return nil, errAttachedInput
				}
				writing := name != "runs.offers" && name != "runs.list"
				under := backends == nil || backends.UnderHarness == nil || backends.UnderHarness(ctx, call)
				if writing {
					if under {
						if name == "runs.answer" || backends == nil || backends.AncestorRun == nil || call.Agent == nil || strings.TrimSpace(call.Agent.Label) == "" {
							return nil, ErrDaemonAgentsUnconfirmed
						}
					} else if !call.Confirmed {
						return nil, ErrDaemonAgentsUnconfirmed
					}
				}
				if under && !writing && (backends == nil || backends.TaintAncestors == nil || backends.TaintAncestors(ctx, call) != nil) {
					return nil, ErrAgentsTaintFirst
				}
				if call.Sidecar == nil {
					return nil, ErrAgentsUnavailable
				}
				if call.SessionDone != nil {
					select {
					case <-call.SessionDone:
						return nil, context.Canceled
					default:
					}
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					defer cancel()
					go func() {
						select {
						case <-call.SessionDone:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				if under {
					if writing {
						return attachedDaemonWrite(ctx, backends, call, name, params.Request)
					}
					if name == "runs.list" {
						return attachedDaemonList(ctx, call, params.Request)
					}
				}
				return call.Sidecar.AttachedRunAsPerson(ctx, name, params.Request)
			},
		})
	}
	return methods
}

// A command descended from a harness sees only that agent's own runs
// from this device. A relayed permission is for a person's terminal.
func attachedDaemonList(ctx context.Context, call *DaemonCall, input json.RawMessage) (any, error) {
	if len(input) != 0 || call.Agent == nil || call.Agent.Label == "" {
		return nil, ErrDaemonAgentsNoAgent
	}
	vault, err := call.Sidecar.attachedVault()
	if err != nil {
		return nil, err
	}
	offers, err := vault.offers(ctx)
	if err != nil {
		return nil, err
	}
	cards, err := vault.cards(ctx, offers)
	if err != nil {
		return nil, err
	}
	rows := []*attachedCard{}
	for _, card := range cards {
		origin := card.opening
		if origin.SignerSidecarId != vault.place.sidecarId || origin.Message.From.Person || string(origin.Message.From.Name) != call.Agent.Label {
			continue
		}
		card.Prompt = nil
		card.SwitchTo = ""
		rows = append(rows, card)
	}
	return rows, nil
}

// Require each verified ancestor to be present on the second read and
// free of restricted service data, even when only one of them is tainted.
func attachedDaemonBinding(bound, current *AgentsAncestorRun, marked func(Id) bool) bool {
	if bound == nil || current == nil || !bound.Bound || !current.Bound || len(bound.Runs) == 0 || !slices.Equal(bound.Runs, current.Runs) ||
		bound.Tainted != current.Tainted || bound.RunId != current.RunId || bound.Tainted && !slices.Contains(bound.Runs, bound.RunId) || marked == nil {
		return false
	}
	for _, id := range current.Runs {
		if id == (Id{}) || marked(id) {
			return false
		}
	}
	return true
}

// Translate an exact terminal selection to the same gated agent operation
// as a native Harness tool. No CLI argument can set the sender, taint,
// approval, prompt response or disclosure acknowledgment.
func attachedDaemonWrite(ctx context.Context, backends *DaemonAgentsBackends, call *DaemonCall, name string, input json.RawMessage) (any, error) {
	bound, err := backends.AncestorRun(ctx, call)
	if err != nil {
		return nil, err
	}
	if bound == nil || !bound.Bound || len(bound.Runs) == 0 {
		return nil, ErrDaemonAgentsUnconfirmed
	}
	caller := &AgentsToolCaller{Agent: call.Agent.Label, NameFixed: true, RunId: bound.RunId,
		Tainted: func() bool { return bound.Tainted }, TaintReasons: func() []RunTaintReason { return slices.Clone(bound.TaintReasons) },
		LimitedUse: func() bool {
			current, err := backends.AncestorRun(ctx, call)
			return err != nil || !attachedDaemonBinding(bound, current, call.Sidecar.RunLimitedUse)
		},
		Taint: func(ctx context.Context) error {
			if backends.TaintAncestors == nil {
				return ErrAgentsTaintFirst
			}
			return backends.TaintAncestors(ctx, call)
		},
	}
	if backends.Authorize != nil {
		caller.Authorize = func(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
			return backends.Authorize(ctx, call, bound, request)
		}
	}
	var tool string
	switch name {
	case "runs.start":
		tool, caller.Tool = "harness_run", "ur run"
		vault, err := call.Sidecar.attachedVault()
		if err != nil {
			return nil, err
		}
		request := &attachedStart{}
		if vault.decode(input, request) != nil || request.Disclosure != nil || request.Offer == "" || request.Model != "" || request.On != "" || request.Effort != "" ||
			request.Program != "" {
			return nil, errAttachedInput
		}
		caller.attachedOffer = request.Offer
		input, err = json.Marshal(&AttachedTaskInput{Task: request.Task, WhenBusy: request.WhenBusy, Dir: request.Dir, ReadOnly: request.ReadOnly})
		if err != nil {
			return nil, err
		}
	case "runs.steer":
		tool, caller.Tool = "harness_run_steer", "ur run steer"
	case "runs.stop":
		tool = "harness_run_stop"
	default:
		return nil, ErrDaemonAgentsUnconfirmed
	}
	tools, err := call.Sidecar.AgentsTools()
	if err != nil {
		return nil, err
	}
	result, err := tools.AttachedTask(ctx, caller, tool, input, HarnessUntrustedText)
	if err != nil {
		return nil, err
	}
	if result.Untrusted {
		return nil, errAttachedStale
	}
	if name == "runs.start" {
		return result.Data, nil
	}
	return true, nil
}

// Typed projections for the local terminal. These are the same messages
// the personal app consumes. No entry grants a right to act on a thread.
type (
	DaemonRunCard       = attachedCard
	DaemonRunStart      = attachedStart
	DaemonRunSearch     = attachedSearch
	DaemonRunDisclosure = attachedNoticeId
	DaemonRunStarted    = attachedStartResult
	DaemonRunAnswer     = attachedAnswer
)
