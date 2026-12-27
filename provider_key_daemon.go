//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods for the person's provider keys (DESIGN-THIRD-PASS §56.4, §56.11; R-OWN-2), what `ur provider-key`
// and a desktop app call. Each is the person's alone, the reads too: an agent learns only that a model of a key exists,
// never the key, its limit or how to change either.
//
//	provider_key.list    every key, as ProviderKeyViews gives them
//	provider_key.usage   what they were used for, by model
//	provider_key.text    the text the person says yes to, in their locale. The yes itself is compute.disclosure.ack_shown
//	provider_key.check   whether the provider takes a typed key, and its models. Nothing is kept
//	provider_key.connect the same, and saves it. Where the provider gave no word, the reply says why and nothing is kept
//	provider_key.choose  the limit and the models
//	provider_key.answer  the person's answer to what a device they removed wrote
//	provider_key.keep    their word that a key needn't be replaced though devices they removed had it
//	provider_key.recheck the free check of a saved key
//	provider_key.gateway whether another program on this computer may spend from it, through the gateway
//	provider_key.remove  from every device
//	provider_key.members whether the network lets its members use keys of their own (provider_key_members.go), and
//	                     provider_key.members.set, an administrator's switch for it
//
// A terminal proves nothing about who types, since an agent can have one of its own, so a caller is refused when a run's
// harness is among its ancestors, by the run files, and also when a program that harnesses run under is, by its name:
// the check `ur unlock` has. A caller whose ancestry can't be read is refused. The dispatch refuses an agent's shell
// before that, by each method's row in daemon_method_rules.go. Params are read strictly, and the bytes
// that carried a key are cleared as the call ends. No reply can hold one (ProviderKeyDraft.daemonSecret). Safe for
// concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The methods.
const (
	DaemonMethodProviderKeyList    = "provider_key.list"
	DaemonMethodProviderKeyUsage   = "provider_key.usage"
	DaemonMethodProviderKeyText    = "provider_key.text"
	DaemonMethodProviderKeyCheck   = "provider_key.check"
	DaemonMethodProviderKeyConnect = "provider_key.connect"
	DaemonMethodProviderKeyChoose  = "provider_key.choose"
	DaemonMethodProviderKeyAnswer  = "provider_key.answer"
	DaemonMethodProviderKeyKeep    = "provider_key.keep"
	DaemonMethodProviderKeyRecheck = "provider_key.recheck"
	DaemonMethodProviderKeyGateway = "provider_key.gateway"
	DaemonMethodProviderKeyRemove  = "provider_key.remove"

	DaemonMethodProviderKeyMembers    = "provider_key.members"
	DaemonMethodProviderKeyEnclave    = "provider_key.enclave"
	DaemonMethodProviderKeySetEnclave = "provider_key.enclave.set"
	DaemonMethodProviderKeySetMembers = "provider_key.members.set"
)

// A caller that isn't known to be the person's own app or terminal, in the words `ur unlock` refuses with.
var ErrProviderKeyPersonOnly = errors.New("only the person can see or change their provider keys, and under an agent or an editor ur can't tell the two " +
	"apart: use the URnetwork app, or ur provider-key in an ordinary terminal")

// A key's params that don't decode. The text names nothing they held.
var errProviderKeyDaemonParams = errors.New("the provider key's params do not decode")

// provider_key.list's, provider_key.usage's and provider_key.members's params.
type DaemonProviderKeyListParams struct {
	Network string `json:"network,omitempty"`
}

// provider_key.text's params.
type DaemonProviderKeyTextParams struct {
	Network  string `json:"network,omitempty"`
	Provider string `json:"provider"`
	Locale   string `json:"locale,omitempty"`
}

// provider_key.check's and provider_key.connect's params.
type DaemonProviderKeyDraftParams struct {
	Network string `json:"network,omitempty"`
	ProviderKeyDraft
}

// provider_key.choose's params.
type DaemonProviderKeyChooseParams struct {
	Network string             `json:"network,omitempty"`
	Slug    string             `json:"slug"`
	Choice  *ProviderKeyChoice `json:"choice"`
}

// provider_key.answer's params: SavedMs is the time of the choices that were shown.
type DaemonProviderKeyAnswerParams struct {
	Network string `json:"network,omitempty"`
	Slug    string `json:"slug"`
	SavedMs int64  `json:"saved_ms"`
	Keep    bool   `json:"keep"`
}

// provider_key.keep's params: the devices that were shown.
type DaemonProviderKeyKeepParams struct {
	Network    string `json:"network,omitempty"`
	Slug       string `json:"slug"`
	SidecarIds []Id   `json:"sidecar_ids"`
}

// provider_key.recheck's and provider_key.remove's params.
type DaemonProviderKeySlugParams struct {
	Network string `json:"network,omitempty"`
	Slug    string `json:"slug"`
}

// provider_key.members.set's params.
type DaemonProviderKeyMembersParams struct {
	Network string `json:"network,omitempty"`
	Allowed bool   `json:"allowed"`
}

// What the methods stand on.
type ProviderKeyDaemonArgs struct {
	// Whether a harness of a run is among the caller's ancestors; nil reads as yes.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
	// This machine's processes; nil for the system's.
	Processes ProcessTable
}

// The names of the programs that agents and editors run under, node for those that npm installs.
var providerKeyHarnessNames = []string{"claude", "node", "codex", "gemini", "grok", "opencode", "cursor-agent", "agy", "qwen", "copilot"}

// The most ancestors of a caller that are read.
const providerKeyCallerDepthCount = 64

// ErrProviderKeyPersonOnly for a call that isn't known to be the person's own.
func (self *ProviderKeyDaemonArgs) person(ctx context.Context, call *DaemonCall, confirm bool) error {
	if call == nil || call.Sidecar == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.Agent != "" ||
		call.Hello.fromContainer || call.Hello.PeerPid <= 0 || confirm && !call.Confirmed {
		return ErrProviderKeyPersonOnly
	}
	if self.UnderHarness == nil || self.UnderHarness(ctx, call) || self.underNamedHarness(int(call.Hello.PeerPid)) {
		return ErrProviderKeyPersonOnly
	}
	return nil
}

// Whether pid, or a process above it, has a harness's name, or can't be read.
func (self *ProviderKeyDaemonArgs) underNamedHarness(pid int) bool {
	processes := self.Processes
	if processes == nil {
		processes = SystemProcessTable()
	}
	ancestors, err := ProcessAncestors(processes, pid, providerKeyCallerDepthCount)
	if err != nil || len(ancestors) == 0 {
		return true
	}
	return slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool {
		name := processBaseName(ancestor.Name)
		return slices.ContainsFunc(providerKeyHarnessNames, func(harness string) bool {
			return name == harness || strings.HasPrefix(name, harness+"-")
		})
	})
}

// The methods, for the daemon that hosts the person's networks.
func (self *ProviderKeyDaemonArgs) Methods() []*DaemonMethod {
	method := func(name string, confirm bool, params func() any, act func(ctx context.Context, sidecar *Sidecar, params any) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call != nil {
				// the raw params of a draft hold the key
				defer clear(call.Params)
			}
			if err := self.person(ctx, call, confirm); err != nil {
				return nil, err
			}
			given := params()
			if draft, ok := given.(*DaemonProviderKeyDraftParams); ok {
				defer func() { clear(draft.Key) }()
			}
			if err := harnessDaemonParams(call, given); err != nil {
				return nil, errProviderKeyDaemonParams
			}
			return act(ctx, call.Sidecar, given)
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodProviderKeyList, false, func() any { return &DaemonProviderKeyListParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.ProviderKeyViews(ctx)
		}),
		method(DaemonMethodProviderKeyUsage, false, func() any { return &DaemonProviderKeyListParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.ProviderKeyUsage(ctx)
		}),
		method(DaemonMethodProviderKeyText, false, func() any { return &DaemonProviderKeyTextParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			given := params.(*DaemonProviderKeyTextParams)
			return sidecar.ProviderKeyText(ctx, given.Provider, given.Locale)
		}),
		method(DaemonMethodProviderKeyCheck, true, func() any { return &DaemonProviderKeyDraftParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.CheckProviderKey(ctx, &params.(*DaemonProviderKeyDraftParams).ProviderKeyDraft, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyConnect, true, func() any { return &DaemonProviderKeyDraftParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.ConnectProviderKey(ctx, &params.(*DaemonProviderKeyDraftParams).ProviderKeyDraft, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyChoose, true, func() any { return &DaemonProviderKeyChooseParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			given := params.(*DaemonProviderKeyChooseParams)
			return sidecar.ChooseProviderKey(ctx, given.Slug, given.Choice, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyAnswer, true, func() any { return &DaemonProviderKeyAnswerParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			given := params.(*DaemonProviderKeyAnswerParams)
			return sidecar.AnswerProviderKey(ctx, given.Slug, given.SavedMs, given.Keep, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyKeep, true, func() any { return &DaemonProviderKeyKeepParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			given := params.(*DaemonProviderKeyKeepParams)
			return sidecar.KeepProviderKey(ctx, given.Slug, given.SidecarIds, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyRecheck, false, func() any { return &DaemonProviderKeySlugParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.RecheckProviderKey(ctx, params.(*DaemonProviderKeySlugParams).Slug)
		}),
		method(DaemonMethodProviderKeyGateway, true, func() any { return &DaemonProviderKeyGatewayParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.SetProviderKeyGateway(ctx, params.(*DaemonProviderKeyGatewayParams), SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyRemove, true, func() any { return &DaemonProviderKeySlugParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return struct{}{}, sidecar.RemoveProviderKey(ctx, params.(*DaemonProviderKeySlugParams).Slug, SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyEnclave, false, func() any { return &ProviderKeyEnclaveArgs{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			id, err := ParseId(params.(*ProviderKeyEnclaveArgs).Id)
			if err != nil {
				return nil, ErrProviderKeyEnclave
			}
			return sidecar.ProviderKeyEnclave(ctx, id)
		}),
		method(DaemonMethodProviderKeySetEnclave, true, func() any { return &ProviderKeyEnclaveArgs{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.SetProviderKeyEnclave(ctx, params.(*ProviderKeyEnclaveArgs), SidecarActConfirmed)
		}),
		method(DaemonMethodProviderKeyMembers, false, func() any { return &DaemonProviderKeyListParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return sidecar.MemberProviderKeys()
		}),
		method(DaemonMethodProviderKeySetMembers, true, func() any { return &DaemonProviderKeyMembersParams{} }, func(ctx context.Context, sidecar *Sidecar, params any) (any, error) {
			return struct{}{}, sidecar.SetMemberProviderKeys(ctx, params.(*DaemonProviderKeyMembersParams).Allowed, SidecarActConfirmed)
		}),
	}
}
