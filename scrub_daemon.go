//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's redaction methods (DESIGN-COMPUTE §37.7, §37.12; D-SCRUB-3, D-SCRUB-9, D-SCRUB-10, Q-SCRUB-16): what
// `ur redactions` and `ur redact` call, and a desktop app in remote mode with them (the sdk's SidecarRedactions). ur's
// cli registers them over each network's Sidecar (cli/cmd_redact.go). Every one is the person's alone: from a control
// session, with no harness process among the caller's ancestors, on a sidecar that is the person's own (a tagged
// one holds no list to show or change), and each that changes the list confirmed on the terminal or in the app.
//
//	redactions.list     {}: the list as the person reads it, the asks open first; never a value, a fingerprint or K_r
//	redactions.decide   {decisions: [{entry_id, answer: redact|keep}]}: the person's answers to a run's card
//	redactions.drop     {ask}: the review's Drop, the ask's values kept as written, kept by you
//	redactions.preview  {value}: what `redact` would do, before the person confirms; nothing of the value is kept
//	redactions.redact   {value}: `redact`, the value joining the list as redact; never logged, never kept
//
// No MCP tool and no agent tool reaches these (Q-SCRUB-16): an agent that could redact could hide what it did.

package sidecar

import (
	"context"
	"errors"
)

// The methods' names.
const (
	RedactionsDaemonMethodList    = "redactions.list"
	RedactionsDaemonMethodDecide  = "redactions.decide"
	RedactionsDaemonMethodDrop    = "redactions.drop"
	RedactionsDaemonMethodPreview = "redactions.preview"
	RedactionsDaemonMethodRedact  = "redactions.redact"
)

// A tagged sidecar holds no person's list.
var ErrRedactionsTagged = errors.New("redaction: a tagged sidecar holds no person's redaction list; every match there is redacted")

// redactions.list's params.
type RedactionsListParams struct {
	Network string `json:"network,omitempty"`
}

// redactions.decide's params.
type RedactionsDecideParams struct {
	Network   string               `json:"network,omitempty"`
	Decisions []*RedactionDecision `json:"decisions"`
}

// redactions.drop's params.
type RedactionsDropParams struct {
	Network string `json:"network,omitempty"`
	Ask     string `json:"ask"`
}

// redactions.preview's and redactions.redact's params: the string the person typed, zeroed once read.
type RedactionsValueParams struct {
	Network string `json:"network,omitempty"`
	Value   []byte `json:"value"`
}

// A secret no reply carries.
func (self *RedactionsValueParams) daemonSecret() {}

// Whether call is the person's own act: a control session's, with a caller pid, its Sidecar the person's own, and no
// harness among the caller's ancestors; confirmed where confirm.
func redactionsPersonCall(ctx context.Context, call *DaemonCall, underHarness func(context.Context, *DaemonCall) bool, confirm bool) error {
	if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.PeerPid <= 0 || call.Sidecar == nil ||
		underHarness == nil || underHarness(ctx, call) || (confirm && !call.Confirmed) {
		return ErrHarnessPersonOnly
	}
	if !call.Sidecar.RedactionsPersonal() {
		return ErrRedactionsTagged
	}
	return nil
}

// The redaction methods, each refusing a call that is not the person's own (the file's comment). underHarness
// answers whether a harness process is among the caller's ancestors.
func RedactionsDaemonMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    RedactionsDaemonMethodList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, false); err != nil {
					return nil, err
				}
				params := &RedactionsListParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				list, err := call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
				return list.List()
			},
		},
		{
			Name:    RedactionsDaemonMethodDecide,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &RedactionsDecideParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				list, err := call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
				return list.Decide(params.Decisions)
			},
		},
		{
			Name:    RedactionsDaemonMethodDrop,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &RedactionsDropParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				list, err := call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
				return list.Drop(params.Ask)
			},
		},
		{
			Name:    RedactionsDaemonMethodPreview,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, false); err != nil {
					return nil, err
				}
				params := &RedactionsValueParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				defer clear(params.Value)
				list, err := call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
				return list.Preview(params.Value)
			},
		},
		{
			Name:    RedactionsDaemonMethodRedact,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &RedactionsValueParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				defer clear(params.Value)
				list, err := call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
				return list.Redact(params.Value)
			},
		},
	}
}
