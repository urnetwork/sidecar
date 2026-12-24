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
//	redactions.rotate   {}: a new epoch of the key for what is decided next (§37.6's epochs row); nothing decided changes
//	redactions.preview  {value}: what `redact` would do, before the person confirms; nothing of the value is kept
//	redactions.redact   {value}: `redact`, the value joining the list as redact; never logged, never kept
//	redactions.display  {value}: text the app drew, as it may draw it now; never logged, never kept
//	redactions.stores   {entry_ids}: each file an attached harness keeps itself that holds a redacted value (§37.13)
//	redactions.stores.redact  {entry_ids, store_ids}: the person's answer for the files named, for these values once
//
// No MCP tool and no agent tool reaches these (Q-SCRUB-16): an agent that could redact could hide what it did.

package sidecar

import (
	"context"
)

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
				return call.Sidecar.RedactionsView()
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
				return call.Sidecar.DecideRedactions(ctx, params.Decisions)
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
			Name:    RedactionsDaemonMethodRotate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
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
				return struct{}{}, list.Rotate()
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
				return call.Sidecar.PreviewRedaction(ctx, params.Value)
			},
		},
		{
			Name:    RedactionsDaemonMethodDisplay,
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
				return call.Sidecar.RedactedDisplay(params.Value)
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
				return call.Sidecar.RedactValue(ctx, params.Value)
			},
		},
		{
			Name:    RedactionsDaemonMethodStores,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, false); err != nil {
					return nil, err
				}
				params := &RedactionsStoresParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.RedactionStores(ctx, params.EntryIds)
			},
		},
		{
			Name:    RedactionsDaemonMethodStoresRedact,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &RedactionsStoresRedactParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				return call.Sidecar.RedactStores(ctx, params.EntryIds, params.StoreIds)
			},
		},
	}
}
