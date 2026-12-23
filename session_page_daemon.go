//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's paged session methods (session_page.go), by their wire: what a desktop app in remote mode reads a thread
// with. Both are the person's app's alone, as harness.runs_search is: confirmed control on the selected hosted
// network, with no harness process among the caller's ancestors, since they answer a run's text to a screen.
//
//	harness.session_page  SessionPageArgs: one page of a run's nodes, SessionPage's JSON
//	harness.session_part  SessionPartArgs: a range of one large part, SessionPartRange's JSON
//
// A daemon from before them answers its unknown-method refusal, which the app shows as history it cannot page yet.
// Nothing here carries a secret, so every reply passes the reply walk.

package sidecar

import "context"

// The methods' names.
const (
	HarnessDaemonMethodSessionPage = "harness.session_page"
	HarnessDaemonMethodSessionPart = "harness.session_part"
)

// harness.session_page's params: the network, and what to read.
type HarnessSessionPageParams struct {
	Network string `json:"network,omitempty"`
	SessionPageArgs
}

// harness.session_part's params: the network, and the range.
type HarnessSessionPartParams struct {
	Network string `json:"network,omitempty"`
	SessionPartArgs
}

// Serves both methods on the selected hosted network. underHarness checks the actual peer across the daemon's hosted
// networks.
func HarnessSessionPageDaemonMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	admit := func(ctx context.Context, call *DaemonCall, params any) error {
		if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.PeerPid <= 0 ||
			!call.Confirmed || call.Sidecar == nil || underHarness == nil || underHarness(ctx, call) {
			return ErrHarnessPersonOnly
		}
		return harnessDaemonParams(call, params)
	}
	return []*DaemonMethod{
		{
			Name:    HarnessDaemonMethodSessionPage,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessSessionPageParams{}
				if err := admit(ctx, call, params); err != nil {
					return nil, err
				}
				page, err := sidecarSessionRead(ctx, call.Sidecar, &call.NetworkId, func(ctx context.Context, reader *SessionReader) (*SessionPage, error) {
					return reader.Page(ctx, &params.SessionPageArgs)
				})
				if err != nil {
					return nil, err
				}
				return page, nil
			},
		},
		{
			Name:    HarnessDaemonMethodSessionPart,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &HarnessSessionPartParams{}
				if err := admit(ctx, call, params); err != nil {
					return nil, err
				}
				part, err := sidecarSessionRead(ctx, call.Sidecar, &call.NetworkId, func(ctx context.Context, reader *SessionReader) (*SessionPartRange, error) {
					return reader.Part(ctx, &params.SessionPartArgs)
				})
				if err != nil {
					return nil, err
				}
				return part, nil
			},
		},
	}
}
