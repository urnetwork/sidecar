//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the settings that wait for the person (owner decision 1135; models_member_unconfirmed.go),
// each on its call's network:
//
//	settings.review   the devices whose settings aren't used since they count no longer, and the settings that wait for
//	                  the person, each with the value that counts until then: a plain control read, which writes nothing
//	settings.confirm  the person's answers, written to their vault as a version of their own: a Confirm method, their act
//	                  on /dev/tty or in an app's UI, refused to a caller with a harness process among its ancestors
//	                  (DESIGN §5.8), so no agent settles what a removed device left open
//
// Params are read strictly. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

const (
	DaemonMethodSettingsReview  = "settings.review"
	DaemonMethodSettingsConfirm = "settings.confirm"
)

var (
	errDaemonSettingsControl      = errors.New("the settings to confirm are read in a control session on a network")
	errDaemonSettingsUnconfirmed  = errors.New("settings are confirmed only by the person's own act in a control session")
	errDaemonSettingsUnderHarness = errors.New("settings are confirmed by a person, never under a harness process")
	errDaemonSettingsParams       = errors.New("the params don't read")
)

// settings.review's params: the call's network, empty for .ur's or the only one (§5.8).
type DaemonSettingsReviewParams struct {
	Network string `json:"network,omitempty"`
}

// settings.confirm's params.
type DaemonSettingsConfirmParams struct {
	Network string `json:"network,omitempty"`
	// Each with the value the person was shown or put in its place.
	Answers []MemberSettingAnswer `json:"answers"`
}

// The read and the person's answer.
func DaemonMemberSettingsMethods() []*DaemonMethod {
	return daemonMemberSettingsMethods(daemonInferUnderHarness)
}

// The methods with underHarness naming whether the caller runs under a harness process; a test's in place of the
// process table's.
func daemonMemberSettingsMethods(underHarness func(ctx context.Context, call *DaemonCall) bool) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodSettingsReview,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
					return nil, errDaemonSettingsControl
				}
				if err := decodeDaemonSocketParams(call, &DaemonSettingsReviewParams{}); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonSettingsParams, err)
				}
				return call.Sidecar.MemberSettingsReview(ctx)
			},
		},
		{
			Name:    DaemonMethodSettingsConfirm,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil || !call.Confirmed {
					return nil, errDaemonSettingsUnconfirmed
				}
				params := &DaemonSettingsConfirmParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonSettingsParams, err)
				}
				if underHarness(ctx, call) {
					return nil, errDaemonSettingsUnderHarness
				}
				return call.Sidecar.ConfirmMemberSettings(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, params.Answers)
			},
		},
	}
}
