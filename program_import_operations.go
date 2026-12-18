//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// An installed import can only be changed through local personal operations.
// Every confirmation carries the identity of the displayed state.
package sidecar

import "context"

const (
	DaemonMethodPackFeatured = "import.featured"
	DaemonMethodPackChanges  = "import.changes"
	DaemonMethodPackUpdate   = "import.update"
	DaemonMethodPackRemoval  = "import.removal"
	DaemonMethodPackRemove   = "import.remove"
	DaemonMethodPackWarning  = "import.warning"
	DaemonMethodPackKeep     = "import.keep"
)

// The caller never chooses the origin, licence or approval-capable device.
type ProgramPackChange struct {
	Network         string        `json:"network,omitempty"`
	Input           string        `json:"input,omitempty"`
	Category        string        `json:"category,omitempty"`
	Keep            []string      `json:"keep,omitempty"`
	Reviewed        ProgramSha256 `json:"reviewed"`
	LicenceReviewed bool          `json:"licence_reviewed,omitempty"`
	Reason          string        `json:"reason,omitempty"`
}

// Read and write share the program control channel's ancestor check.
func programPackChangeMethods(underHarness func(context.Context, *DaemonCall) bool, open func(*DaemonCall, string) (*ProgramSettings, error)) []*DaemonMethod {
	var methods []*DaemonMethod
	for _, name := range []string{DaemonMethodPackFeatured, DaemonMethodPackChanges, DaemonMethodPackUpdate, DaemonMethodPackRemoval, DaemonMethodPackRemove, DaemonMethodPackWarning, DaemonMethodPackKeep} {
		methods = append(methods, &DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			request := &ProgramPackChange{}
			if err := programDaemonParams(call, name, request); err != nil {
				return nil, err
			}
			if underHarness == nil || underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			settings, err := open(call, request.Network)
			if err != nil {
				return nil, err
			}
			switch name {
			case DaemonMethodPackFeatured:
				return settings.FeaturedCards(ctx, request.Category)
			case DaemonMethodPackChanges:
				return settings.ReviewPackUpdate(ctx, request.Input, request.Keep)
			case DaemonMethodPackUpdate:
				return settings.UpdatePack(ctx, request.Input, request.Keep, request.Reviewed, request.LicenceReviewed, call.Confirmed)
			case DaemonMethodPackRemoval:
				return settings.ReviewPackRemoval(ctx, request.Input)
			case DaemonMethodPackRemove:
				if err := settings.RemovePack(ctx, request.Input, request.Reviewed, call.Confirmed); err != nil {
					return nil, err
				}
				return true, nil
			case DaemonMethodPackWarning:
				return settings.PackWarning(ctx, request.Input)
			case DaemonMethodPackKeep:
				if err := settings.KeepPack(ctx, request.Input, request.Reason, request.Reviewed, call.Confirmed); err != nil {
					return nil, err
				}
				return true, nil
			}
			return nil, ErrProgramImportUnavailable
		}})
	}
	return methods
}
