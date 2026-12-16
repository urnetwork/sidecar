// ur daemon's support.erase and support.erase_progress (QD-1761; AN-48; DESIGN-COMPUTE §28.12), the apps' second act
// after support.delete, so a remote Sidecar's app reaches the person's erasure of their own record of a deleted item
// (the root's support_erase.go):
//
//	support.erase           a Confirm method, the person's alone: sent confirmed once the person confirmed it in the
//	                        app's UI, apart from Delete's confirmation; refused to a caller with a harness process
//	                        among its ancestors (§28.6, RECORD.md section 8); answers the core's SupportRecordErasure,
//	                        its erasure_id, state and team_keeps_row
//	support.erase_progress  how far that erasure has gone, the person's read: waiting, erasing, done or failed
//
// No form of ur's calls them yet: `ur support delete` does not offer the erasure on /dev/tty.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The control methods of the record's erasure.
const (
	urMethodSupportErase         = "support.erase"
	urMethodSupportEraseProgress = "support.erase_progress"
)

// Adds the erasure's control methods to the daemon's.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urSupportEraseMethods)
}

// The erasure methods' params.
type urSupportEraseParams struct {
	Network string `json:"network,omitempty"`
	// erase: the deleted item's entry
	Entry string `json:"entry,omitempty"`
	// erase_progress: the erasure support.erase answered
	ErasureId string `json:"erasure_id,omitempty"`
}

// The erasure methods, over the daemon's hosted networks.
func urSupportEraseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	// the person's own, at a control session whose caller no hosted network's harness runs above
	personOf := func(ctx context.Context, call *sidecar.DaemonCall) (*urSupportEraseParams, error) {
		if call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl || call.Hello.PeerPid <= 0 {
			return nil, errUrSupportPersonOnly
		}
		hosted := []*sidecar.Sidecar{}
		for _, network := range call.Networks {
			hosted = append(hosted, network.Sidecar)
		}
		if call.Sidecar != nil {
			hosted = append(hosted, call.Sidecar)
		}
		for _, running := range hosted {
			if running.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
				return nil, errUrSupportPersonOnly
			}
		}
		if call.Sidecar == nil {
			return nil, errors.New("no sidecar runs for this network")
		}
		params := &urSupportEraseParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		return params, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodSupportErase,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				if !call.Confirmed {
					return nil, errUrSupportPersonOnly
				}
				erasure, err := call.Sidecar.SupportEraseRecord(ctx, &sidecar.SupportEraseRecordArgs{Entry: params.Entry, Confirmed: true})
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
		{
			Name:    urMethodSupportEraseProgress,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := personOf(ctx, call)
				if err != nil {
					return nil, err
				}
				erasureId, err := sidecar.ParseId(params.ErasureId)
				if err != nil {
					return nil, sidecar.ErrSupportEraseUnknown
				}
				erasure, err := call.Sidecar.SupportEraseRecordProgress(ctx, erasureId)
				if err != nil {
					return nil, err
				}
				return erasure, nil
			},
		},
	}
}
