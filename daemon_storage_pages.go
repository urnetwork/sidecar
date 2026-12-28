//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's handlers of daemon_storage_pages_wire.go's methods. What a page says is read, and what a person does on one is a
// Confirm method's: Confirm lets only a confirmed control call here, and the act checks it again (D-CORE-13). An agent's shell
// gets none of the acts, and not the page of files that come back either, which names what is in the picked ones.
//
// A full copy is named, taken away and put in a lost holder's place by statements of this device's, so its act has the two calls
// that an app's presence key needs (daemon_approvals.go's held acts), beside the one with the daemon's own prompt.
//
// The daemon stays up while something of this is under way (storagePagesOpen): the person said yes once, and it goes on by itself.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

const daemonPresenceKindStorageCopies = "storage.copies"

// How an act ended: done, refused, or an error that is the rpc's.
func daemonStoragePageReply(err error) (*DaemonStoragePageReply, error) {
	if err == nil {
		return &DaemonStoragePageReply{}, nil
	}
	if refusal := daemonStorageActRefusal(err); refusal != nil {
		return &DaemonStoragePageReply{Refusal: refusal}, nil
	}
	if errors.Is(err, ErrSidecarActPresence) {
		return &DaemonStoragePageReply{Refusal: daemonStorageUnconfirmed()}, nil
	}
	return nil, err
}

// An act whose presence check was refused or gave no evidence.
func daemonStorageUnconfirmed() *DaemonStorageRefusal {
	return &DaemonStorageRefusal{Code: StorageRefusalNotUnlocked, Message: "the act was not confirmed: nothing was signed"}
}

// The act of params on running, checked before anything is held or signed.
func daemonStorageCopiesParams(call *DaemonCall) (*DaemonStorageCopiesActParams, error) {
	params := &DaemonStorageCopiesActParams{}
	if err := decodeDaemonStorageParams(call, params); err != nil {
		return nil, err
	}
	known := []string{StorageCopiesActAdd, StorageCopiesActRemove, StorageCopiesActTakeOver, StorageCopiesActDelete, StorageCopiesActHolderLost}
	if params.SidecarId == nil || !slices.Contains(known, params.Act) {
		return nil, errDaemonStorageParams
	}
	return params, nil
}

// The three pages' methods; the daemon's composition registers them with RegisterMethod beside DaemonStorageMethods.
func DaemonStoragePageMethods(daemon *Daemon) []*DaemonMethod {
	page := func(name string, read func(ctx context.Context, running *Sidecar) (any, error)) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := decodeDaemonStorageParams(call, &DaemonStoragePageParams{}); err != nil {
				return nil, err
			}
			return read(ctx, call.Sidecar)
		}}
	}
	return []*DaemonMethod{
		page(DaemonMethodStorageJoinPage, func(ctx context.Context, running *Sidecar) (any, error) { return running.StorageJoinPage(ctx) }),
		page(DaemonMethodStorageBringBackPage, func(ctx context.Context, running *Sidecar) (any, error) { return running.StorageBringBackPage(ctx) }),
		page(DaemonMethodStorageCopiesPage, func(ctx context.Context, running *Sidecar) (any, error) { return running.StorageCopies(ctx) }),
		{
			Name:    DaemonMethodStorageJoinAct,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageJoinActParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return daemonStoragePageReply(call.Sidecar.ActOnStorageJoin(ctx, &params.StorageJoinAct, daemonStorageOrigin(call)))
			},
		},
		{
			Name:    DaemonMethodStorageBringBackAct,
			Network: true,
			Confirm: true,
			// the words let this device in at the log's holder, which can take longer than a request may
			Long: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageBringBackActParams{}
				err := decodeDaemonStorageParams(call, params)
				// they may hold the 12 words
				clear(call.Params)
				if err != nil {
					return nil, err
				}
				defer clear(params.Words)
				if params.Act == StorageBringBackActCheck {
					if params.Dir, err = daemonStorageDir(params.Dir); err != nil {
						return nil, err
					}
				} else if params.Dir != "" {
					return nil, errDaemonStorageParams
				}
				return daemonStoragePageReply(call.Sidecar.ActOnStorageBringBack(ctx, &params.StorageBringBackAct, daemonStorageOrigin(call)))
			},
		},
		{
			Name:    DaemonMethodStorageCopiesAct,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := daemonStorageCopiesParams(call)
				if err != nil {
					return nil, err
				}
				return daemonStoragePageReply(call.Sidecar.ActOnStorageCopies(ctx, &params.StorageCopiesAct, daemonStorageOrigin(call), daemon.PresencePromptWithin(ctx, call.Sidecar)))
			},
		},
		{
			Name:    DaemonMethodStorageCopiesBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params, err := daemonStorageCopiesParams(call)
				if err != nil {
					return nil, err
				}
				running, origin := call.Sidecar, daemonStorageOrigin(call)
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindStorageCopies, params.Act+"/"+params.SidecarId.String(),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						// held before it signs: the app's evidence over the act's bytes is the second call's
						return daemonStoragePageReply(running.ActOnStorageCopies(ctx, &params.StorageCopiesAct, origin, act.check()))
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodStorageCopiesFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindStorageCopies, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				if step.hold != nil {
					return nil, errDaemonPresenceHeldTwice
				}
				if step.err != nil {
					if refusal := daemonPresenceRefusal(step.err); refusal != nil {
						return &DaemonStoragePageReply{Refusal: daemonStorageUnconfirmed()}, nil
					}
					return nil, step.err
				}
				reply, _ := step.result.(*DaemonStoragePageReply)
				if reply == nil {
					return nil, errDaemonPresenceActFinished
				}
				return reply, nil
			},
		},
	}
}

// Whether a network of this daemon's has files on their way into its storage, or a copy on its way into a lost holder's place, by
// a yes that the person gave.
func (self *Daemon) storagePagesOpen() bool {
	return slices.ContainsFunc(self.runningSidecars(), func(running *Sidecar) bool { return running != nil && running.storagePagesOpen() })
}

// See Daemon.storagePagesOpen. What waits for the person holds nothing open, except a device that waits to be let in: it is let in
// at another device, and should then go on.
func (self *Sidecar) storagePagesOpen() bool {
	if self.currentIdentity() == nil {
		return false
	}
	if view := self.storageJoinViewNow(); view != nil && (view.stage == StorageJoinPageLetIn || view.stage == StorageJoinPageBringing) {
		return true
	}
	if self.storageBack().running() != "" {
		return true
	}
	if record, err := self.storageBackRecord(); err == nil && record.Step == storageBackStepBringing {
		return true
	}
	record, err := self.storageCopiesRecord()
	return err == nil && record.Drive != nil && !record.Drive.through() && record.Drive.Stage != storageDriveWaits
}
