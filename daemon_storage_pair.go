//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's island pairing methods (§5.8's storage.pairings, storage.pair and storage.unpair; D-CORE-27; owner
// decision 816's answer 19), what `ur pair` sends and what a remote-mode app's Storage() reaches:
//
//	storage.pairings  plain: this island's pairings and the candidates, signing and moving nothing
//	storage.pair      Confirm: {peer, confirm}. With no confirm it opens pairing on this device and, with a peer,
//	                  offers it a pairing or accepts the one it offered, answering the pairing with its number;
//	                  with confirm match it signs this island's admission of the peer for reach alone, held until
//	                  the peer confirmed too; with mismatch it cancels the pairing on both
//	storage.unpair    Confirm: {peer}: this island's SidecarRevoke{unpaired} of the peer, handed to it
//
// storage.pair and storage.unpair act only for a control call the person confirmed on /dev/tty or in an app's UI,
// never from hook or mcp mode (D-CORE-13): a pairing admits a device on a comparison only the person can make. Each
// has the two-call form a remote-mode app's presence key needs, .begin and .finish (daemon_approvals.go's held acts):
// .begin runs the act to its presence check and answers the bytes to countersign, .finish answers what it did. The
// one-call form checks presence by the daemon's own prompt.
//
// A pairing refusal is an answer, not an rpc error: a reply carries {refusal: {code, message}} with section 3's
// codes, STORAGE_REFUSED on Pro, Team, a network store, a tagged client and a device this island does not pair with,
// STORAGE_PAIR_OFFLINE where the other device is not listed, did not answer or has pairing closed, and
// STORAGE_PAIR_MISMATCH where either person said the numbers differ. A message is this code's own words, never a
// peer's or a server's text.

package sidecar

import (
	"context"
	"errors"
)

// The methods.
const (
	DaemonMethodStoragePairings     = "storage.pairings"
	DaemonMethodStoragePair         = "storage.pair"
	DaemonMethodStoragePairBegin    = "storage.pair.begin"
	DaemonMethodStoragePairFinish   = "storage.pair.finish"
	DaemonMethodStorageUnpair       = "storage.unpair"
	DaemonMethodStorageUnpairBegin  = "storage.unpair.begin"
	DaemonMethodStorageUnpairFinish = "storage.unpair.finish"
)

// storage.pair's confirm values, and the held acts' kinds.
const (
	DaemonStoragePairMatch    = "match"
	DaemonStoragePairMismatch = "mismatch"

	daemonPresenceKindStoragePair   = "storage.pair"
	daemonPresenceKindStorageUnpair = "storage.unpair"
)

// storage.pairings' params.
type DaemonStoragePairingsParams struct {
	Network string `json:"network,omitempty"`
}

// storage.pair's params, and storage.pair.begin's.
type DaemonStoragePairParams struct {
	Network string `json:"network,omitempty"`
	// The other device's sidecar_id. None, with no confirm, only opens pairing on this device.
	Peer *Id `json:"peer,omitempty"`
	// "": open, and offer or accept. match or mismatch: the person's answer to the comparison, which needs a peer.
	Confirm string `json:"confirm,omitempty"`
}

// storage.unpair's params, and storage.unpair.begin's.
type DaemonStorageUnpairParams struct {
	Network string `json:"network,omitempty"`
	Peer    Id     `json:"peer"`
}

// Each pairing method's reply: the pairing the call named, where it named one that is listed, beside the list after
// the call; or a refusal.
type DaemonStoragePairReply struct {
	Pairing  *IslandPairing        `json:"pairing,omitempty"`
	Pairings *IslandPairings       `json:"pairings,omitempty"`
	Refusal  *DaemonStorageRefusal `json:"refusal,omitempty"`
}

// A pairing error as its storage refusal, nil for any other error, which is the rpc's.
func daemonStoragePairRefusal(err error) *DaemonStorageRefusal {
	code := ""
	switch {
	case errors.Is(err, ErrIslandPairingMismatch):
		code = StorageRefusalPairMismatch
	case errors.Is(err, ErrIslandPairingRefused), errors.Is(err, ErrIslandPairingUnknown):
		code = StorageRefusalRefused
	case errors.Is(err, ErrIslandPairingOffline), errors.Is(err, ErrIslandPairingClosed):
		code = StorageRefusalPairOffline
	default:
		return nil
	}
	message := ""
	var pairingErr *islandPairingError
	switch {
	case errors.As(err, &pairingErr):
		// this code's own words, without the cause
		message = pairingErr.Error()
	case errors.Is(err, ErrIslandPairingMismatch):
		message = ErrIslandPairingMismatch.Error()
	case errors.Is(err, ErrIslandPairingUnknown):
		message = ErrIslandPairingUnknown.Error()
	case errors.Is(err, ErrIslandPairingClosed):
		message = ErrIslandPairingClosed.Error() + " on this device: open it first (ur pair add)"
	case errors.Is(err, ErrIslandPairingOffline):
		message = ErrIslandPairingOffline.Error()
	}
	return &DaemonStorageRefusal{Code: code, Message: message}
}

// The reply after a pairing call on running that named peer and ended with err: the list and the peer's pairing, or
// err's refusal. Any other error is the rpc's.
func daemonStoragePairReply(ctx context.Context, running *Sidecar, peer *Id, pairing *IslandPairing, err error) (*DaemonStoragePairReply, error) {
	if err != nil {
		if refusal := daemonStoragePairRefusal(err); refusal != nil {
			return &DaemonStoragePairReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	pairings, err := running.IslandPairings(ctx)
	if err != nil {
		if refusal := daemonStoragePairRefusal(err); refusal != nil {
			return &DaemonStoragePairReply{Refusal: refusal}, nil
		}
		return nil, err
	}
	reply := &DaemonStoragePairReply{Pairing: pairing, Pairings: pairings}
	if reply.Pairing == nil && peer != nil {
		for _, listed := range pairings.Pairings {
			if listed.PeerId == *peer {
				reply.Pairing = listed
			}
		}
	}
	return reply, nil
}

// storage.pair on running: open and offer or accept, or the person's answer, with check for the admission it signs.
func daemonStoragePair(ctx context.Context, running *Sidecar, params *DaemonStoragePairParams, origin SidecarActOrigin, check SidecarPresenceCheck) (*DaemonStoragePairReply, error) {
	switch params.Confirm {
	case "":
		if _, err := running.OpenIslandPairing(origin); err != nil {
			return daemonStoragePairReply(ctx, running, params.Peer, nil, err)
		}
		if params.Peer == nil {
			return daemonStoragePairReply(ctx, running, nil, nil, nil)
		}
		pairing, err := running.StartIslandPairing(ctx, *params.Peer, origin)
		return daemonStoragePairReply(ctx, running, params.Peer, pairing, err)
	case DaemonStoragePairMatch, DaemonStoragePairMismatch:
		if params.Peer == nil {
			return nil, errDaemonStorageParams
		}
		pairing, err := running.ConfirmIslandPairing(ctx, *params.Peer, params.Confirm == DaemonStoragePairMatch, origin, check)
		if pairing != nil && errors.Is(err, ErrIslandPairingOffline) {
			// signed and held, the peer not told yet: the pairing answers as it stands, and a second call tells it
			err = nil
		}
		return daemonStoragePairReply(ctx, running, params.Peer, pairing, err)
	}
	return nil, errDaemonStorageParams
}

// storage.unpair on running, with check for the revocation it signs.
func daemonStorageUnpair(ctx context.Context, running *Sidecar, params *DaemonStorageUnpairParams, origin SidecarActOrigin, check SidecarPresenceCheck) (*DaemonStoragePairReply, error) {
	if params.Peer == (Id{}) {
		return nil, errDaemonStorageParams
	}
	err := running.UnpairIsland(ctx, params.Peer, origin, check)
	return daemonStoragePairReply(ctx, running, &params.Peer, nil, err)
}

// The origin a Confirm method's call gives its act: Confirm let only a confirmed control call here, and the act
// checks it again.
func daemonStoragePairOrigin(call *DaemonCall) SidecarActOrigin {
	if call.Confirmed {
		return SidecarActConfirmed
	}
	return SidecarActUnconfirmed
}

// A .finish call's answer for step: what the run did.
func daemonStoragePairFinish(step *daemonPresenceStep) (any, error) {
	if step.hold != nil {
		return nil, errDaemonPresenceHeldTwice
	}
	if refusal := daemonPresenceRefusal(step.err); refusal != nil {
		// the presence check failed or the act was refused: nothing was signed
		return &DaemonStoragePairReply{Refusal: &DaemonStorageRefusal{Code: StorageRefusalRefused, Message: "the act was not confirmed: nothing was signed"}}, nil
	}
	if step.err != nil {
		return nil, step.err
	}
	reply, _ := step.result.(*DaemonStoragePairReply)
	if reply == nil {
		return nil, errDaemonPresenceActFinished
	}
	return reply, nil
}

// The daemon's island pairing methods; the daemon's composition registers them with RegisterMethod.
func DaemonStoragePairMethods(daemon *Daemon) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodStoragePairings,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := decodeDaemonStorageParams(call, &DaemonStoragePairingsParams{}); err != nil {
					return nil, err
				}
				return daemonStoragePairReply(ctx, call.Sidecar, nil, nil, nil)
			},
		},
		{
			Name:    DaemonMethodStoragePair,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStoragePairParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return daemonStoragePair(ctx, call.Sidecar, params, daemonStoragePairOrigin(call), daemon.PresencePrompt(call.Sidecar))
			},
		},
		{
			Name:    DaemonMethodStoragePairBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStoragePairParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if params.Confirm != "" && params.Confirm != DaemonStoragePairMatch && params.Confirm != DaemonStoragePairMismatch {
					return nil, errDaemonStorageParams
				}
				subject := "open"
				if params.Peer != nil {
					subject = "peer/" + params.Peer.String()
				}
				running, origin := call.Sidecar, daemonStoragePairOrigin(call)
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindStoragePair, subject,
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						// held before it signs: the app's evidence over the act's bytes is the second call's
						return daemonStoragePair(ctx, running, params, origin, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodStoragePairFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindStoragePair, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				return daemonStoragePairFinish(step)
			},
		},
		{
			Name:    DaemonMethodStorageUnpair,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageUnpairParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				return daemonStorageUnpair(ctx, call.Sidecar, params, daemonStoragePairOrigin(call), daemon.PresencePrompt(call.Sidecar))
			},
		},
		{
			Name:    DaemonMethodStorageUnpairBegin,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonStorageUnpairParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				if params.Peer == (Id{}) {
					return nil, errDaemonStorageParams
				}
				running, origin := call.Sidecar, daemonStoragePairOrigin(call)
				act, step, err := daemon.heldActs().begin(ctx, call, daemonPresenceKindStorageUnpair, "peer/"+params.Peer.String(),
					func(ctx context.Context, act *daemonPresenceAct) (any, error) {
						return daemonStorageUnpair(ctx, running, params, origin, act.check())
					})
				if err != nil {
					return nil, err
				}
				return daemonPresenceBeginAnswer(act, step)
			},
		},
		{
			Name:    DaemonMethodStorageUnpairFinish,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonPresenceFinishParams{}
				if err := decodeDaemonStorageParams(call, params); err != nil {
					return nil, err
				}
				step, err := daemon.heldActs().next(ctx, call, daemonPresenceKindStorageUnpair, params.ActId, params.Evidence, false)
				if err != nil {
					return nil, err
				}
				return daemonStoragePairFinish(step)
			},
		},
	}
}
