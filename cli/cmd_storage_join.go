// ur storage join (§7.9's discover and join rows; §5.6's safety row; the root's storage_join.go): this Community device
// joins the network's store, which another of the member's daemons holds.
//
//	ur storage join [<device>]  finds the store by the listeners list, shows this device's sidecar id and the safety
//	                            number over that store and this device, and asks on /dev/tty whether the store's device
//	                            shows the same: yes takes the store once its device admits this one (`ur approve
//	                            device` there), no declines it. A device paired with the store's device compares
//	                            nothing again. <device> names the store's holder where more than one is listed. It
//	                            lists again for some seconds before it says there is no store to join, since a store
//	                            made on another device a moment ago is not listed yet. Under a plan that hosts the
//	                            network it joins the hosted store the same way, once another of the network's stores
//	                            moved there (storage_join_hosted.go)
//
// The daemon goes on joining after ur ends, so an interrupted wait loses nothing and the command may be run again.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The control methods ur storage join calls.
const (
	urMethodStorageJoinStatus = "storage.join_status"
	urMethodStorageJoin       = "storage.join"
)

// storage.join_status's and storage.join's params.
type urStorageJoinParams struct {
	Network string `json:"network,omitempty"`
	// storage.join_status: list the stores again now
	Refresh bool `json:"refresh,omitempty"`
	// storage.join: the holder whose store the person judged, the number they compared, and their no
	Holder  *sidecar.Id `json:"holder,omitempty"`
	Number  string      `json:"number,omitempty"`
	Decline bool        `json:"decline,omitempty"`
}

// One store a list named.
type urStorageJoinCandidate struct {
	Holder       sidecar.Id `json:"holder"`
	SafetyNumber string     `json:"safety_number,omitempty"`
	Confirmed    bool       `json:"confirmed,omitempty"`
	Paired       bool       `json:"paired,omitempty"`
	Declined     bool       `json:"declined,omitempty"`
	Admitted     bool       `json:"admitted,omitempty"`
	Refused      string     `json:"refused,omitempty"`
	Offline      bool       `json:"offline,omitempty"`
	// the network's hosted store, whose log the holder's device founded
	Hosted bool `json:"hosted,omitempty"`
}

// The join as both methods answer it: ids and numbers a person compares, never a digest or a key.
type urStorageJoinReply struct {
	SidecarId  sidecar.Id                `json:"sidecar_id"`
	Stage      string                    `json:"stage"`
	Lists      uint64                    `json:"lists"`
	ListError  string                    `json:"list_error,omitempty"`
	Joined     *sidecar.Id               `json:"joined,omitempty"`
	Hosted     bool                      `json:"hosted,omitempty"`
	Candidates []*urStorageJoinCandidate `json:"candidates"`
}

func init() { urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStorageJoinMethods) }

func urStorageJoinMethods(_ urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{Name: urMethodStorageJoinStatus, Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urStorageJoinParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			if params.Refresh {
				call.Sidecar.RefreshStoreJoin()
			}
			return urStorageJoinReplyOf(call.Sidecar)
		}}, {Name: urMethodStorageJoin, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urStorageJoinParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			if params.Holder == nil {
				return nil, errors.New("storage.join names the store's holder")
			}
			// Confirm let only a confirmed control call here; the origin says so to the act, which checks it again
			origin := sidecar.SidecarActUnconfirmed
			if call.Confirmed {
				origin = sidecar.SidecarActConfirmed
			}
			var err error
			if params.Decline {
				err = call.Sidecar.DeclineStoreJoin(*params.Holder, origin)
			} else {
				err = call.Sidecar.ConfirmStoreJoin(*params.Holder, params.Number, origin)
			}
			if err != nil {
				return nil, err
			}
			return urStorageJoinReplyOf(call.Sidecar)
		}}}
}

// The join of running as the methods answer it.
func urStorageJoinReplyOf(running *sidecar.Sidecar) (*urStorageJoinReply, error) {
	identity := running.Identity()
	if identity == nil {
		return nil, sidecar.ErrSidecarNoIdentity
	}
	status := running.StoreJoinStatus()
	reply := &urStorageJoinReply{SidecarId: identity.SidecarId, Stage: string(status.Stage), Lists: status.Lists,
		ListError: status.ListError, Candidates: []*urStorageJoinCandidate{}}
	if status.Joined != nil {
		holderId := status.Joined.HolderId
		reply.Joined, reply.Hosted = &holderId, status.Joined.Hosted
	}
	for _, candidate := range status.Candidates {
		reply.Candidates = append(reply.Candidates, &urStorageJoinCandidate{Holder: candidate.HolderId, SafetyNumber: candidate.SafetyNumber,
			Confirmed: candidate.Confirmed, Paired: candidate.ConfirmedBy == sidecar.StorageJoinConfirmedPaired,
			Declined: candidate.Declined, Admitted: candidate.Admitted, Refused: candidate.Refused, Offline: candidate.Offline, Hosted: candidate.Hosted})
	}
	return reply, nil
}

// The store to join: the one device names, or the only one listed that verified and is not declined.
func (self *urStorageJoinReply) choose(device string) (*urStorageJoinCandidate, error) {
	var open []*urStorageJoinCandidate
	for _, candidate := range self.Candidates {
		if device != "" && !strings.HasPrefix(candidate.Holder.String(), strings.ToLower(device)) {
			continue
		}
		if candidate.SafetyNumber != "" && !candidate.Declined {
			open = append(open, candidate)
		}
	}
	switch len(open) {
	case 0:
		return nil, nil
	case 1:
		return open[0], nil
	}
	holders := []string{}
	for _, candidate := range open {
		holders = append(holders, candidate.Holder.String())
	}
	return nil, fmt.Errorf("more than one store is listed, so name its device: ur storage join <device>, one of %s", strings.Join(holders, ", "))
}

// Asks the daemon for the join each StorageExportPollInterval until done answers true.
func urStorageJoinWait(ctx context.Context, cli *urCli, network string, done func(reply *urStorageJoinReply) (bool, error)) (*urStorageJoinReply, error) {
	for {
		reply := &urStorageJoinReply{}
		if err := cli.callDaemon(ctx, urMethodStorageJoinStatus, &urStorageJoinParams{Network: network}, false, reply); err != nil {
			return nil, err
		}
		if ready, err := done(reply); ready || err != nil {
			return reply, err
		}
		if err := urStorageSleep(ctx, cli.settings.StorageExportPollInterval); err != nil {
			return nil, err
		}
	}
}

// ur storage join.
func runUrStorageJoin(ctx context.Context, cli *urCli, network string, device string) error {
	before := &urStorageJoinReply{}
	if err := cli.callDaemon(ctx, urMethodStorageJoinStatus, &urStorageJoinParams{Network: network, Refresh: true}, false, before); err != nil {
		return err
	}
	var candidate *urStorageJoinCandidate
	lists, listed := 1, before.Lists
	reply, err := urStorageJoinWait(ctx, cli, network, func(reply *urStorageJoinReply) (bool, error) {
		if reply.Joined != nil {
			return true, nil
		}
		var err error
		candidate, err = reply.choose(device)
		if candidate != nil || err != nil || reply.Lists <= listed {
			return candidate != nil, err
		}
		// a list that ran after the refresh and names only stores this person declined is the answer, and so is one this
		// device had no connection to read a store by. An empty one is asked again, and one whose store this device could
		// not read: its device may still be starting
		waiting := len(reply.Candidates) == 0 || slices.ContainsFunc(reply.Candidates, func(listed *urStorageJoinCandidate) bool {
			return !listed.Declined && !listed.Offline
		})
		if !waiting || cli.settings.StorageJoinListCount <= lists {
			return true, nil
		}
		lists, listed = lists+1, reply.Lists
		return false, cli.callDaemon(ctx, urMethodStorageJoinStatus, &urStorageJoinParams{Network: network, Refresh: true}, false, &urStorageJoinReply{})
	})
	if err != nil {
		return err
	}
	if reply.Joined != nil {
		cli.printf("%s\n", reply.uses())
		return nil
	}
	if candidate == nil {
		offline := false
		for _, listed := range reply.Candidates {
			switch {
			case listed.Offline:
				offline = true
			case listed.Declined:
				cli.printf("%s: declined on this device\n", listed.Holder)
			case listed.Refused != "":
				cli.printf("%s: %s\n", listed.Holder, listed.Refused)
			}
		}
		if offline {
			return urSocketOfflineError(sidecar.ErrSocketOffline)
		}
		if reply.ListError != "" {
			return errors.New(reply.ListError)
		}
		return errors.New("no store to join: its device is offline, or the network has none (`ur indexer add --store` on a daemon makes one)")
	}
	if !candidate.Confirmed {
		tty, err := cli.openTty()
		if err != nil {
			return fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		if candidate.Hosted {
			fmt.Fprintf(tty, "Join the network's hosted storage, which device %s moved to first.\n", candidate.Holder)
		} else {
			fmt.Fprintf(tty, "Join the network's store on device %s.\n", candidate.Holder)
		}
		fmt.Fprintf(tty, "There, or on another device that store admits, run: ur approve device %s\n", reply.SidecarId)
		fmt.Fprintf(tty, "Compare every digit with the safety number it shows.\n%s\n", sidecar.FormatSafetyNumber(candidate.SafetyNumber))
		tty.Close()
		confirmed, err := confirmOnTty(cli, "Do the numbers match?")
		if err != nil {
			return err
		}
		params := &urStorageJoinParams{Network: network, Holder: &candidate.Holder, Number: candidate.SafetyNumber}
		if !confirmed {
			params.Number, params.Decline = "", true
		}
		if err := cli.callDaemon(ctx, urMethodStorageJoin, params, true, &urStorageJoinReply{}); err != nil {
			return err
		}
		if !confirmed {
			cli.printf("declined: this device keeps its own storage\n")
			return nil
		}
	} else if candidate.Paired && !candidate.Admitted {
		cli.printf("The store's device is paired with this one. There, run: ur approve device %s\n", reply.SidecarId)
	}
	if !candidate.Admitted {
		cli.printf("waiting for the store's device to admit this one\n")
	}
	joined, err := urStorageJoinWait(ctx, cli, network, func(reply *urStorageJoinReply) (bool, error) { return reply.Joined != nil, nil })
	if err != nil {
		return err
	}
	cli.printf("%s\n", joined.uses())
	return nil
}

// What a device that joined says of the store it uses.
func (self *urStorageJoinReply) uses() string {
	if self.Hosted {
		return "This device uses the network's hosted storage. What it kept itself waits to move: ur storage migrate"
	}
	return fmt.Sprintf("This device uses the network's store on %s.", *self.Joined)
}
