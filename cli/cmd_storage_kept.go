// ur storage kept (owner decisions 1187, 1245): the storage that a sign-out left on this device because it couldn't be read,
// by the network it belongs to, and deleting one for good; and an old device's, which a start over left beside the new one's.
// Other devices of that network may still need it, and a sign-in to that network here goes on in it where its log lets the
// device in, so nothing deletes it but a person who says so here: storage.kept.delete is a Confirm method, and an agent's
// call is refused.

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodStorageKept       = "storage.kept"
	urMethodStorageKeptDelete = "storage.kept.delete"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStorageKeptMethods)
}

// storage.kept's reply.
type urStorageKeptReply struct {
	Kept []sidecar.SidecarKeptStorage `json:"kept"`
}

type urStorageKeptDeleteParams struct {
	NetworkId sidecar.Id `json:"network_id"`
}

// A target whose instance may keep storage of networks it is in no more.
type urStorageKeptTarget interface {
	keptStorage() []sidecar.SidecarKeptStorage
	deleteKeptStorage(ctx context.Context, networkId sidecar.Id, peerPid int) error
}

func urStorageKeptMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	stores, ok := target.(urStorageKeptTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodStorageKept,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &urStorageKeptReply{Kept: stores.keptStorage()}, nil
		},
	}, {
		Name:    urMethodStorageKeptDelete,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urStorageKeptDeleteParams{}
			if err := decodeUrParams(call, params); err != nil || params.NetworkId == (sidecar.Id{}) {
				return nil, errors.New("storage.kept.delete takes the id of the network whose storage is kept")
			}
			return nil, stores.deleteKeptStorage(ctx, params.NetworkId, int(call.Hello.PeerPid))
		},
	}}
}

// See urStorageKeptTarget.
func (self *urDaemonNetwork) keptStorage() []sidecar.SidecarKeptStorage {
	return self.instance.KeptStorage()
}

// See urStorageKeptTarget. The Sidecar that waits for the next login does it, which is in no network.
func (self *urDaemonNetwork) deleteKeptStorage(ctx context.Context, networkId sidecar.Id, peerPid int) error {
	waiting, err := self.furtherSidecar()
	if err != nil {
		return err
	}
	return waiting.DeleteKeptStorage(ctx, networkId, sidecar.SidecarActConfirmed, self.eraseUnderHarness(ctx, peerPid))
}

// ur storage kept, and ur storage kept delete <network_id> after the person's yes on /dev/tty.
func runUrStorageKept(ctx context.Context, cli *urCli, remove string) error {
	if remove == "" {
		reply := &urStorageKeptReply{}
		if err := cli.callDaemon(ctx, urMethodStorageKept, struct{}{}, false, reply); err != nil {
			return err
		}
		if len(reply.Kept) == 0 {
			cli.printf("this device keeps no storage beside the one it uses\n")
			return nil
		}
		signedOut := false
		for _, kept := range reply.Kept {
			if kept.Reason == sidecar.SidecarKeptStorageStartOver {
				cli.printf("network %s: %s of the device this one was before it started over, here since %s\n",
					kept.NetworkId, urStorageSizeText(kept.ByteCount), time.UnixMilli(kept.KeptAtMs).Format(time.DateOnly))
				continue
			}
			signedOut = true
			cli.printf("network %s: %s that couldn't be read, here since %s\n",
				kept.NetworkId, urStorageSizeText(kept.ByteCount), time.UnixMilli(kept.KeptAtMs).Format(time.DateOnly))
		}
		if signedOut {
			cli.printf("To delete one that couldn't be read for good: ur storage kept delete <network_id>\n")
		}
		return nil
	}
	networkId, err := sidecar.ParseId(remove)
	if err != nil {
		return fmt.Errorf("%q is no network's id: ur storage kept lists them", remove)
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Delete the storage of network %s on this device for good? Other devices of that network may still need it.", networkId))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodStorageKeptDelete, &urStorageKeptDeleteParams{NetworkId: networkId}, true, nil); err != nil {
		return err
	}
	cli.printf("deleted\n")
	return nil
}
