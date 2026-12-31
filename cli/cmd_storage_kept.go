// ur storage kept (owner decisions 1187, 1245): the storage that a sign-out left on this device because it couldn't be read,
// by the network it belongs to, and an old device's, which a start over left beside the new one's, by that device; and
// deleting one for good. Other devices of the first one's network may still need it, and a sign-in to that network here goes
// on in it where its log lets the device in. The second one's is read before the question, and the old device goes with it.
// So nothing deletes either but a person who says so here: storage.kept.delete is a Confirm method, and an agent's call is
// refused.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodStorageKept         = "storage.kept"
	urMethodStorageKeptContents = "storage.kept.contents"
	urMethodStorageKeptDelete   = "storage.kept.delete"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStorageKeptMethods)
}

// storage.kept's reply.
type urStorageKeptReply struct {
	Kept []sidecar.SidecarKeptStorage `json:"kept"`
}

// Which one: by its key, or with the network's id alone the one that a sign-out from it left.
type urStorageKeptDeleteParams struct {
	NetworkId sidecar.Id `json:"network_id,omitzero"`
	Key       string     `json:"key,omitempty"`
}

func decodeUrStorageKeptKey(call *sidecar.DaemonCall) (string, error) {
	params := &urStorageKeptDeleteParams{}
	if err := decodeUrParams(call, params); err != nil || params.Key == "" && params.NetworkId == (sidecar.Id{}) {
		return "", errors.New("takes the key of a storage that storage.kept lists, or the id of the network whose storage is kept")
	}
	if params.Key == "" {
		return params.NetworkId.String(), nil
	}
	return params.Key, nil
}

// A target whose instance may keep storage that no device in place uses. key names one of keptStorage's.
type urStorageKeptTarget interface {
	keptStorage() []sidecar.SidecarKeptStorage
	keptStorageContents(ctx context.Context, key string) (*sidecar.SidecarLogoutStorage, error)
	deleteKeptStorage(ctx context.Context, key string, peerPid int) error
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
		Name: urMethodStorageKeptContents,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			key, err := decodeUrStorageKeptKey(call)
			if err != nil {
				return nil, fmt.Errorf("%s %w", urMethodStorageKeptContents, err)
			}
			return stores.keptStorageContents(ctx, key)
		},
	}, {
		Name:    urMethodStorageKeptDelete,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			key, err := decodeUrStorageKeptKey(call)
			if err != nil {
				return nil, fmt.Errorf("%s %w", urMethodStorageKeptDelete, err)
			}
			return nil, stores.deleteKeptStorage(ctx, key, int(call.Hello.PeerPid))
		},
	}}
}

// See urStorageKeptTarget.
func (self *urDaemonNetwork) keptStorage() []sidecar.SidecarKeptStorage {
	return self.instance.KeptStorage()
}

// The Sidecar that acts on the storage of key: an old device's is its network's own to read, and any other goes by the one
// that waits for the next login, which is in no network.
func (self *urDaemonNetwork) keptStorageSidecar(key string) (*sidecar.Sidecar, error) {
	kept := self.instance.KeptStorage()
	i := slices.IndexFunc(kept, func(storage sidecar.SidecarKeptStorage) bool { return storage.Key == key })
	if 0 <= i && kept[i].Reason == sidecar.SidecarKeptStorageStartOver {
		running, ok := self.daemon.SidecarForNetwork(kept[i].NetworkId)
		if !ok {
			return nil, fmt.Errorf("no sidecar runs for network %s", kept[i].NetworkId)
		}
		return running, nil
	}
	return self.furtherSidecar()
}

// See urStorageKeptTarget.
func (self *urDaemonNetwork) keptStorageContents(ctx context.Context, key string) (*sidecar.SidecarLogoutStorage, error) {
	running, err := self.keptStorageSidecar(key)
	if err != nil {
		return nil, err
	}
	return running.KeptStorageContents(ctx, key)
}

// See urStorageKeptTarget.
func (self *urDaemonNetwork) deleteKeptStorage(ctx context.Context, key string, peerPid int) error {
	running, err := self.keptStorageSidecar(key)
	if err != nil {
		return err
	}
	return running.DeleteKeptStorageByKey(ctx, key, sidecar.SidecarActConfirmed, self.eraseUnderHarness(ctx, peerPid))
}

// What names one storage in ur storage kept: an old device's by that device, any other by its network.
func urStorageKeptName(kept sidecar.SidecarKeptStorage) string {
	if kept.Reason == sidecar.SidecarKeptStorageStartOver {
		return kept.OldSidecarId.String()
	}
	return kept.NetworkId.String()
}

// ur storage kept, and ur storage kept delete <id> after the person's yes on /dev/tty.
func runUrStorageKept(ctx context.Context, cli *urCli, remove string) error {
	reply := &urStorageKeptReply{}
	if remove == "" {
		if err := cli.callDaemon(ctx, urMethodStorageKept, struct{}{}, false, reply); err != nil {
			return err
		}
		if len(reply.Kept) == 0 {
			cli.printf("this device keeps no storage beside the one it uses\n")
			return nil
		}
		for _, kept := range reply.Kept {
			what := "that couldn't be read"
			if kept.Reason == sidecar.SidecarKeptStorageStartOver {
				what = "of the device this one was before it started over"
			}
			cli.printf("%s: %s %s, of network %s, here since %s\n",
				urStorageKeptName(kept), urStorageSizeText(kept.ByteCount), what, kept.NetworkId, time.UnixMilli(kept.KeptAtMs).Format(time.DateOnly))
		}
		cli.printf("To delete one for good: ur storage kept delete <id>\n")
		return nil
	}
	if _, err := sidecar.ParseId(remove); err != nil {
		return fmt.Errorf("%q is no network's id and no old device's: ur storage kept lists them", remove)
	}
	if err := cli.callDaemon(ctx, urMethodStorageKept, struct{}{}, false, reply); err != nil {
		return err
	}
	i := slices.IndexFunc(reply.Kept, func(kept sidecar.SidecarKeptStorage) bool { return sidecar.ToolIdSame(urStorageKeptName(kept), remove) })
	if i < 0 {
		return sidecar.ErrSidecarNoKeptStorage
	}
	kept := reply.Kept[i]
	question := fmt.Sprintf("Delete the storage of network %s on this device for good? Other devices of that network may still need it.", kept.NetworkId)
	if kept.Reason == sidecar.SidecarKeptStorageStartOver {
		held := &sidecar.SidecarLogoutStorage{}
		if err := cli.callDaemon(ctx, urMethodStorageKeptContents, &urStorageKeptDeleteParams{Key: kept.Key}, false, held); err != nil {
			return err
		}
		if held.State == sidecar.SidecarLogoutStorageShared {
			return sidecar.ErrSidecarKeptStorageShared
		}
		question = fmt.Sprintf("Delete the storage of the device this one was before it started over, %s, for good? %sThat device can't be taken back then, and URnetwork has no copy.",
			urStorageSizeText(kept.ByteCount), urStorageHeldText(held))
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodStorageKeptDelete, &urStorageKeptDeleteParams{NetworkId: kept.NetworkId, Key: kept.Key}, true, nil); err != nil {
		return err
	}
	cli.printf("deleted\n")
	return nil
}
