// ur logout (§5.6, CORE-M2-07): signs this device's SidecarRevoke{removed} for one network and posts it, removes its
// client and wipes that network's state, in that order, leaving the instance's other networks running (CORE-M6-01).
// The network is --network, else the project's .ur, else the only one (§5.8). While the sign-out cannot land, as when
// api is out of reach, nothing is removed or wiped, and the next ur logout posts the same signed bytes.
//
// A device that holds the network's storage (owner decision 1187; the root's identity_logout_storage.go) says so first:
//
//	only this device uses it   what goes for good is named, and takes a yes of its own before the sign-out's. With --json,
//	                           or where there is no terminal, only --delete-storage says that yes
//	others use it              refused, naming the devices, and nothing changes. No flag overrides this
//	who uses it can't be read  a yes of its own leaves that storage on this device and signs out of everything else; with
//	                           --json, or no terminal, only --keep-unreadable-storage says it. ur storage kept lists it,
//	                           and ur storage kept delete deletes it for good (cmd_storage_kept.go)
//
// Neither flag stands for the other. logout.storage reads what is here, and changes nothing. The daemon reads it again as
// it signs out.
//
// Before the first question it also says what goes with the keys here: what is stored with URnetwork, where no other
// device of the person holds them (owner decisions 1167 and 1171). The daemon takes the call as the person's own yes,
// which a process below an agent's harness can't give.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMethodLogoutStorage = "logout.storage"

func init() {
	registerUrCommand(&urCommand{
		name:    "logout",
		usage:   "  ur logout [--delete-storage | --keep-unreadable-storage] [--json] [--network=<name>]",
		summary: "sign this device out of a network, remove its client and wipe its network state",
		run:     runUrLogout,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urLogoutStorageMethods)
}

var (
	// The storage would go for good, and nobody said yes to that.
	errUrLogoutUnasked = errors.New("signing out deletes the storage on this device for good, so nothing was changed: --delete-storage says yes to that")
	// The storage can't be read, and nobody said yes to leaving it here.
	errUrLogoutUnread = errors.New("the storage on this device can't be read, so nothing was changed: --keep-unreadable-storage signs out and leaves it here")
	// It can't be read because it is being moved.
	errUrLogoutMoving = errors.New("the storage on this device is being moved, so nothing was changed: finish that first with ur storage migrate")
)

type urLogoutParams struct {
	Network string `json:"network,omitempty"`
	// the person said yes to losing the storage this device alone uses
	DeleteStorage bool `json:"delete_storage,omitempty"`
	// the person said yes to leaving storage here that can't be read
	KeepUnreadableStorage bool `json:"keep_unreadable_storage,omitempty"`
}

// ur logout --json's answer.
type urLogoutReply struct {
	LoggedOut bool `json:"logged_out"`
	// some of the network's data is still on this device, and goes by itself
	ErasePending bool                          `json:"erase_pending,omitempty"`
	Storage      *sidecar.SidecarLogoutStorage `json:"storage"`
}

// A target that can say what a sign-out means for the storage on this device.
type urLogoutStorageTarget interface {
	logoutStorage(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutStorage, error)
}

func urLogoutStorageMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	networks, ok := target.(urLogoutStorageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodLogoutStorage,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return networks.logoutStorage(ctx, call.NetworkId)
		},
	}}
}

// See urLogoutStorageTarget.
func (self *urDaemonNetwork) logoutStorage(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutStorage, error) {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	return running.LogoutStorage(ctx)
}

// What a person reads of the storage that a sign-out would delete, a line each.
func urLogoutLossLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := []string{"Only this device uses this network's storage, " + urStorageSizeText(storage.StoreByteCount) + "."}
	if held := urStorageHeldText(storage); held != "" {
		lines = append(lines, strings.TrimSpace(held))
	}
	return append(lines, "Signing out deletes it for good: files, mail, saved logins and sessions. URnetwork has no copy.")
}

// What a storage has, a sentence with a space after it, and "" where it has nothing to name.
func urStorageHeldText(storage *sidecar.SidecarLogoutStorage) string {
	held := []string{}
	for _, kind := range []struct {
		count int
		one   string
		many  string
	}{
		{storage.FolderCount, "folder of files", "folders of files"},
		{storage.MailboxCount, "mailbox", "mailboxes"},
		{storage.VaultCount, "vault of saved logins", "vaults of saved logins"},
	} {
		if kind.count == 1 {
			held = append(held, "1 "+kind.one)
		} else if 1 < kind.count {
			held = append(held, fmt.Sprintf("%d %s", kind.count, kind.many))
		}
	}
	if len(held) == 0 {
		return ""
	}
	return "It has " + strings.Join(held, ", ") + ". "
}

// Who else uses the storage, a line each, and what the person can do.
func urLogoutSharedLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := []string{"Others use the storage on this device:"}
	for _, other := range storage.Others {
		switch {
		case other.SidecarId == (sidecar.Id{}):
			lines = append(lines, fmt.Sprintf("  person %s", other.MemberId))
		case other.Name != "":
			lines = append(lines, fmt.Sprintf("  device %s (%s)", urSearchSafe(other.Name), other.SidecarId))
		default:
			lines = append(lines, fmt.Sprintf("  device %s", other.SidecarId))
		}
	}
	// no whole move runs yet (storage_migrate_whole.go), so none is offered
	return append(lines, "While they do, this device has to stay signed in: moving the storage to another device isn't possible yet.",
		"If a device of yours is gone, remove it: ur devices revoke <device>")
}

func runUrLogout(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	params := &urLogoutParams{Network: network, DeleteStorage: urOptionBool(options, "--delete-storage"),
		KeepUnreadableStorage: urOptionBool(options, "--keep-unreadable-storage")}
	asJson, flagged := urOptionBool(options, "--json"), params.DeleteStorage || params.KeepUnreadableStorage
	storage, erasePending := &sidecar.SidecarLogoutStorage{}, false
	if err := cli.callDaemon(ctx, urMethodLogoutStorage, &urNetworkParams{Network: network}, false, storage); err != nil {
		return err
	}
	answer := func(loggedOut bool, err error) error {
		if !asJson {
			return err
		}
		encoded, encodeErr := urSearchJson(&urLogoutReply{LoggedOut: loggedOut, ErasePending: erasePending, Storage: storage})
		if encodeErr == nil {
			_, encodeErr = cli.stdout.Write(encoded)
		}
		return errors.Join(err, encodeErr)
	}
	say := func(lines []string) {
		if asJson {
			return
		}
		for _, line := range lines {
			cli.printf("%s\n", line)
		}
	}
	// the yes that the storage takes by itself: the flag's, or the terminal's
	var yes *bool
	var lines []string
	question, unasked := "", error(nil)
	switch storage.State {
	case sidecar.SidecarLogoutStorageNone:
	case sidecar.SidecarLogoutStorageOwn:
		yes, lines, unasked = &params.DeleteStorage, urLogoutLossLines(storage), errUrLogoutUnasked
		question = "delete the storage on this device for good?"
	case sidecar.SidecarLogoutStorageShared:
		say(urLogoutSharedLines(storage))
		return answer(false, sidecar.ErrSidecarLogoutStorageShared)
	default:
		yes, unasked = &params.KeepUnreadableStorage, errUrLogoutUnread
		if storage.Moving {
			unasked = errUrLogoutMoving
		}
		lines = []string{"The storage on this device can't be read. It stays here, and other devices of your network may still need it."}
		question = "sign out and leave that storage on this device?"
	}
	if yes != nil && !*yes && (asJson || flagged) {
		return answer(false, unasked)
	}
	if loss := urLogoutKeyLoss(ctx, cli, network); loss != "" {
		if asJson {
			// stdout is the answer's alone
			fmt.Fprintln(cli.stderr, loss)
		}
		say([]string{loss})
	}
	if yes != nil && !*yes {
		say(lines)
		confirmed, err := confirmOnTty(cli, question)
		if errors.Is(err, errUrNoTty) {
			return errors.Join(unasked, err)
		}
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		*yes = true
	}
	if !flagged {
		if !asJson {
			sayUrUnsavedWork(ctx, cli, network)
		}
		confirmed, err := confirmOnTty(cli, "sign this device out, remove its client and delete its keys for the network?")
		if err != nil {
			return err
		}
		if !confirmed {
			if !asJson {
				cli.printf("nothing changed\n")
			}
			return answer(false, nil)
		}
	}
	err := cli.callDaemon(ctx, urMethodLogout, params, true, nil)
	// this device is signed out by then
	if erasePending = isUrErasePending(err); err != nil && !erasePending {
		return err
	}
	if !asJson {
		cli.printf("logged out\n")
	}
	if erasePending {
		fmt.Fprintln(cli.stderr, "Some of the network's data is still being erased from this device. If ur ends before that is done, it goes when ur starts again.")
	}
	return answer(true, nil)
}

// What goes for good with the keys on this device, "" where another device of the person has them too. A list that can't be
// read is said as what may be lost: a sign-out goes on without it, since a device that api ended doesn't answer that call.
func urLogoutKeyLoss(ctx context.Context, cli *urCli, network string) string {
	devices := &sidecar.DaemonDevicesListReply{}
	err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesList, &sidecar.DaemonDevicesListParams{Network: network}, false, devices)
	const lost = "your mail, saved logins, sessions and files in this network are lost for good, unless you have a recovery code"
	if err != nil {
		return "If this is your only device in the network, " + lost + "."
	}
	if slices.ContainsFunc(devices.Devices, func(device *sidecar.DaemonDevice) bool {
		// a browser's and an ephemeral machine's keys end with them
		return !device.This && !device.Ephemeral && !device.ReadOnly && device.State == sidecar.MemberDeviceLive
	}) {
		return ""
	}
	return "This is your only device in the network. Its keys are the only ones: without them " + lost + "."
}
