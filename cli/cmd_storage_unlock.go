// ur storage unlock (owner decision 1620): opens the network's storage in an enclave in the person's own cloud again. The
// cloud restarts such a computer by itself, and after that its disk is locked. The person says yes on /dev/tty, the
// computer starts and proves what runs on it, and the storage opens with this computer's unlock. ur storage status and
// ur status say that it is locked.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urStorageUnlockTimeout = 5 * time.Minute
	// How long the wait goes on: a start, its evidence, and the check of a large disk.
	urStorageUnlockWaitTimeout = 60 * time.Minute
)

// How long ur waits before it looks at the start again.
var urStorageUnlockPoll = 3 * time.Second

func readUrStorageEnclave(ctx context.Context, cli *urCli, network string) (*sidecar.EnclaveStoreStatus, error) {
	status := &sidecar.EnclaveStoreStatus{}
	return status, cli.callDaemon(ctx, sidecar.DaemonMethodStorageEnclave, &sidecar.DaemonCloudStackParams{Network: network}, false, status)
}

// What ur storage status and ur status say of the storage's enclave, nothing while it serves as it should and where no
// enclave holds the storage.
func urStorageEnclaveLines(status *sidecar.EnclaveStoreStatus) []string {
	if status == nil || !status.Held {
		return nil
	}
	where := "The computer that holds your storage"
	if status.Cloud != "" {
		where += " in " + urCloudName(status.Cloud)
	}
	day := time.UnixMilli(status.EndsMs).Local().Format("2 January 2006")
	if status.Ended {
		return []string{where + " can't open it any more: it had to be moved out by " + day + "."}
	}
	lines := urStorageEnclaveStateLines(status, where, day)
	if status.EndsSoon && !status.Renews {
		lines = append(lines, "Move your storage off that computer by "+day+": ur storage move. After that it can't be opened again, and everything on it is lost for good.")
	}
	return lines
}

// What state the storage's enclave at where is in, nothing for one that serves, and until which day it needs a newer version.
func urStorageEnclaveStateLines(status *sidecar.EnclaveStoreStatus, where string, day string) []string {
	switch {
	case status.Running && status.Locked:
		return []string{where + " is starting. Your storage opens once it has proved what runs on it."}
	case (status.Locked || status.Silent) && !status.Opens:
		return []string{where + " is locked or doesn't answer. Open the storage on a device of the network's Owner."}
	case status.Locked && status.Pending == sidecar.CloudPendingUnlock:
		return []string{where + " is ready. Open the storage with: ur storage unlock"}
	case status.Locked:
		return []string{where + " has restarted and is locked. Open the storage with: ur storage unlock"}
	case status.Silent:
		return []string{where + " doesn't answer. If that goes on, start it with: ur storage unlock"}
	}
	if status.EndsSoon && status.Renews {
		return []string{where + " needs a newer version by " + day + ". Bring it to one with: ur storage unlock"}
	}
	return nil
}

// The storage's enclave, for a status that goes on without it.
func urStorageEnclaveStatusLines(ctx context.Context, cli *urCli, network string) []string {
	status, err := readUrStorageEnclave(ctx, cli, network)
	if err != nil {
		return nil
	}
	return urStorageEnclaveLines(status)
}

func runUrStorageUnlock(ctx context.Context, cli *urCli, network string) error {
	status, err := readUrStorageEnclave(ctx, cli, network)
	if err != nil {
		return err
	}
	if !status.Held {
		cli.printf("No enclave holds this network's storage, so there is nothing to unlock.\n")
		return nil
	}
	lines := urStorageEnclaveLines(status)
	if len(lines) == 0 {
		cli.printf("Your storage is open.\n")
		return nil
	}
	if status.StackId == nil || !status.Opens || status.Ended {
		return errors.New(lines[0])
	}
	said := strings.Join(lines, "\n")
	if !status.Locked && !status.Silent && !status.Renews {
		// it's open, and nothing brings it to a newer version
		cli.printf("Your storage is open.\n%s\n", said)
		return nil
	}
	confirmed, err := confirmOnTty(cli, said+"\nStart the computer if it is stopped, and open your storage? The computer costs money while it runs.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	// the sign-in goes to the project or account that the computer is in, and to no other
	act := &urCloudAct{cli: cli, network: network, status: &sidecar.CloudStackStatus{StackId: *status.StackId, Record: &sidecar.CloudStackRecord{Resources: &sidecar.CloudStackResources{}}}}
	return unlockUrStorage(ctx, cli, act, *status.StackId)
}

// Presses for the person as often as their one yes covers: the start, and the opening once the computer has proved
// itself, which asks for the unlock.
func unlockUrStorage(ctx context.Context, cli *urCli, act *urCloudAct, stackId sidecar.Id) error {
	press := func() error {
		var reply json.RawMessage
		return cli.callDaemonWithin(ctx, urStorageUnlockTimeout, sidecar.DaemonMethodStorageEnclaveUnlock, &sidecar.DaemonCloudStackParams{Network: act.network, StackId: stackId}, true, &reply)
	}
	if err := act.signedIn(ctx, press); err != nil {
		return err
	}
	copies := newUrStorageCopies(cli, act.network)
	said, opened, signedIn, asked := false, false, false, 0
	for until := time.Now().Add(urStorageUnlockWaitTimeout); time.Now().Before(until); {
		status, err := readUrStorageEnclave(ctx, cli, act.network)
		if err != nil {
			return err
		}
		switch {
		case status.Running:
			if !said {
				said = true
				cli.printf("The computer starts and proves what runs on it. This takes some minutes.\n")
			}
		case status.Locked && status.Pending == sidecar.CloudPendingUnlock && !opened:
			opened = true
			if err := press(); err != nil {
				return err
			}
		case status.Code == sidecar.CloudCodeOtherHolder && (status.Locked || status.Silent) && asked < urStorageOtherHolderAsks:
			asked, opened = asked+1, false
			lost, err := copies.askOtherHolder(ctx)
			if err != nil {
				return err
			}
			if !lost {
				cli.printf("nothing changed\n")
				return nil
			}
			if err := press(); err != nil {
				return err
			}
		case status.Code != "" && (status.Locked || status.Silent):
			if signedIn || !urCloudAsksSignIn(&sidecar.CloudError{Code: status.Code}) {
				return fmt.Errorf("your storage is still locked: %s", sidecar.HarnessSanitizeLine(status.Message))
			}
			signedIn = true
			if err := act.signIn(ctx); err != nil {
				return err
			}
			if err := press(); err != nil {
				return err
			}
		case !status.Locked && !status.Silent:
			cli.printf("Your storage is open.\n")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(urStorageUnlockPoll):
		}
	}
	return errors.New("your storage isn't open so far. ur storage status says how it goes on")
}
