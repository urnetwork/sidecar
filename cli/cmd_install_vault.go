// The vault ur install's harness records into (§11.12, §12). A member's vault is made by the member's first device with
// an entry to write. An app's core files its RepoCreate itself, but ur daemon files no statement its person did not
// confirm, so on a network whose devices all run ur every recorded session would wait in this device's spool. The
// install's yes turns the recording on, so it makes the vault too, where the member has none: record.vault, a Confirm
// method, asked of the daemon that already runs. With no daemon, or on a device that is no member's own, there is
// nothing to make and nothing is said.
//
// ur harness needs the vault too, since a session's claim is written there before its first entry, so its first session
// asks for the yes itself (harnessRecordVault).

package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control methods that make the vault, and that say whether it waits for its person's yes.
const (
	urMethodRecordVault      = "record.vault"
	urMethodRecordVaultWants = "record.vault.wants"
)

// What ur harness asks before a member's first session, whose claim is written in the vault.
const urHarnessRecordVaultQuestion = "Your sessions are kept in your network's vault, and you have none yet. Make it now?"

// A first session with no vault, whose person did not say yes or is at no terminal.
var errUrHarnessNoVault = errors.New("a session needs your vault, which is not made yet: ur harness at a terminal asks to make it")

// What the install says above its question, since the yes covers it.
const urInstallRecordVaultLine = "Its sessions are recorded in your network's vault, which your yes makes if you have none."

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordVaultMethods)
}

// A target that makes the member's vault on network, a hosted one by name, or, empty, §5.8's pick.
type urRecordVaultTarget interface {
	fileRecordVault(ctx context.Context, network string) error
	// Waits until this device can tell whether the member has a vault, timeout at most.
	awaitRecordVault(ctx context.Context, network string, timeout time.Duration)
	// Whether the member has no vault and this device files it only with their yes.
	recordVaultWants(network string) (bool, error)
}

// record.vault's reply: why there is no vault, empty where one stands.
type urRecordVaultReply struct {
	Problem string `json:"problem,omitempty"`
}

// See urRecordVaultTarget.
func (self *urDaemonNetwork) fileRecordVault(ctx context.Context, network string) error {
	running, err := self.mailSidecar(network)
	if err != nil {
		return err
	}
	return running.FileMemberVaultConfirmed(ctx)
}

// See urRecordVaultTarget. The network's log says it, so one that names the vault already is not waited for: a session on a
// device whose store is out of reach starts, or says why not, at once.
func (self *urDaemonNetwork) awaitRecordVault(ctx context.Context, network string, timeout time.Duration) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return
	}
	if record, err := running.Record(); err == nil {
		if _, err := record.SessionReader().VaultId(); err == nil {
			return
		}
	}
	awaitUrStanding(ctx, running, timeout)
}

// See urRecordVaultTarget.
func (self *urDaemonNetwork) recordVaultWants(network string) (bool, error) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return false, err
	}
	return running.MemberVaultWantsConfirmation()
}

// record.vault.wants's reply.
type urRecordVaultWantsReply struct {
	Wants bool `json:"wants"`
}

// record.vault and record.vault.wants over target, where it hosts Sidecars.
func urRecordVaultMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	vaults, ok := target.(urRecordVaultTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodRecordVault,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			err := vaults.fileRecordVault(ctx, params.Network)
			if err != nil && !errors.Is(err, sidecar.ErrRecordVaultNotCreator) {
				return &urRecordVaultReply{Problem: err.Error()}, nil
			}
			return &urRecordVaultReply{}, nil
		},
	}, {
		Name: urMethodRecordVaultWants,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urNetworkParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			// ur harness may itself have started this daemon (§5.9), which reads its network's log again first
			vaults.awaitRecordVault(ctx, params.Network, defaultUrMountSettings().StandTimeout)
			wants, err := vaults.recordVaultWants(params.Network)
			if err != nil {
				return nil, err
			}
			return &urRecordVaultWantsReply{Wants: wants}, nil
		},
	}}
}

// Asks the person at the terminal for the vault their first session needs, and makes it with their yes: a daemon files
// none by itself, so on a network whose devices all run ur the session could not start. A daemon that can't tell is
// asked nothing, since the session's own start then says what is wrong.
func (self *urCli) harnessRecordVault(ctx context.Context, network string) error {
	if self.container {
		return nil
	}
	params := &urNetworkParams{Network: network}
	state := &urRecordVaultWantsReply{}
	if err := self.callDaemon(ctx, urMethodRecordVaultWants, params, false, state); err != nil || !state.Wants {
		return nil
	}
	yes, err := confirmOnTty(self, urHarnessRecordVaultQuestion)
	if errors.Is(err, errUrNoTty) || err == nil && !yes {
		return errUrHarnessNoVault
	}
	if err != nil {
		return err
	}
	reply := &urRecordVaultReply{}
	if err := self.callDaemon(ctx, urMethodRecordVault, params, true, reply); err != nil {
		return err
	}
	if reply.Problem != "" {
		return fmt.Errorf("your vault is not made yet: %s", sidecar.HarnessSanitizeLine(reply.Problem))
	}
	return nil
}

// Makes the vault through the daemon that runs, after the install's yes; says why where it could not, since the
// harness's sessions then stay on this device.
func urInstallRecordVault(ctx context.Context, cli *urCli, network string) {
	if cli.container {
		return
	}
	reply, err := urRunningDaemonVault(ctx, cli, network)
	if err != nil || reply.Problem == "" {
		return
	}
	// the problem is the daemon's own error, which tells a person nothing that they can do
	cli.printf("your vault is not made yet, so recorded sessions wait on this device. Run ur install again to make it.\n")
}

// record.vault on a running daemon, asked without starting one: an error where none answers.
func urRunningDaemonVault(ctx context.Context, cli *urCli, network string) (*urRecordVaultReply, error) {
	callCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	defer cancel()
	socketPath, err := cli.socketPath(cli.instance)
	if err != nil {
		return nil, err
	}
	client, err := cli.dialDaemon(callCtx, socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		return nil, err
	}
	defer client.Close()
	reply := &urRecordVaultReply{}
	if err := client.Call(callCtx, urMethodRecordVault, &urNetworkParams{Network: network}, true, reply); err != nil {
		return nil, fmt.Errorf("record.vault: %w", err)
	}
	return reply, nil
}
