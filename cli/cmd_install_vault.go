// The vault ur install's harness records into (§11.12, §12). A member's vault is made by the member's first device with
// an entry to write. An app's core files its RepoCreate itself, but ur daemon files no statement its person did not
// confirm, so on a network whose devices all run ur every recorded session would wait in this device's spool. The
// install's yes turns the recording on, so it makes the vault too, where the member has none: record.vault, a Confirm
// method, asked of the daemon that already runs. With no daemon, or on a device that is no member's own, there is
// nothing to make and nothing is said.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The control method that makes the vault.
const urMethodRecordVault = "record.vault"

// What the install says above its question, since the yes covers it.
const urInstallRecordVaultLine = "Its sessions are recorded in your network's vault, which your yes makes if you have none."

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordVaultMethods)
}

// A target that makes the member's vault on network, a hosted one by name, or, empty, §5.8's pick.
type urRecordVaultTarget interface {
	fileRecordVault(ctx context.Context, network string) error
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

// record.vault over target, where it hosts Sidecars.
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
	}}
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
	cli.printf("your vault is not made yet, so recorded sessions wait on this device: %s\n", sidecar.HarnessSanitizeLine(reply.Problem))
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
