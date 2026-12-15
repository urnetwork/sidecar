package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "approvals",
		usage:   "  ur approvals [--json] [--network=<net>]",
		summary: "show your stored automatic approval preference and disclosure acknowledgment",
		run:     runUrApprovals,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApprovalsSettingsMethods)
}

// The approval settings read over the target that hosts the selected network.
func urApprovalsSettingsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{sidecar.DaemonSafetyApprovalSettingsMethod()}
}

// Reads the stored selection and the member's acknowledgment from the daemon.
func runUrApprovals(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonApprovalsSettingsParams{Network: urOptionString(options, "--network")}
	// Require an explicit acknowledgment status even when its value is false.
	reply := &struct {
		sidecar.SafetyApprovalSettings
		Acknowledged *bool `json:"acknowledged"`
	}{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsSettings, params, false, reply); err != nil {
		return err
	}
	if reply.Acknowledged == nil || reply.DisclosureVersion == 0 || (reply.Preference != "ask" && reply.Preference != "auto") {
		return errors.New("the daemon returned incomplete approval settings")
	}
	settings := &reply.SafetyApprovalSettings
	settings.Acknowledged = *reply.Acknowledged
	if urOptionBool(options, "--json") {
		return json.NewEncoder(cli.stdout).Encode(settings)
	}
	acknowledgment := "not acknowledged"
	if settings.Acknowledged {
		acknowledgment = "acknowledged"
	}
	_, err := fmt.Fprintf(cli.stdout, "Stored approval preference  %s\nPersonal acknowledgment of approvals:auto (version %d)  %s\n",
		settings.Preference, settings.DisclosureVersion, acknowledgment)
	return err
}
