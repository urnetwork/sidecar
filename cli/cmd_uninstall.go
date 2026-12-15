// ur uninstall <harness> --gateway (owner decision 818 (a); question harness-plan-uninstall-gateway, QD-1601): the
// gateway-only uninstall, its removal plan, confirmation and grant revocation cmd_gateway_uninstall.go's. The plain
// form, which removes the whole install (DESIGN §16.7's Uninstall), is harness-uninstall-command's; until it is built a
// form without --gateway is a usage error, so no ur uninstall <harness> means anything else meanwhile. The command's
// earlier name is no command now, with no alias or hint.

package main

// Registers the gateway form of the uninstall command.
func init() {
	registerUrCommand(&urCommand{
		name:    "uninstall",
		usage:   "  ur uninstall <harness> --gateway",
		summary: "take the local gateway's settings out of a harness, restoring what --default replaced",
		run:     runUrUninstallGateway,
	})
}
