// ur uninstall's gateway form uses the existing gateway removal plan and confirmation.

package main

// Registers the gateway form of the uninstall command.
func init() {
	registerUrCommand(&urCommand{
		name:    "uninstall",
		usage:   "  ur uninstall <harness> --gateway",
		summary: "take the local gateway's settings out of a harness, restoring what --default replaced",
		run:     runUrUninstallHarness,
	})
}
