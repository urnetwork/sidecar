// Setup composes the same login and install entry points, with the caller's instance carried by the cli.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// ur install's options, none of which setup takes (Q-INST-13).
var urSetupInstallOptions = []string{"--gateway", "--default", "--project", "--cloud-key-file", "--network", "--all", "--yes", "--dry-run", "--diff"}

// Name the command that does take the option, which a usage line would leave the person to find.
func urSetupRefuses(args []string) string {
	refusal := ""
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		for _, option := range urSetupInstallOptions {
			if name != option {
				continue
			}
			if name == "--yes" {
				return "ur setup takes no --yes; run ur install --all --yes yourself afterward."
			}
			refusal = "ur setup takes no install options; run ur install with them afterward."
		}
	}
	return refusal
}

// No installer flags or approval defaults are inherited by setup.
func init() {
	registerUrCommand(&urCommand{
		name:    "setup",
		refuses: urSetupRefuses,
		usage:   "  ur setup [--invite=<link>]\n\nur setup is ur login, then ur install. Anything it does, those two do.",
		summary: "ur setup is ur login, then ur install. Anything it does, those two do.",
		run:     runUrSetup,
	})
}

// Whether this instance has state of its own, which only an enrollment leaves with a network in it.
func urSetupHasState(cli *urCli) bool {
	state, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return false
	}
	_, err = os.Lstat(filepath.Join(state, "sidecar.json"))
	return err == nil
}

// Whether the instance's own file names a network that it is in. One that can't be read may.
func urSetupHasNetwork(cli *urCli) bool {
	state, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return false
	}
	content, err := os.ReadFile(filepath.Join(state, "sidecar.json"))
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	document := &struct {
		Networks []json.RawMessage `json:"networks"`
	}{}
	return json.Unmarshal(content, document) != nil || 0 < len(document.Networks)
}

// Ask the instance's daemon where it is signed in. An auto-spawned daemon ends when it is idle, so an instance that
// ran before has its daemon started again to answer; a fresh one is left to ur login, which starts it.
func urSetupSignedIn(ctx context.Context, cli *urCli) string {
	ctx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	defer cancel()
	path, err := cli.socketPath(cli.instance)
	if err != nil {
		return ""
	}
	client, err := cli.dialDaemon(ctx, path, cli.hello(sidecar.DaemonModeControl))
	if err != nil && urSetupHasState(cli) {
		client, err = cli.connectDaemon(ctx, cli.hello(sidecar.DaemonModeControl), nil)
	}
	if err != nil {
		return ""
	}
	defer client.Close()
	reply := &urStatusReply{}
	if err := client.Call(ctx, urMethodStatus, &urStatusParams{}, false, reply); err != nil {
		return ""
	}
	for _, network := range reply.Networks {
		// an unenrolled one, its keys lost or its session over, is ur login's to bring back
		if network.NetworkId != (sidecar.Id{}) && network.SidecarId != nil && network.State != string(sidecar.SidecarStateUnenrolled) {
			return urSignedInName(cli, network.NetworkId, network.Name)
		}
	}
	return ""
}

// A step's own failure, with ur doctor beside it once. A reason that is whole sentences, as a checklist with no
// terminal gives, takes one more sentence.
func urSetupStepFailed(step string, err error) error {
	if strings.Contains(err.Error(), "ur doctor") {
		// a harness that failed names it already
		return fmt.Errorf("ur %s: %w", step, err)
	}
	if strings.HasSuffix(err.Error(), ".") {
		return fmt.Errorf("ur %s: %w Or run ur doctor.", step, err)
	}
	return fmt.Errorf("ur %s: %w, or run ur doctor", step, err)
}

// Preserve the failing command's exit code, including an interrupt during the checklist.
func runUrSetup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	cli.printf("ur setup is ur login, then ur install.\n")
	invite, _ := options.String("--invite")
	signedIn := ""
	if invite == "" {
		// an invite joins a Team beside whatever this instance is signed in to
		signedIn = urSetupSignedIn(ctx, cli)
	}
	if signedIn != "" {
		cli.printf("Step 1 of 2: ur login: already signed in to %s; skipped\n", signedIn)
	} else {
		cli.printf("Step 1 of 2: ur login\n")
		if err := urCommands["login"].run(ctx, cli, options); err != nil {
			return urSetupStepFailed("login", err)
		}
	}
	cli.printf("Step 2 of 2: ur install\n")
	if err := urCommands["install"].run(ctx, cli, docopt.Opts{}); err != nil {
		return urSetupStepFailed("install", err)
	}
	return nil
}
