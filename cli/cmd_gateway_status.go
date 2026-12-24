// The gateway's lines in `ur status` (DESIGN-COMPUTE §8.4, §8.9; GW-M12-01, GW-M12-02): the port and, for each loopback
// address, whether this daemon holds it, from its unit or by its own bind, or who else does where the OS shows it, since
// a token goes only to a port the daemon is shown to hold (`ur gateway token` refuses otherwise); and each grant with
// unbound tokens, with the command that binds a token to its harness (§8.9). Nothing is printed for an instance with no
// gateway port. The daemon's replies name no key and no token.
//
// And each harness ur install set to the gateway whose installed release is not on this release's tested list
// (§8.13; GW-M12-07): the harness's binary on the person's PATH asked for its --version within
// GatewaySettings.HarnessVersionTimeout, its version held to GatewaySettings.TestedHarnessVersions, which the release's
// conformance run pins. A harness whose binary is not on the PATH says nothing; one whose version does not read says
// so.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	urStatusSections = append(urStatusSections, printUrGatewayStatus, printUrGatewayHarnessVersions)
}

// The gateway's lines, after status's own; nothing for a daemon that does not answer or an instance with no port.
func printUrGatewayStatus(ctx context.Context, cli *urCli) {
	status := &sidecar.GatewayServerStatus{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayStatus, struct{}{}, false, status); err != nil {
		return
	}
	for _, line := range urGatewayStatusLines(status) {
		fmt.Fprintf(cli.stdout, "%s\n", line)
	}
	grants := &sidecar.GatewayGrantsReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayGrants, &sidecar.GatewayGrantsParams{Action: sidecar.GatewayGrantsActionList}, false, grants); err != nil {
		return
	}
	for _, view := range grants.Grants {
		if unbound := view.LiveTokenCount - view.BoundTokenCount; 0 < unbound {
			fmt.Fprintf(cli.stdout, "gateway:    grant %s (%s, agent %s) has %d unbound token(s): a token binds its harness when the harness's credential command runs `%s`\n",
				view.Grant.GrantId, view.Grant.Harness, view.Grant.AgentLabel, unbound, view.BindCommand)
		}
	}
	for _, unread := range grants.Unread {
		fmt.Fprintf(cli.stdout, "gateway:    grants do not read: %s\n", unread)
	}
	fronts := &sidecar.GatewayFrontsStatus{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayFronts, struct{}{}, false, fronts); err != nil {
		return
	}
	for _, line := range urGatewayFrontsLines(status, fronts) {
		fmt.Fprintf(cli.stdout, "%s\n", line)
	}
}

// What status says of the gateway's fronts (DESIGN-COMPUTE §8.5, §21.7; GW-M12-03): the calls running and kept for a
// retry, that calls are refused while nothing records them (IC-19), and a warning for each harness that still sends
// hosted web search, whose own settings turn it off (SRCH's notice). Nothing while no port is held.
func urGatewayFrontsLines(listener *sidecar.GatewayServerStatus, fronts *sidecar.GatewayFrontsStatus) []string {
	if !listener.Hold {
		return nil
	}
	lines := []string{}
	if !fronts.Recording {
		lines = append(lines, "  warning:  model calls are refused: the gateway records each call before it goes upstream, and no recorder is set")
	}
	if fronts.Draining {
		lines = append(lines, "gateway:    restarting: new calls are refused until the daemon is back")
	}
	if 0 < fronts.Running || 0 < fronts.Kept {
		lines = append(lines, fmt.Sprintf("gateway:    %d call(s) running, %d answer(s) kept for a harness's retry", fronts.Running, fronts.Kept))
	}
	for _, warning := range fronts.HostedSearchWarnings {
		lines = append(lines, "  warning:  "+warning)
	}
	return lines
}

// What status says of the gateway's port, a line each.
func urGatewayStatusLines(status *sidecar.GatewayServerStatus) []string {
	if status.Port == 0 && !status.Hold {
		return nil
	}
	lines := []string{}
	if !status.Hold || !status.Serving {
		lines = append(lines, fmt.Sprintf("gateway:    port %d, not served: %s", status.Port, status.Reason))
	} else {
		served := []string{}
		for _, address := range status.Addresses {
			if !address.Serving {
				continue
			}
			text := address.Address
			if address.Inherited {
				text += " (held by the daemon's unit across restarts)"
			}
			served = append(served, text)
		}
		lines = append(lines, fmt.Sprintf("gateway:    port %d, held by this daemon on %s", status.Port, strings.Join(served, " and ")))
	}
	for _, address := range status.Addresses {
		switch {
		case address.Serving:
		case address.InUse && address.Holder != "":
			lines = append(lines, fmt.Sprintf("  warning:  %s is held by another process, %s: ur gateway token refuses until it is gone",
				address.Address, address.Holder))
		case address.InUse:
			lines = append(lines, fmt.Sprintf("  warning:  %s is held by another process, which this system does not name: ur gateway token refuses until it is gone",
				address.Address))
		default:
			lines = append(lines, fmt.Sprintf("  address:  %s not served: %s", address.Address, address.Reason))
		}
	}
	if 0 < status.RefusedInherited {
		lines = append(lines, fmt.Sprintf("  warning:  %d socket(s) the daemon's unit handed over were bound elsewhere and closed: run ur install-daemon again",
			status.RefusedInherited))
	}
	return lines
}

// The binary each harness ur sets to the gateway runs as, asked for its --version.
var urGatewayHarnessBinaries = map[string]string{sidecar.HarnessModelsCodex: "codex"}

// A version in a harness's --version output: the first of its words that reads as one, a leading v left out.
var urGatewayHarnessVersionPattern = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b`)

// A --version output past its bound.
var errUrGatewayHarnessVersionSize = errors.New("a harness's --version output past its bound")

// A buffer that refuses past limit bytes.
type urGatewayBoundedBuffer struct {
	bytes.Buffer
	limit int
}

func (self *urGatewayBoundedBuffer) Write(data []byte) (int, error) {
	if self.limit < self.Len()+len(data) {
		return 0, errUrGatewayHarnessVersionSize
	}
	return self.Buffer.Write(data)
}

// What binary --version prints, run from the person's PATH within settings' bounds; exec.ErrNotFound where it is on
// none. A test replaces it.
var urGatewayHarnessVersionOutput = func(ctx context.Context, binary string, settings *sidecar.GatewaySettings) ([]byte, error) {
	path, err := exec.LookPath(binary)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, settings.HarnessVersionTimeout)
	defer cancel()
	output := &urGatewayBoundedBuffer{limit: settings.HarnessVersionByteCount}
	command := sidecar.CommandWithoutWindow(exec.CommandContext(ctx, path, "--version"))
	command.Env = sidecar.ProgramEnvironment()
	command.Stdout = output
	if err := command.Run(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

// The version in a harness's --version output, "" for none.
func urGatewayHarnessVersionOf(output []byte) string {
	match := urGatewayHarnessVersionPattern.FindSubmatch(output)
	if match == nil {
		return ""
	}
	return string(match[1])
}

// What status says of harness's installed release against settings' tested list: nothing where it is tested or its
// binary is not on the PATH.
func urGatewayHarnessVersionLines(ctx context.Context, harness string, settings *sidecar.GatewaySettings) []string {
	binary, ok := urGatewayHarnessBinaries[harness]
	if !ok {
		return nil
	}
	tested := settings.TestedHarnessVersions[harness]
	output, err := urGatewayHarnessVersionOutput(ctx, binary, settings)
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	version := ""
	if err == nil {
		version = urGatewayHarnessVersionOf(output)
	}
	switch {
	case version == "":
		return []string{fmt.Sprintf("  warning:  %s's version did not read, so whether this release's gateway was tested with it is not known (tested: %s)",
			harness, strings.Join(tested, ", "))}
	case slices.Contains(tested, version):
		return nil
	}
	return []string{fmt.Sprintf("  warning:  %s %s is not a release this release's gateway was tested with (%s): its calls through the gateway may fail until a release tests it",
		harness, version, strings.Join(tested, ", "))}
}

// Each harness set to the gateway whose installed release is not on the tested list (see the file header).
func printUrGatewayHarnessVersions(ctx context.Context, cli *urCli) {
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return
	}
	seals, _, err := mcp.ReadHarnessSeals(stateDirectory, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		return
	}
	settings := sidecar.DefaultGatewaySettings()
	for _, seal := range seals {
		if seal.Gateway == nil || seal.ProjectDirectory != "" {
			continue
		}
		for _, line := range urGatewayHarnessVersionLines(ctx, seal.Harness, settings) {
			fmt.Fprintf(cli.stdout, "%s\n", line)
		}
	}
}
