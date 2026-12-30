// ur harness ls shows only the current member's targets (§7.10). Opening
// this view uses local observations unless the person asks for --live. The
// whole list comes from harness.device_read, which ur daemon answers over its
// own config follower. One enclave and --live come from harness.list, which
// asks the member's own enclaves for their agents. Another device shows its
// agents to --device, once the person unlocked this computer for it.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The terminal's read-only listing. Tool callers use a separate projection
// that withholds untrusted fields.
const urHarnessListMethod = "harness.list"

// What keeps the member's devices apart, for a terminal.
var urHarnessDeniedWords = map[string]string{
	sidecar.RemoteHarnessDeniedByFeature: "this network has not turned on enclaves, which its devices need to reach each other's sessions",
	sidecar.RemoteHarnessDeniedByPolicy:  "this network's access rules keep your devices apart",
	sidecar.RemoteHarnessDeniedByDevice:  "one of the devices is suspended, removed or not let in yet",
}

// A blank enclave name selects the entire verified roster. A nonblank
// selection must match exactly, before any live read.
type urHarnessListRequest struct {
	Network string `json:"network,omitempty"`
	Enclave string `json:"enclave,omitempty"`
	Live    bool   `json:"live,omitempty"`
}

// Only the daemon with the running member's device resolves the request.
type urHarnessListTarget interface {
	harnessList(ctx context.Context, call *sidecar.DaemonCall, request *urHarnessListRequest) (*sidecar.RemoteHarnessList, error)
}

// Register both ends of the local view.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "ls",
		usage: "  ur harness ls [--enclave=<name> | --device=<device>] [--live] [--json] [--network=<net>]",
		run:   runUrHarnessList,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessListMethods)
}

// Use the caller's selected network and verified enrollment. Reject a
// harness process even if it invokes the command through a local shell.
func (self *urDaemonNetwork) harnessList(ctx context.Context, call *sidecar.DaemonCall, request *urHarnessListRequest) (*sidecar.RemoteHarnessList, error) {
	if self.daemon == nil || urSupportUnderHarness(ctx, self.daemon, call) {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	networkId, err := self.daemon.ResolveNetwork(call.Hello, request.Network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	list, err := running.DaemonHarnessSnapshot(ctx, request.Enclave, request.Live)
	if err != nil {
		return nil, err
	}
	if urSupportUnderHarness(ctx, self.daemon, call) {
		// asking the enclaves takes a while, and the caller may have become an agent's meanwhile
		return nil, sidecar.ErrRemoteHarnessUnavailable
	}
	return list, nil
}

// Only control callers can request the terminal view.
func urHarnessListMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	view, ok := target.(urHarnessListTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urHarnessListMethod,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if call == nil || call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl {
				return nil, sidecar.ErrRemoteHarnessUnavailable
			}
			request := &urHarnessListRequest{}
			if decodeUrParams(call, request) != nil || request.Enclave != strings.TrimSpace(request.Enclave) {
				return nil, errors.New("invalid harness list request")
			}
			return view.harnessList(ctx, call, request)
		},
	}}
}

// Quote display text from other devices, including agent and model names.
// The JSON view escapes terminal controls without changing the JSON value.
func runUrHarnessList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	request := &urHarnessListRequest{Network: urOptionString(options, "--network"), Enclave: urOptionString(options, "--enclave"), Live: urOptionBool(options, "--live")}
	device, err := urHarnessDeviceSelector(options)
	if err != nil {
		return err
	}
	result := &sidecar.RemoteHarnessList{}
	if device != "" {
		dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
		client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
		cancel()
		if err != nil {
			return err
		}
		defer client.Close()
		query := &sidecar.HarnessDeviceRequest{Selector: device, Live: request.Live}
		if err := cli.deviceHarnessCall(ctx, client, request.Network, sidecar.HarnessDeviceList, query, result); err != nil {
			return err
		}
		if len(result.Harnesses) != 1 || result.Harnesses[0] == nil || result.Harnesses[0].Kind != "device" ||
			(result.Harnesses[0].Id != "device:"+device && result.Harnesses[0].Name != device) {
			return sidecar.ErrRemoteHarnessUnavailable
		}
	} else if request.Enclave == "" && !request.Live {
		roster := &sidecar.HarnessRemoteParams{Network: request.Network, Operation: sidecar.HarnessDeviceRoster}
		if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodDeviceRead, roster, false, result); err != nil {
			return urHarnessLinkError(err)
		}
	} else if err := cli.callDaemon(ctx, urHarnessListMethod, request, false, result); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(data), '\n'))
		return err
	}
	if len(result.Harnesses) == 0 {
		cli.printf("No remote harnesses.\n")
	}
	if words := urHarnessLinkReason(result.DevicesDeniedBy); words != "" {
		cli.printf("Your other devices can't be opened from here: %s.\n", words)
	}
	for _, row := range result.Harnesses {
		label := "local view"
		if row.Live {
			label = "live"
		}
		sessions := sidecar.HarnessManageSessions(row.Agents)
		if 0 < len(sessions) {
			label += "  " + urAclCountText(len(sessions), "session")
		}
		cli.printf("%q  %q  state %q  reach %q  %s\n", row.Id, row.Name, row.State, row.Reach, label)
		for _, session := range sessions {
			cli.printf("  %q  model %q  status %q  %s  run %s\n", session.Name, session.Model, session.Status, urAclCountText(session.AgentCount, "agent"), session.Run)
		}
	}
	for _, missing := range result.NotBuilt {
		cli.printf("Unavailable here  %q\n", missing)
	}
	return nil
}
