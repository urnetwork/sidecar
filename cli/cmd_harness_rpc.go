// ur harness rpc (DESIGN-COMPUTE §7.10, §15.1, D-HARN-5; HARN-M14-02): the attach link's receiving end on this device,
// Pi's RPC on stdio, relayed to the daemon's Harness through its harness-rpc hello mode (the root's
// harness_rpc_daemon.go):
//
//	ur harness rpc --manage [--harness=<name>] [--network=<net>]
//	    the management mode: JSON lines, the first ur_hello {version, pi, mode: "manage", harness: "ur"}, then
//	    ur_list_agents {} for each open agent's name, id, model, run, parent and status; the other management commands
//	    answer that they are not available yet. --harness pig refuses it, since PiG runs one session
//	ur harness rpc [--session=<id> | --new] [--harness=<name>] [--network=<net>]
//	    one session's mode: not built yet, refused before any daemon is reached
//
// Each answer comes back on stdout one a line, made terminal-safe (sidecar.HarnessJsonTerminalSafe), the same JSON
// value. Lines the person types at the terminal are read from /dev/tty and the session is opened confirmed, so the
// daemon takes it as the person's where no harness process is among ur's ancestors; lines piped to stdin go
// unconfirmed, an unknown run's, which the management mode refuses for now. A session the daemon refuses answers its
// first line failed and ends, and ur exits failed. Over SSH, the enclave's or device's SSH server joins this exec to
// its Harness itself (§12.5), under the origin it verified; this command is the local relay alone.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur harness rpc's forms. The session form comes first: docopt-go's match of `ur harness rpc --manage` fails when the
// form that takes no --manage follows it.
const urHarnessRpcUsage = "  ur harness rpc [--session=<id> | --new] [--harness=<name>] [--network=<net>]\n" +
	"  ur harness rpc --manage [--harness=<name>] [--network=<net>]"

var (
	// Until the session mode lands.
	errUrHarnessRpcSessionNotBuilt = errors.New("the session mode of ur harness rpc is not built yet: only --manage is served")
	// §7.10: PiG runs one session.
	errUrHarnessRpcManagePig = errors.New("--manage serves the ur Harness alone: pig runs one session")
	// --harness names neither.
	errUrHarnessRpcHarness = errors.New("--harness is ur or pig")
)

// Registers ur harness rpc.
func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{name: "rpc", usage: urHarnessRpcUsage, run: runUrHarnessRpc})
}

// ur harness rpc: the management mode relayed to the daemon, the session mode refused.
func runUrHarnessRpc(ctx context.Context, cli *urCli, options docopt.Opts) error {
	manage, _ := options.Bool("--manage")
	harness, _ := options.String("--harness")
	if harness == "" {
		harness = sidecar.HarnessRpcHarnessUr
	}
	if harness != sidecar.HarnessRpcHarnessUr && harness != sidecar.HarnessRpcHarnessPig {
		return errUrHarnessRpcHarness
	}
	if !manage {
		return errUrHarnessRpcSessionNotBuilt
	}
	if harness == sidecar.HarnessRpcHarnessPig {
		return errUrHarnessRpcManagePig
	}
	network, _ := options.String("--network")
	hello := cli.hello(sidecar.DaemonModeHarnessRpc)
	hello.Network = network
	hello.RpcMode = string(sidecar.HarnessRpcModeManage)
	hello.RpcHarness = harness
	// what the person types is read from /dev/tty; anything else on stdin is relayed as it comes, unconfirmed
	var tty urTty
	if cli.stdinIsTerminal() {
		if opened, err := cli.openTty(); err == nil {
			tty = opened
			defer tty.Close()
			hello.Confirmed = true
		}
	}
	client, err := cli.connectDaemon(ctx, hello, nil)
	if err != nil {
		return err
	}
	defer client.Close()
	stream := client.Stream()
	go func() {
		if tty == nil {
			if _, err := io.Copy(stream, cli.stdin); err == nil {
				stream.CloseWrite()
			}
			return
		}
		for {
			line, err := tty.readLine()
			if err != nil {
				stream.CloseWrite()
				return
			}
			if _, err := io.WriteString(stream, line+"\n"); err != nil {
				return
			}
		}
	}()
	return cli.relayHarnessRpcAnswers(stream)
}

// Copies the session's lines to stdout, each made terminal-safe, until the daemon ends it. A failed answer to the
// handshake is the daemon's refusal of the session: ur exits failed with its reason.
func (self *urCli) relayHarnessRpcAnswers(stream io.Reader) error {
	settings := sidecar.DefaultHarnessSettings()
	scanner := bufio.NewScanner(stream)
	// the content, its CR and LF aside, may take the line bound
	scanner.Buffer(nil, settings.RpcLineByteCount+2)
	refusal := ""
	for scanner.Scan() {
		line := scanner.Bytes()
		if _, err := self.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(line), '\n')); err != nil {
			return err
		}
		if response, err := sidecar.ParseHarnessRpcResponse(line); err == nil && response.Command == sidecar.HarnessRpcHello && !response.Success {
			refusal = sidecar.HarnessSanitizeLine(response.Error)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("the harness rpc session ended: %w", err)
	}
	if refusal != "" {
		return fmt.Errorf("the daemon refused the harness rpc session: %s", refusal)
	}
	return nil
}
