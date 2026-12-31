// ur gateway run <harness> [--agent=<label>] [--port=<port>] [--network=<net>] -- <command>... (DESIGN-COMPUTE §8.8,
// Q-GW-6's answer (b); D-GW-3, IC-11; GW-M12-08): runs a harness that takes its key from a file or its environment,
// with no credential command to renew it, under the root's runner (gateway_run.go), so no token outlives its hour and
// no credential reaches a file.
//
//	grant    the harness's grant for its agent label on the network, made at the agent's default budget where none
//	         stands, as ur install --gateway makes one
//	runner   a loopback port of the runner's own, --port or a free one, with §8.7's checks, serving only the process it
//	         starts and that process's children, which the OS names for each connection (gateway_run_peer_*.go)
//	child    <command> started directly, never through a shell, its environment this one's with the runner's base URL
//	         and session key set in place of any it held (GatewayRunEnvironment), and its stdin, stdout and stderr the
//	         command's own; ur exits with its exit code once it ends
//	token    each hour-long token asked for the child by gateway.run_token, after the listener proved it is the
//	         daemon's on every loopback address of the gateway's port, as ur gateway token proves it; the daemon checks
//	         the harness is this process's child and binds the token to it
//
// An interrupt reaches the harness from its terminal as it reaches ur; ur waits for the harness, and once its own
// context ends it waits GatewaySettings.RunnerStopWait and then kills it.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrGatewaySubcommand(&urGatewaySubcommand{
		words: []string{"run"},
		usage: "  ur gateway run <harness> [--agent=<label>] [--port=<port>] [--network=<net>] -- <command>...",
		run:   runUrGatewayRun,
	})
}

// Starts the harness: its command, its environment, and the command's own stdin, stdout and stderr. A test replaces
// it.
var urGatewayRunStart = func(cli *urCli, command []string, environment []string) (*exec.Cmd, error) {
	child := exec.Command(command[0], command[1:]...)
	child.Env = environment
	child.Stdin, child.Stdout, child.Stderr = urOwnInput(cli.stdin), urOwnOutput(cli.stdout), urOwnOutput(cli.stderr)
	if err := child.Start(); err != nil {
		return nil, err
	}
	return child, nil
}

// The far end of a runner's connection, the OS's (gateway_run_peer_*.go). A test replaces it.
var urGatewayRunPeerOf = urGatewayRunPeer

// The process table the child's start time is read from. A test replaces it.
var urGatewayRunProcesses = sidecar.SystemProcessTable

// The environment the harness gets: this process's, less every variable the runner sets, then the runner's.
func urGatewayRunEnvironment(base []string, runner []string) []string {
	environment := []string{}
	for _, entry := range base {
		if !sidecar.GatewayRunEnvironmentSets(entry) {
			environment = append(environment, entry)
		}
	}
	return append(environment, runner...)
}

// The runner's mint for network's grant of harness and agent: the listener proved on every loopback address of the
// gateway's port, then gateway.run_token for the child.
func urGatewayRunMint(cli *urCli, network string, harness string, agent string) func(ctx context.Context, child sidecar.ProcessIdentity) (*sidecar.GatewayRunnerToken, error) {
	return func(ctx context.Context, child sidecar.ProcessIdentity) (*sidecar.GatewayRunnerToken, error) {
		key := &sidecar.GatewayListenerKey{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayKey, struct{}{}, false, key); err != nil {
			return nil, fmt.Errorf("the daemon gave no listener key: %w", err)
		}
		addresses, err := sidecar.GatewayListenerAddressesToProve(key)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			if err := urGatewayProve(ctx, key, address); err != nil {
				return nil, err
			}
		}
		reply := &sidecar.GatewayTokenReply{}
		params := &sidecar.GatewayRunTokenParams{Harness: harness, Agent: agent, Network: network, Child: child}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayRunToken, params, false, reply); err != nil {
			return nil, err
		}
		return &sidecar.GatewayRunnerToken{Token: reply.Token, ExpiresMillis: reply.ExpiresMillis}, nil
	}
}

func runUrGatewayRun(ctx context.Context, cli *urCli, options docopt.Opts) error {
	harness := urOptionString(options, "<harness>")
	agent := urOptionString(options, "--agent")
	network := urOptionString(options, "--network")
	command, _ := options["<command>"].([]string)
	if len(command) == 0 {
		return errors.New("ur gateway run names the harness's command after --")
	}
	port := 0
	if text := urOptionString(options, "--port"); text != "" {
		parsed, err := strconv.Atoi(text)
		if err != nil || parsed < 1 || 65535 < parsed {
			return errors.New("--port is a port number, 1 to 65535")
		}
		port = parsed
	}
	settings := sidecar.DefaultGatewaySettings()
	if _, _, err := urGatewayGrant(ctx, cli, network, harness, agent, nil); err != nil {
		return err
	}
	status := &sidecar.GatewayServerStatus{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodGatewayStatus, struct{}{}, false, status); err != nil {
		return fmt.Errorf("the gateway's port: %w", err)
	}
	if !status.Serving {
		return fmt.Errorf("the gateway's port is not served: %s", sidecar.HarnessSanitizeLine(status.Reason))
	}
	runner, err := sidecar.NewGatewayRunner(&sidecar.GatewayRunnerArgs{
		Settings:    settings,
		GatewayPort: status.Port,
		Port:        port,
		Mint:        urGatewayRunMint(cli, network, harness, agent),
		Peer:        urGatewayRunPeerOf(settings),
	})
	if err != nil {
		return fmt.Errorf("the runner's port: %w", err)
	}
	defer runner.Close()
	child, err := urGatewayRunStart(cli, command, urGatewayRunEnvironment(os.Environ(), runner.Environment()))
	if err != nil {
		return fmt.Errorf("%s did not start: %w", command[0], err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- child.Wait()
	}()
	process, err := urGatewayRunProcesses().Process(child.Process.Pid)
	if err != nil {
		child.Process.Kill()
		<-exited
		return fmt.Errorf("%s started, but this system does not name it, so the runner cannot bind it: %w", command[0], err)
	}
	if err := runner.Start(process.Identity); err != nil {
		child.Process.Kill()
		<-exited
		return err
	}
	var waitErr error
	select {
	case waitErr = <-exited:
	case <-ctx.Done():
		select {
		case waitErr = <-exited:
		case <-time.After(settings.RunnerStopWait):
			child.Process.Kill()
			waitErr = <-exited
		}
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		code := exitErr.ExitCode()
		if code <= 0 {
			// ended by a signal
			code = urExitFailed
		}
		return &urExitError{code: code, err: fmt.Errorf("%s exited %s", command[0], exitErr.ProcessState.String())}
	}
	return waitErr
}
