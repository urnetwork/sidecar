// ur claude [<claude argument>...] (DESIGN-COMPUTE §8.8; GW-M13-02): Claude Code through the local gateway, beside the
// person's own Anthropic setup, which a plain claude keeps. It runs `claude --settings ~/.claude/ur-settings.json` with
// the person's arguments as given (a raw command, docopt's parse left out, so Claude Code's own flags reach it), the
// settings file being the overlay `ur install claude --gateway` wrote and sealed (mcp's harness_install_gateway_claude.go).
//
//	settings  the overlay must be this instance's sealed install's bytes, written by this ur
//	          (mcp.InspectClaudeGatewayOverlay): missing, edited or another install's, ur claude starts nothing and
//	          names ur install claude --gateway, so no launch takes a base URL or credential helper the seal does not hold
//	binary    claude, found on PATH by name (owner decision 818 names each harness by its executable), started directly,
//	          never through a shell, with this process's stdin, stdout and stderr; ur exits with its exit code once it
//	          ends, a signal's end as 1
//	env       this process's environment, read through ur's one seam for it (urEnviron), reading no variable by name,
//	          without mcp.ClaudeGatewayLaunchEnvironmentNames: what the overlay's env sets, and the credential, provider
//	          and model switches that would take Claude Code's calls past the overlay's apiKeyHelper and base URL
//	binding   nothing more here: Claude Code runs the overlay's apiKeyHelper, `ur gateway token --harness claude`, whose
//	          process ancestry binds each hour's token to this claude, and its session header binds each call to the
//	          run its hooks report (§8.9)
//
// An interrupt reaches Claude Code from its terminal as it reaches ur; ur waits for it, and once its own context ends
// it waits GatewaySettings.RunnerStopWait and then kills it, as ur gateway run does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Registers ur claude.
func init() {
	registerUrCommand(&urCommand{
		name:    "claude",
		usage:   "  ur claude [<claude-argument>...]",
		summary: "run Claude Code through the local gateway, with the settings ur install claude --gateway wrote",
		raw:     runUrClaude,
	})
}

// The executable ur claude starts, by the name owner decision 818 gives Claude Code.
const urClaudeExecutable = "claude"

// Starts Claude Code at path with args, environment, and the command's own stdin, stdout and stderr. A test replaces
// it.
var urClaudeStart = func(cli *urCli, path string, args []string, environment []string) (*exec.Cmd, error) {
	child := exec.Command(path, args...)
	child.Env = environment
	child.Stdin, child.Stdout, child.Stderr = urOwnInput(cli.stdin), urOwnOutput(cli.stdout), urOwnOutput(cli.stderr)
	if err := child.Start(); err != nil {
		return nil, err
	}
	return child, nil
}

// ur claude: see the file header. Answers Claude Code's exit status.
func runUrClaude(ctx context.Context, cli *urCli, args []string) int {
	return cli.commandExit("claude", urClaude(ctx, cli, args))
}

// Checks the overlay, starts claude with it and waits for claude to end.
func urClaude(ctx context.Context, cli *urCli, args []string) error {
	urPath, err := urHarnessExecutable()
	if err != nil {
		return fmt.Errorf("ur's own path: %w", err)
	}
	home, err := urHarnessHome()
	if err != nil {
		return fmt.Errorf("the home directory: %w", err)
	}
	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}
	if err := mcp.InspectClaudeGatewayOverlay(home, urPath, stateDirectory, cli.instance, cli.ingest); err != nil {
		return fmt.Errorf("the gateway's Claude Code settings are not as ur install claude --gateway sealed them for this instance, so nothing was started: run ur --instance=%s install claude --gateway (%w)",
			cli.instance, err)
	}
	path, err := exec.LookPath(urClaudeExecutable)
	if err != nil {
		return fmt.Errorf("Claude Code's %s is not on PATH: %w", urClaudeExecutable, err)
	}
	argv := append([]string{"--settings", mcp.ClaudeGatewaySettingsPath(home)}, args...)
	child, err := urClaudeStart(cli, path, argv, urClaudeEnvironment(urEnviron()))
	if err != nil {
		return fmt.Errorf("%s did not start: %w", urClaudeExecutable, err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- child.Wait()
	}()
	var waitErr error
	select {
	case waitErr = <-exited:
	case <-ctx.Done():
		select {
		case waitErr = <-exited:
		case <-time.After(sidecar.DefaultGatewaySettings().RunnerStopWait):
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
		return &urExitError{code: code, err: fmt.Errorf("%s exited %s", urClaudeExecutable, exitErr.ProcessState.String())}
	}
	return waitErr
}

// base without the variables a launch through the overlay does not inherit (see the file header's env row).
func urClaudeEnvironment(base []string) []string {
	dropped := mcp.ClaudeGatewayLaunchEnvironmentNames()
	environment := []string{}
	for _, entry := range base {
		name, _, _ := strings.Cut(entry, "=")
		// Windows names its variables without regard to case
		if !slices.ContainsFunc(dropped, func(drop string) bool {
			return drop == name || runtime.GOOS == "windows" && strings.EqualFold(drop, name)
		}) {
			environment = append(environment, entry)
		}
	}
	// what Claude Code starts is an agent's
	return append(environment, sidecar.AgentMarkEnvironment)
}
