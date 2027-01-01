//go:build darwin

// The installer's signature check uses only the system verifier and
// its C locale. A broken verifier cannot qualify a local build.

package cli

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
)

// What codesign holds a program of ours to, by its identifier.
func urTunHelperRequirement(identifier string) string {
	return `=identifier "` + identifier + `" and anchor apple generic and certificate leaf[subject.OU] = "6BGU69Q742"`
}

// Only positive evidence of a local build permits the broader caller policy.
var errUrTunHelperLocalBuild = errors.New("local build of ur")

// Give the initial check, the diagnostic and the ad-hoc recheck the
// same environment. No search path is needed for an absolute tool path.
func verifyUrTunHelper(ctx context.Context, tool string, args []string) error {
	command := func(arguments ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, tool, arguments...)
		cmd.Env = []string{"LC_ALL=C"}
		return cmd
	}
	err := command(args...).Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || len(args) < 2 || args[len(args)-2] != urTunHelperRequirement("network.ur.cli") {
		return err
	}
	path := args[len(args)-1]
	output, displayErr := command("--display", "--verbose=2", path).CombinedOutput()
	if displayErr == nil && slices.Contains(strings.Split(string(output), "\n"), "Signature=adhoc") {
		if err := command("--verify", "--strict", path).Run(); err != nil {
			return err
		}
		return errUrTunHelperLocalBuild
	}
	if errors.As(displayErr, &exit) && exit.ExitCode() == 1 && strings.TrimSpace(string(output)) == path+": code object is not signed at all" {
		return errUrTunHelperLocalBuild
	}
	return err
}
