// ur git (DESIGN-COMPUTE §13.8, §13.6; GIT-M13-07): the bundled git's porcelain for people, on a host with no system git,
// an image being built or a locked-down machine. On desktops with a system git, ur mount and the local tier stay the
// normal path (DESIGN §11.11).
//
//	ur git [--network=<net>] <git argument>...
//
// The arguments are git's, passed on as given, docopt's parse left out (a raw command), so git's flags reach git: ur git
// sends them with its absolute working directory to the daemon's git.run (the root's git_daemon.go), which answers
// git's text and exit status; ur git prints them and exits with that status. --network, first if given, names the
// network a command no remote names takes (a commit with no remote, the unsupported counts); a worktree's remote names
// its own. The daemon runs the command under its request bound, so a long clone can pass it (incomplete).

package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "git",
		usage:   "  ur git [--network=<net>] [-C <dir>] <git-argument>...",
		summary: "the bundled git on EVS, for a host with no system git",
		raw:     runUrGit,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urGitMethods)
}

// The git methods over target, where it hosts Sidecars: a remote's <net> resolved by the daemon's own rule, §5.8's for
// a command no remote names.
func urGitMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok || network.daemon == nil {
		return nil
	}
	daemon := network.daemon
	backends := &sidecar.DaemonGitBackends{
		Instance: network.instance,
		Network: func(call *sidecar.DaemonCall, name string) (sidecar.DaemonGitNetwork, error) {
			networkId, err := daemon.ResolveNetwork(call.Hello, name)
			if err != nil {
				return nil, err
			}
			hosted, ok := daemon.SidecarForNetwork(networkId)
			if !ok || hosted == nil {
				return nil, fmt.Errorf("network %s is not hosted by this daemon", networkId)
			}
			return hosted, nil
		},
	}
	// ur rg over a sparse clone fetches as ur git does
	return append(sidecar.DaemonGitMethods(backends), sidecar.DaemonRgSparseMethod(backends))
}

// ur git: see the file header. Answers git's exit status.
func runUrGit(ctx context.Context, cli *urCli, args []string) int {
	return runUrGitFront(ctx, cli, "ur git", args, false)
}

// Runs args as git's, or ur jj's, through git.run. named is the command a refusal names.
func runUrGitFront(ctx context.Context, cli *urCli, named string, args []string, jj bool) int {
	network := ""
	if 0 < len(args) {
		if value, found := strings.CutPrefix(args[0], "--network="); found {
			network, args = value, args[1:]
		} else if args[0] == "--network" && 1 < len(args) {
			network, args = args[1], args[2:]
		}
	}
	if len(args) == 0 {
		fmt.Fprintf(cli.stderr, "%s needs one of its commands, such as status, commit or log\n\n%s -h lists them\n", named, named)
		return urExitUsage
	}
	dir, err := cli.cwd()
	if err != nil {
		fmt.Fprintf(cli.stderr, "%s: the working directory does not read: %s\n", named, err)
		return urExitFailed
	}
	reply := &sidecar.DaemonGitRunResult{}
	params := &sidecar.DaemonGitRunParams{Args: append([]string{}, args...), Jj: jj, Dir: dir, Network: network}
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodGitRun, params, false, reply); err != nil {
		fmt.Fprintf(cli.stderr, "%s: %s\n", named, urTerminalText(urPlainReason(sidecar.RedactCredentials(urErrorText(err)))))
		return urExitFailed
	}
	io.WriteString(cli.stdout, reply.Stdout)
	io.WriteString(cli.stderr, reply.Stderr)
	if near := urNearGitCommand(args, jj); near != "" && reply.ExitCode != urExitOk {
		fmt.Fprintf(cli.stderr, "hint: did you mean %s?\n", near)
	}
	return reply.ExitCode
}

// The command that args' first word that is none is a slip of, as ur git push for psuh. "" for none.
func urNearGitCommand(args []string, jj bool) string {
	name := "git"
	if jj {
		name = "jj"
	}
	command, rest := urHelpCommand(name).Match(append([]string{name}, args...))
	if len(rest) == 0 || len(command.Commands) == 0 {
		return ""
	}
	return command.Nearest(rest[0])
}
