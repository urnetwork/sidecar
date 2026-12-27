// git-remote-ur (§4.10, §11.11's helper and names rows; EVS1-M2-38): ur run by git as git-remote-ur, by its argv[0],
// for a remote ur://<net>/<repo>. It answers capabilities with connect and pipes git's stdio to §5.8's git hello
// {"mode":"git","repo":"<net>/<repo>","service"} on the instance's daemon, which it spawns when none answers, as ur's
// commands do (sidecar.EvsGitRemoteHelper). The instance is UR_INSTANCE's, git passing no flag of ours. The Windows zip
// carries a copy of ur.exe named git-remote-ur.exe, which commands.go's argv[0] check takes in any case.
//
// The daemon's side is the git service this file assigns: EvsClient.ServeGit on the session's network's evs client,
// which ur daemon's composition builds per network (daemon_clients.go) and answers once the network's config follower
// stands. Before that, or with urDaemonEvsClient unset, a git session gets git's ERR line saying why.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

func init() {
	urGitRemoteEntry = runGitRemoteUr
	urDaemonGitService = urServeGit
}

// A hosted Sidecar's evs client: the daemon's composition's (daemon_clients.go), once the network's config follower
// stands. Nil, as a test may set it: git sessions are refused with git's ERR line, and ur mount and the ur evs commands
// refuse, saying so.
var urDaemonEvsClient func(running *sidecar.Sidecar) (*sidecar.EvsClient, error)

// What the evs commands answer while the daemon builds no evs client.
var errUrNoEvsClient = errors.New("this daemon builds no evs client for its network yet, so it serves no repo")

// A daemon session's stream, closed with its client.
type urDaemonStream struct {
	io.ReadWriter
	client *sidecar.DaemonClient
}

// Ends the session.
func (self *urDaemonStream) Close() error {
	return self.client.Close()
}

// Git can finish sending while the daemon still owes it the result.
func (self *urDaemonStream) CloseWrite() error {
	return self.client.Stream().CloseWrite()
}

// The git service the daemon's git mode hands each session to.
func urServeGit(ctx context.Context, session *sidecar.DaemonGitSession) error {
	if urDaemonEvsClient == nil {
		return urRefuseGit(session.Stream, "ur: "+errUrNoEvsClient.Error())
	}
	// a store this device is changing over to answers in a moment
	if err := session.Sidecar.AwaitStoreClients(ctx); err != nil {
		return urRefuseGit(session.Stream, "ur: "+err.Error())
	}
	client, err := urDaemonEvsClient(session.Sidecar)
	if errors.Is(err, errUrEvsNotFollowing) {
		if err := awaitUrStanding(ctx, session.Sidecar, defaultUrMountSettings().StandTimeout); err != nil {
			return err
		}
		client, err = urDaemonEvsClient(session.Sidecar)
	}
	if err != nil {
		return urRefuseGit(session.Stream, "ur: "+err.Error())
	}
	return client.ServeGit(ctx, session)
}

// Writes git's ERR pkt-line with message.
func urRefuseGit(stream io.Writer, message string) error {
	line, err := sidecar.EvsPktLine{Kind: sidecar.EvsPktLineData, Payload: []byte("ERR " + message + "\n")}.Encode()
	if err == nil {
		stream.Write(line)
	}
	return sidecar.ErrDaemonGitRefused
}

// git-remote-ur <remote> <url>: see the file header.
func runGitRemoteUr(ctx context.Context, cli *urCli, args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(cli.stderr, "git-remote-ur: git runs this as git-remote-ur <remote> <url>")
		return urExitUsage
	}
	instance, err := sidecar.SidecarInstanceName(cli.getenv("UR_INSTANCE"))
	if err != nil {
		fmt.Fprintf(cli.stderr, "git-remote-ur: %s\n", urTerminalText(err.Error()))
		return urExitUsage
	}
	cli.instance = instance
	// the clone's git-lfs agent, written from GIT_DIR during the fetch so the first checkout's smudge finds it
	// (§11.11's agent row); a clone it cannot configure still fetches, and the tip check refuses what never arrived
	if err := urConfigureRemoteLfs(ctx, cli, args[1]); err != nil {
		fmt.Fprintf(cli.stderr, "git-remote-ur: git-lfs's agent is not configured: %s\n", urTerminalText(err.Error()))
	}
	// the committer its first push needs; a clone without it still fetches, and the push's refusal prints both settings
	if err := urConfigureRemoteCommitter(ctx, cli, args[0], args[1]); err != nil {
		fmt.Fprintf(cli.stderr, "git-remote-ur: the clone's committer is not configured: %s\n", err)
	}
	if gitDir := cli.getenv("GIT_DIR"); gitDir != "" {
		// a clone that borrows the daemon's store and was moved; the next fetch tries again
		if err := sidecar.FollowLentClone(ctx, gitDir); err != nil {
			fmt.Fprintf(cli.stderr, "git-remote-ur: the daemon's store doesn't know this clone's new folder: %s\n", err)
		}
	}
	return sidecar.EvsGitRemoteHelper(ctx, &sidecar.EvsGitRemoteHelperArgs{
		Url: args[1],
		Dial: func(ctx context.Context, repo string, service string) (io.ReadWriteCloser, error) {
			hello := cli.hello(sidecar.DaemonModeGit)
			hello.Repo, hello.Service = repo, service
			client, err := cli.connectDaemon(ctx, hello, nil)
			if err != nil {
				return nil, err
			}
			return &urDaemonStream{ReadWriter: client.Stream(), client: client}, nil
		},
		Stdin:  cli.stdin,
		Stdout: cli.stdout,
		Stderr: cli.stderr,
	})
}

// Writes the git-lfs agent's keys into the config of the clone git runs this helper for, GIT_DIR's, naming this ur
// and the url's repo. Nothing without GIT_DIR, which git sets for a remote helper.
func urConfigureRemoteLfs(ctx context.Context, cli *urCli, url string) error {
	gitDir := cli.getenv("GIT_DIR")
	if gitDir == "" {
		return nil
	}
	repo, err := sidecar.EvsGitRemoteRepo(url)
	if err != nil {
		return err
	}
	gitDir, err = filepath.Abs(gitDir)
	if err != nil {
		return err
	}
	urPath, err := urLfsAgentPath()
	if err != nil {
		return err
	}
	runner, err := urRemoteGit(ctx)
	if err != nil {
		return err
	}
	return sidecar.EvsLfsConfigureClone(ctx, runner, gitDir, urPath, sidecar.EvsLfsAgentArgsFor(repo))
}

// The ur that a clone's config names as its git-lfs agent, by a path that stays as releases change.
func urLfsAgentPath() (string, error) {
	path, err := urCommandExecutable()
	if err != nil {
		return "", err
	}
	return urStableCommandPath(path)
}

// The git of the PATH, run with no config of the person's.
func urRemoteGit(ctx context.Context) (*sidecar.EvsGitRunner, error) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return nil, err
	}
	if gitPath, err = filepath.Abs(gitPath); err != nil {
		return nil, err
	}
	return sidecar.NewEvsGitRunner(ctx, gitPath, os.TempDir(), sidecar.DefaultEvsSettings(), nil)
}

// Writes committer.name and committer.email into the config of the clone git runs this helper for, so its first push
// passes the committer rule (§11.11's "set by" row): the label and client id the daemon gives for the url's network.
// A clone is a repository with no ref yet whose one remote is this one. Any other keeps its config, as a clone keeps
// what it sets itself, and the person's own config is neither read nor written.
func urConfigureRemoteCommitter(ctx context.Context, cli *urCli, remote string, url string) error {
	gitDir := cli.getenv("GIT_DIR")
	if gitDir == "" {
		return nil
	}
	repo, err := sidecar.EvsGitRemoteRepo(url)
	if err != nil {
		return err
	}
	if gitDir, err = filepath.Abs(gitDir); err != nil {
		return err
	}
	configFile := filepath.Join(gitDir, "config")
	if _, err := os.Stat(configFile); errors.Is(err, os.ErrNotExist) {
		// a linked worktree's own directory
		return nil
	} else if err != nil {
		return err
	}
	git, err := urRemoteGit(ctx)
	if err != nil {
		return err
	}
	config, err := git.Run(ctx, "", "config", "--file", configFile, "--null", "--name-only", "--list")
	if err != nil {
		return err
	}
	held, remotes := map[string]bool{}, map[string]bool{}
	for name := range strings.SplitSeq(string(config), "\x00") {
		held[name] = true
		if of, found := strings.CutPrefix(name, "remote."); found {
			if of, found = strings.CutSuffix(of, ".url"); found {
				remotes[of] = true
			}
		}
	}
	if held["committer.name"] && held["committer.email"] || len(remotes) != 1 || !remotes[remote] {
		return nil
	}
	refs, err := git.RunWith(ctx, &sidecar.EvsGitRunArgs{Args: []string{"for-each-ref", "--count=1"}, Env: []string{"GIT_DIR=" + gitDir}})
	if err != nil || 0 < len(refs) {
		return err
	}
	network, name, _ := strings.Cut(repo, "/")
	params := &urJjIdentityParams{Network: network}
	if id, found := strings.CutPrefix(name, "id:"); found {
		params.RepoId = id
	}
	identity := &urJjIdentityReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodJjIdentity, params, false, identity); err != nil {
		return err
	}
	for _, setting := range [][]string{{"committer.name", identity.Agent}, {"committer.email", sidecar.SidecarCommitterEmail(identity.ClientId)}} {
		if held[setting[0]] {
			continue
		}
		if _, err := git.Run(ctx, "", "config", "--file", configFile, setting[0], setting[1]); err != nil {
			return err
		}
	}
	return nil
}

// The command binary beside the packaged Git helper. Invoking the helper for a ur subcommand
// would enter the remote-helper protocol again. The install directory supplies both names.
func urCommandExecutable() (string, error) {
	path, err := urRunningExecutable()
	if err != nil {
		return "", err
	}
	switch strings.ToLower(filepath.Base(path)) {
	case urGitRemoteName + ".exe":
		return filepath.Join(filepath.Dir(path), "ur.exe"), nil
	case urGitRemoteName:
		return filepath.Join(filepath.Dir(path), "ur"), nil
	default:
		return path, nil
	}
}

// The auto-spawn command, with its platform's detach flags added by the caller.
func urDaemonCommand(args []string) (*exec.Cmd, error) {
	path, err := urCommandExecutable()
	if err != nil {
		return nil, err
	}
	return exec.Command(path, append([]string{"daemon"}, args...)...), nil
}

// Starts `ur daemon args...` of this ur, detached.
func spawnDetachedDaemon(args []string) error {
	command, err := urDaemonCommand(args)
	if err != nil {
		return err
	}
	return spawnDetached(command)
}
