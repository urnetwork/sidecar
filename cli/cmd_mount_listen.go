// Which mounts git's http and ssh serve, and where the two listen (§11.11's Binding; owner decisions 84, 130).
//
//	whose    a directory that the person mounted at their own terminal. An agent's ur mount add, which nobody confirms,
//	         mounts the repo for git on this computer and opens no port, now or after a restart; the person's own ur mount
//	         add of the same directory serves it from then on
//	where    every interface, so other devices on this computer's networks reach it: over https with the repo's secret, over
//	         ssh with a device's registered key. ur says so with every mount that is served, and how to narrow it
//	listen   ur mount listen shows it, ur mount listen <ip>... narrows it to those addresses at once, and --all takes it
//	         back. Each change is the person's yes on the terminal, and refused to an agent. It is kept beside the daemon's
//	         state, so that a daemon that ur or an app starts has it too; a daemon started with --listen keeps its own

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

const (
	urMethodMountListen    = "evs.mount.listen"
	urMethodMountListenSet = "evs.mount.listen.set"
)

// The file in <state> that holds the person's addresses; none for every interface.
const urGitListenFileName = "git-listen.json"

type urGitListen struct {
	Addresses []string `json:"addresses"`
}

// evs.mount.listen.set's params, and both methods' reply.
type urMountListenReply struct {
	// Empty for every interface.
	Addresses []string `json:"addresses,omitempty"`
	// The daemon was started with --listen, which has them.
	Fixed bool `json:"fixed,omitempty"`
}

// Whether the call is the person's own: no agent's program made it or stands above what did, and it says that it is no
// agent's.
func urMountIsPersons(ctx context.Context, call *sidecar.DaemonCall) bool {
	return call.Hello != nil && call.Hello.Mode == sidecar.DaemonModeControl && call.Hello.Agent == "" && !call.UnderHarness(ctx)
}

// Opens git's listeners for a mount of the person's and says where they serve it; for an agent's mount, and for an agent
// that asks about a person's, it opens nothing. unserved: only an agent mounted it.
func urMountServed(
	ctx context.Context, call *sidecar.DaemonCall, target any, network string, mounts *sidecar.EvsMounts, mount *sidecar.EvsLocalRepo,
) (http *urMountHttpReply, ssh *urMountSshReply, unserved bool) {
	switch {
	case !mount.Served():
		return nil, nil, true
	case !urMountIsPersons(ctx, call):
		return nil, nil, false
	}
	return urMountHttp(ctx, target, network, mounts, mount), urMountSsh(target, network, mounts, mount), false
}

// Prints where git's two listeners serve the mount for dir, and who reaches them.
func printUrMountServed(cli *urCli, dir string, repoId string, http *urMountHttpReply, ssh *urMountSshReply, unserved bool) {
	if unserved {
		cli.printf("  over http and ssh it isn't served, since an agent mounted it. To serve it there, run this yourself: ur mount add --repo=%s %s\n", repoId, dir)
		return
	}
	http.print(cli)
	ssh.print(cli)
	if http != nil && http.LanExposed || ssh != nil && ssh.LanExposed {
		cli.printf("  Other devices on this computer's networks can reach these ports. They get in only with the repo's secret or with a\n" +
			"  registered SSH key. To keep both ports on this computer: ur mount listen 127.0.0.1\n")
	}
}

// Where the person's addresses are read from. No file is every interface. One that can't be read, or that says what no
// address is, keeps both listeners on loopback.
func readUrGitListen(stateDirectory string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(stateDirectory, urGitListenFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	held := &urGitListen{}
	if err == nil {
		err = json.Unmarshal(data, held)
	}
	addresses := []string{}
	if err == nil {
		addresses, err = sidecar.CheckGitListen(held.Addresses)
	}
	if err == nil && len(addresses) == 0 {
		err = errors.New("the file names no address")
	}
	if err != nil {
		return []string{"127.0.0.1"}, err
	}
	return addresses, nil
}

func writeUrGitListen(stateDirectory string, addresses []string) error {
	name := filepath.Join(stateDirectory, urGitListenFileName)
	if len(addresses) == 0 {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(&urGitListen{Addresses: addresses})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(stateDirectory, urGitListenFileName+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), name)
}

// Gives daemon the person's addresses before git's listeners open.
func loadUrGitListen(daemon *sidecar.Daemon, stateDirectory string) error {
	if stateDirectory == "" {
		return nil
	}
	addresses, err := readUrGitListen(stateDirectory)
	if setErr := daemon.SetGitListen(addresses); setErr != nil && !errors.Is(setErr, sidecar.ErrDaemonGitListenFixed) {
		return errors.Join(err, setErr)
	}
	return err
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMountListenMethods)
}

func urMountListenMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	daemons, ok := target.(urDevicesTarget)
	if !ok || daemons.devicesDaemon() == nil {
		return nil
	}
	daemon := daemons.devicesDaemon()
	state := func() *urMountListenReply {
		addresses, fixed := daemon.GitListen()
		return &urMountListenReply{Addresses: addresses, Fixed: fixed}
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodMountListen,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return state(), nil
			},
		},
		{
			Name: urMethodMountListenSet,
			// it says which computers reach the person's repos, so only their yes changes it
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMountListenReply{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				addresses, err := sidecar.CheckGitListen(params.Addresses)
				if err != nil {
					return nil, err
				}
				if _, fixed := daemon.GitListen(); fixed {
					return nil, sidecar.ErrDaemonGitListenFixed
				}
				// kept first: what can't be kept isn't changed either
				if err := writeUrGitListen(daemon.StateDirectory(), addresses); err != nil {
					return nil, err
				}
				if err := daemon.SetGitListen(addresses); err != nil {
					return nil, err
				}
				return state(), nil
			},
		},
	}
}

func (self *urMountListenReply) words() string {
	if len(self.Addresses) == 0 {
		return "every address of this computer, so other devices on its networks can reach them"
	}
	return strings.Join(self.Addresses, ", ")
}

// ur mount listen [--all | <ip>...].
func runUrMountListen(ctx context.Context, cli *urCli, options docopt.Opts) error {
	named, _ := options["<ip>"].([]string)
	addresses, err := sidecar.CheckGitListen(named)
	if err != nil {
		return err
	}
	reply := &urMountListenReply{}
	if len(addresses) == 0 && !urOptionBool(options, "--all") {
		if err := cli.callDaemon(ctx, urMethodMountListen, nil, false, reply); err != nil {
			return err
		}
		cli.printf("git's http and ssh for the repos that you mounted listen on %s\n", reply.words())
		if reply.Fixed {
			cli.printf("  the daemon was started with --listen, which says so\n")
		}
		return nil
	}
	asked := &urMountListenReply{Addresses: addresses}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Have git's http and ssh listen on %s?", asked.words()))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodMountListenSet, asked, true, reply); err != nil {
		return err
	}
	cli.printf("git's http and ssh listen on %s\n", reply.words())
	return nil
}
