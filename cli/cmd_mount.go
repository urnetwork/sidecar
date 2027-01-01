// ur mount (§11.11, owner decision 24; EVS1-M2-38) and git's credential helper for a mount's http front
// (plan-EVS1-git-http-credential):
//
//	ur mount add <dir> [--repo=<repo_id>] [--agent=<label>] [--private] [--jj] [--network=<network>]
//	                                                        mounts the repo for stock git, the daemon serving it from a
//	                                                        plain bare repository, its committer set in <dir>'s clone;
//	                                                        without --repo the repo <dir> is mounted for already, or a
//	                                                        new one named as <dir> is, after the person's yes on
//	                                                        /dev/tty, --private keeping it out of a team's directory
//	  --jj                                                  makes that clone too, a new one at <dir> with jj beside git
//	                                                        in it (DESIGN-THIRD-PASS.md 52.3), as ur jj setup sets one
//	                                                        up. It borrows the mount's store (52.2)
//	ur mount share <dir> <member_id> [--write] [--network=<network>]
//	                                                        after the person's yes, files a RepoGrant for reading, or
//	                                                        with --write for writing too, or an EvsShare for an
//	                                                        owner-bound kind
//	ur mount listen [--all | <ip>...]                       shows where git's http and ssh listen, and narrows it to
//	                                                        addresses at once, after the person's yes (cmd_mount_listen.go)
//	ur git-credential <operation>                           git's credential helper: Basic's user and the mount's
//	                                                        secret for a host the daemon serves, over its peer-checked
//	                                                        socket, never a url or an environment variable
//
// A mount's work is the daemon's, through its control methods over the network's evs client, which ur daemon's
// composition builds once a host makes one per network (CORE's): until then the methods refuse, saying so. A new repo is
// a confirmed call of its own, before the mount: a mount that then fails is run again with the --repo it prints. The
// add and the share open git's http listener (Daemon.GitHttp) for a mount of the person's own, never for an agent's
// (cmd_mount_listen.go), and print where it serves the repo, plaintext on this computer alone, with the pin of the certificate another one meets. A listener that cannot open is said and the mount
// stands: git reaches it as ur:// either way. They open git's ssh listener too (Daemon.GitSsh), for the network's
// devices whose registered SSH key may use the repo, and print its address and host key once it serves; until a device
// has such a key the port stays closed, and they say so.
//
// git-credential gives a mount's secret for a host that the daemon's own listener answers and for no other, since
// whatever holds another port may be anybody's. For a mount asked of such a port it says what works, which is the repo's
// ur:// address, and for reading the bare repository's own path. A push to that path is refused by its hooks, since the
// daemon opened no session for it.

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur mount and ur git-credential call.
const (
	urMethodMountAdd      = "evs.mount.add"
	urMethodMountFind     = "evs.mount.find"
	urMethodMountCreate   = "evs.mount.create"
	urMethodMountShare    = "evs.mount.share"
	urMethodGitCredential = "evs.git.credential"
)

func init() {
	registerUrCommand(&urCommand{
		name: "mount",
		usage: strings.Join([]string{
			"  ur mount add <dir> [--repo=<repo_id>] [--agent=<label>] [--private] [--jj] [--network=<network>]",
			"  ur mount share <dir> <member_id> [--write] [--network=<network>]",
			"  ur mount listen [--all | <ip>...]",
		}, "\n"),
		summary: "serve a repo to stock git from a local bare repository, which the daemon keeps in sync with evs",
		run:     runUrMount,
	})
	registerUrCommand(&urCommand{
		name:    "git-credential",
		usage:   "  ur git-credential <operation>",
		summary: "git's credential helper for a mount's http front, which ur mount add configures",
		run:     runUrGitCredential,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMountMethods)
}

// What the evs methods act on: the evs client of the network a call names, "" for the only one hosted.
type urEvsTarget interface {
	evsClientOf(network string) (*sidecar.EvsClient, error)
}

// How long ur mount add's first call, and git in a mounted directory, wait for the network's log to stand on this
// device: 20 s, as ur login waits (urLoginAdmissionSettings), since a device's first log lands some seconds after its
// sign-in, and a push may itself have started the daemon (§5.9), which reads its log again first.
type urMountSettings struct {
	StandTimeout time.Duration
}

func defaultUrMountSettings() *urMountSettings {
	return &urMountSettings{StandTimeout: 20 * time.Second}
}

// A target whose network's log a mount call waits for.
type urStandingTarget interface {
	awaitStanding(ctx context.Context, network string, timeout time.Duration) error
}

// Waits until the follower of the network a call names stands or refuses, timeout at most. What it waits for, or why it
// will not stand, is evsClientOf's to say. An error where the caller left meanwhile: the call then does nothing more.
func (self *urDaemonNetwork) awaitStanding(ctx context.Context, network string, timeout time.Duration) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil
	}
	return awaitUrStanding(ctx, running, timeout)
}

func awaitUrStanding(ctx context.Context, running *sidecar.Sidecar, timeout time.Duration) error {
	settings := sidecar.DefaultDaemonLogWaitSettings()
	settings.Timeout = timeout
	return running.AwaitLogStanding(ctx, settings)
}

// methods, each of whose answers that this device has not read the network's log says why too: a full disk, no network, a
// log it refuses. An agent's tools say no more than that it is unread (mcp's tools_record.go).
func urSayWhyUnread(target urDaemonTarget, methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return methods
	}
	for _, method := range methods {
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			result, err := handler(ctx, call)
			if !errors.Is(err, sidecar.ErrRecordLogUnread) {
				return result, err
			}
			running := call.Sidecar
			if running == nil {
				params := &urNetworkParams{}
				// the one param of the call that matters here, "" where it has none
				json.Unmarshal(call.Params, params)
				running, _ = network.namedSidecar(params.Network)
			}
			if running == nil {
				return nil, err
			}
			follower := running.ConfigFollower()
			if follower == nil {
				return nil, err
			}
			if reason := follower.UnreadReason(); reason != "" {
				return nil, fmt.Errorf("%w: %s", err, reason)
			}
			return nil, err
		}
	}
	return methods
}

// The record of the network a command names, "" for the only one hosted, for a command that names a log or reads one:
// once the network's log stands, waited for as a mount call does, since the command may itself have started the daemon
// (§5.9) and a record before that has no log to name and no entry to read. One that will not stand is the record's to say
// (ErrRecordLogUnread), and why urSayWhyUnread's.
// A caller that left while it waited is answered an error, so a confirmed act it stopped is not carried out.
func (self *urDaemonNetwork) standingRecordOf(ctx context.Context, network string) (*sidecar.Sidecar, *sidecar.SidecarRecord, error) {
	running, err := self.mailSidecar(network)
	if err != nil {
		return nil, nil, err
	}
	if err := awaitUrStanding(ctx, running, defaultUrMountSettings().StandTimeout); err != nil {
		return nil, nil, err
	}
	record, err := running.Record()
	if err != nil {
		return nil, nil, err
	}
	return running, record, nil
}

// A target whose confirmed commands file statements: the poster of the person's yes, for the network a call names.
type urStatementTarget interface {
	confirmedStatements(ctx context.Context, network string) (sidecar.EvsFileStatementFunction, error)
}

func (self *urDaemonNetwork) confirmedStatements(ctx context.Context, network string) (sidecar.EvsFileStatementFunction, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ConfirmedStatements(self.presenceCheck(ctx, running)), nil
}

// The poster of a confirmed command over target, nil where the target has none, which leaves the client's own.
func urConfirmedStatements(ctx context.Context, target any, network string) (sidecar.EvsFileStatementFunction, error) {
	if statements, ok := target.(urStatementTarget); ok {
		return statements.confirmedStatements(ctx, network)
	}
	return nil, nil
}

// The evs client of the network a command names, which the daemon's composition builds (urDaemonEvsClient).
func (self *urDaemonNetwork) evsClientOf(network string) (*sidecar.EvsClient, error) {
	if urDaemonEvsClient == nil {
		return nil, errUrNoEvsClient
	}
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	// a person's command waits for the clients of a store this device is changing over to
	if err := running.AwaitStoreClients(context.Background()); err != nil {
		return nil, err
	}
	return urDaemonEvsClient(running)
}

// A target whose daemon serves its network's mounts over git's http (Daemon.GitHttp).
type urGitHttpTarget interface {
	// Opens the listener for the mounts of the network a call names, or answers the one open.
	serveGitHttp(network string, mounts *sidecar.EvsMounts) (*sidecar.DaemonLocalListenerStatus, error)
	// The pin of the certificate it serves off loopback.
	gitHttpFingerprint() (string, error)
	// Basic's user and a mount's secret for what git asks, of whichever hosted network has the mount: git names none, and
	// the one listener serves them all. No secret for a host that is not this daemon's listener.
	gitHttpCredential(ctx context.Context, params *urGitCredentialParams) (*urGitCredentialReply, error)
}

// A target whose daemon serves its network's mounts over git's ssh (Daemon.GitSsh).
type urGitSshTarget interface {
	// Opens the listener for the mounts of the network a call names, or answers the one open.
	serveGitSsh(network string, mounts *sidecar.EvsMounts) (*sidecar.DaemonGitSshStatus, error)
}

func (self *urDaemonNetwork) serveGitSsh(network string, mounts *sidecar.EvsMounts) (*sidecar.DaemonGitSshStatus, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return self.daemon.GitSsh().Serve(running, mounts)
}

func (self *urDaemonNetwork) serveGitHttp(network string, mounts *sidecar.EvsMounts) (*sidecar.DaemonLocalListenerStatus, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return self.daemon.GitHttp().Serve(running, mounts)
}

func (self *urDaemonNetwork) gitHttpFingerprint() (string, error) {
	if self.daemon == nil {
		return "", fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	return self.daemon.GitHttp().Fingerprint()
}

func (self *urDaemonNetwork) gitHttpCredential(ctx context.Context, params *urGitCredentialParams) (*urGitCredentialReply, error) {
	networks := []string{}
	for _, hosted := range self.hosted() {
		networks = append(networks, hosted.NetworkId.String())
	}
	if len(networks) == 0 {
		// which says why there is none
		networks = append(networks, "")
	}
	var unread error
	for _, network := range networks {
		client, err := self.evsClientOf(network)
		if err != nil {
			unread = err
			continue
		}
		mounts, err := client.Mounts()
		if err != nil {
			unread = err
			continue
		}
		reply, err := urGitCredentialOf(ctx, client, mounts, params, self.gitHttpAnswers(params.Host))
		if err != nil {
			return nil, err
		}
		if reply.Username != "" || reply.Address != "" {
			return reply, nil
		}
	}
	return &urGitCredentialReply{}, unread
}

// Whether a url's host is this daemon's listener.
func (self *urDaemonNetwork) gitHttpAnswers(host string) bool {
	return self.daemon != nil && self.daemon.GitHttp().Answers(host)
}

// Where git's http serves one mount, in evs.mount.add's and evs.mount.share's replies.
type urMountHttpReply struct {
	// The mount's url on this computer, plaintext on loopback; empty while the listener is closed.
	Url string `json:"url,omitempty"`
	// Another computer reaches the same port over https, on a certificate pinned by Pin.
	LanExposed bool   `json:"lan_exposed,omitempty"`
	Pin        string `json:"pin,omitempty"`
	// Why it is not served over http, empty for a listener that opened.
	Problem string `json:"problem,omitempty"`
}

// Opens git's http for mounts and says where it serves mount, whose clone then asks ur for the credential.
func urMountHttp(ctx context.Context, target any, network string, mounts *sidecar.EvsMounts, mount *sidecar.EvsLocalRepo) *urMountHttpReply {
	front, ok := target.(urGitHttpTarget)
	if !ok {
		return nil
	}
	status, err := front.serveGitHttp(network, mounts)
	if err != nil {
		return &urMountHttpReply{Problem: err.Error()}
	}
	_, port, err := net.SplitHostPort(status.Addresses[0])
	if err != nil {
		return &urMountHttpReply{Problem: err.Error()}
	}
	base := "http://" + net.JoinHostPort("127.0.0.1", port)
	reply := &urMountHttpReply{Url: base + sidecar.EvsGitHttpPath(mount.RepoId), LanExposed: status.LanExposed}
	if status.LanExposed {
		if reply.Pin, err = front.gitHttpFingerprint(); err != nil {
			reply.Problem = err.Error()
		}
	}
	if err := mount.ConfigureCredential(ctx, base); err != nil {
		reply.Problem = err.Error()
	}
	return reply
}

// Prints where git's http serves the mount.
func (self *urMountHttpReply) print(cli *urCli) {
	if self == nil {
		return
	}
	if self.Url != "" {
		cli.printf("  over http on this computer it is %s, with ur git-credential as git's credential helper\n", self.Url)
		if self.LanExposed {
			cli.printf("  another computer reaches it over https on this one's address and the same port and path; its certificate's pin is %s\n", self.Pin)
			cli.printf("  its git needs post-quantum TLS for that, as with OpenSSL 3.5 or later; one without it, such as a Mac's, goes over ssh\n")
		}
	}
	if self.Problem != "" {
		cli.printf("  git's http is not ready: %s\n", self.Problem)
	}
}

// Where git's ssh serves one mount, in evs.mount.add's and evs.mount.share's replies.
type urMountSshReply struct {
	// The port and the path of the mount's ssh url; no port while the listener is closed.
	Port string `json:"port,omitempty"`
	Path string `json:"path,omitempty"`
	// Another computer reaches the port; else --listen keeps it on this one.
	LanExposed bool `json:"lan_exposed,omitempty"`
	// The host key's known_hosts line.
	HostKey string `json:"host_key,omitempty"`
	// No device that may read the repo has registered its SSH key, so the port is closed.
	NoKey bool `json:"no_key,omitempty"`
	// Why it is not served over ssh, empty for a listener that opened and for one that waits for a key.
	Problem string `json:"problem,omitempty"`
}

// Opens git's ssh for mounts and says where it serves mount.
func urMountSsh(target any, network string, mounts *sidecar.EvsMounts, mount *sidecar.EvsLocalRepo) *urMountSshReply {
	front, ok := target.(urGitSshTarget)
	if !ok {
		return nil
	}
	status, err := front.serveGitSsh(network, mounts)
	switch {
	case errors.Is(err, sidecar.ErrDaemonGitSshNoKey):
		return &urMountSshReply{NoKey: true}
	case err != nil:
		return &urMountSshReply{Problem: err.Error()}
	}
	_, port, err := net.SplitHostPort(status.Addresses[0])
	if err != nil {
		return &urMountSshReply{Problem: err.Error()}
	}
	return &urMountSshReply{Port: port, Path: sidecar.EvsGitHttpPath(mount.RepoId), LanExposed: status.LanExposed, HostKey: status.HostKey}
}

// Prints where git's ssh serves the mount.
func (self *urMountSshReply) print(cli *urCli) {
	switch {
	case self == nil:
	case self.Problem != "":
		cli.printf("  git's ssh is not ready: %s\n", self.Problem)
	case self.NoKey:
		cli.printf("  over ssh nothing is served yet: it opens once another device that may read the repo has registered its SSH key\n")
	default:
		host, whom := "127.0.0.1", "on this computer alone"
		if self.LanExposed {
			host, whom = "<this computer's address>", "for your network's devices whose registered SSH key may use the repo"
		}
		cli.printf("  over ssh it is ssh://ur@%s:%s%s, %s\n", host, self.Port, self.Path, whom)
		cli.printf("  its ssh host key is %s\n", self.HostKey)
	}
}

// evs.mount.share's params and reply: the directory's repo is given to a member, a device or a group by its id.
type urMountShareParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network  string `json:"network,omitempty"`
	Dir      string `json:"dir"`
	MemberId string `json:"member_id"`
	Write    bool   `json:"write,omitempty"`
	// The repo that the person was asked about, so a directory that another one has by now is refused.
	RepoId string `json:"repo_id"`
}

type urMountShareReply struct {
	RepoId string            `json:"repo_id"`
	Http   *urMountHttpReply `json:"http,omitempty"`
	Ssh    *urMountSshReply  `json:"ssh,omitempty"`
	// Only an agent mounted it, so neither listener serves it.
	Unserved bool `json:"unserved,omitempty"`
}

// evs.mount.add's params and reply.
type urMountAddParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	Dir     string `json:"dir"`
	RepoId  string `json:"repo_id"`
	Agent   string `json:"agent,omitempty"`
	// The directory is to be a jj clone, so a repo jj does not check out is refused.
	Jj bool `json:"jj,omitempty"`
}

type urMountAddReply struct {
	RepoId  string `json:"repo_id"`
	BareDir string `json:"bare_dir"`
	// The repo's ur:// address, which git clones, fetches and pushes with.
	Address string `json:"address,omitempty"`
	// Whether the clone in Dir reads its pushed history from the daemon's store, and else why it keeps its own, empty for
	// both where Dir holds no clone.
	Borrows  bool              `json:"borrows,omitempty"`
	KeepsOwn string            `json:"keeps_own,omitempty"`
	Http     *urMountHttpReply `json:"http,omitempty"`
	Ssh      *urMountSshReply  `json:"ssh,omitempty"`
	// Only an agent mounted it, so neither listener serves it.
	Unserved bool `json:"unserved,omitempty"`
	// The other repos that the directory was mounted for until now.
	Replaced []string `json:"replaced,omitempty"`
}

// evs.mount.find's and evs.mount.create's params and reply: the directory's repo, none for a directory no mount names.
type urMountRepoParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	Dir     string `json:"dir"`
	Private bool   `json:"private,omitempty"`
}

type urMountRepoReply struct {
	RepoId string `json:"repo_id,omitempty"`
	// Only an agent mounted it, and a person asks: they say yes to the repo before it is theirs.
	AgentsChoice bool `json:"agents_choice,omitempty"`
}

// The mount that dir has already, by any of the directory's names, nil for none.
func urMountOf(client *sidecar.EvsClient, dir string) (*sidecar.EvsMounts, *sidecar.EvsLocalRepo, error) {
	mounts, err := client.Mounts()
	if err != nil {
		return nil, nil, err
	}
	return mounts, mounts.MountOf(dir), nil
}

// evs.git.credential's params and reply: git's credential fields, and Basic's user and password for a mount the daemon's
// listener serves. For one asked of another port of this computer, the addresses that work in place of it.
type urGitCredentialParams struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Path     string `json:"path"`
}

type urGitCredentialReply struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Address  string `json:"address,omitempty"`
	BareDir  string `json:"bare_dir,omitempty"`
}

// The mount methods over target, when it hosts a Sidecar.
func urMountMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	evs, ok := target.(urEvsTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodMountAdd,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMountAddParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				repoId, err := sidecar.EvsGitRepoOf("id:" + params.RepoId)
				if err != nil {
					return nil, errors.New("a mount names its repo by its id")
				}
				if !filepath.IsAbs(params.Dir) {
					return nil, errors.New("a mount names its directory by an absolute path")
				}
				client, err := evs.evsClientOf(params.Network)
				if err != nil {
					return nil, err
				}
				mounts, err := client.Mounts()
				if err != nil {
					return nil, err
				}
				released := []string{}
				mount, err := mounts.Add(ctx, repoId, &sidecar.EvsMountArgs{
					Dir: params.Dir, AgentLabel: params.Agent, Person: urMountIsPersons(ctx, call),
					Released: func(repoId sidecar.Id) { released = append(released, repoId.String()) },
				})
				if err != nil {
					return nil, err
				}
				if err := mount.Sync().ReplayFollowed(ctx); err != nil {
					return nil, fmt.Errorf("the repo is mounted and its first sync did not finish: %w", err)
				}
				// a harness run is told where the repo's files are, so it is tainted as reading them would
				if err := mount.AdmitCaller(ctx); err != nil {
					return nil, err
				}
				if params.Jj {
					if err := mount.CheckJj(ctx); err != nil {
						return nil, err
					}
				}
				reply := &urMountAddReply{RepoId: repoId.String(), BareDir: mount.BareDir, Address: urMountAddress(client, repoId), Replaced: released}
				// after the sync, so the store holds what the clone would keep
				if lending, err := mount.LendStore(ctx, params.Dir); err == nil {
					reply.Borrows, reply.KeepsOwn = lending.Lent, lending.KeepsOwn
				} else if ctx.Err() != nil {
					return nil, err
				} else {
					// the mount works without it
					reply.KeepsOwn = err.Error()
				}
				reply.Http, reply.Ssh, reply.Unserved = urMountServed(ctx, call, target, params.Network, mounts, mount)
				return reply, nil
			},
		},
		{
			Name: urMethodMountFind,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMountRepoParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if standing, ok := target.(urStandingTarget); ok {
					if err := standing.awaitStanding(ctx, params.Network, defaultUrMountSettings().StandTimeout); err != nil {
						return nil, err
					}
				}
				client, err := evs.evsClientOf(params.Network)
				if err != nil {
					return nil, err
				}
				_, mount, err := urMountOf(client, params.Dir)
				if err != nil {
					return nil, err
				}
				if mount == nil {
					return &urMountRepoReply{}, nil
				}
				return &urMountRepoReply{RepoId: mount.RepoId.String(), AgentsChoice: !mount.Served() && urMountIsPersons(ctx, call)}, nil
			},
		},
		{
			Name: urMethodMountShare,
			// it lets others read what the person keeps, so only a person's ur files it
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMountShareParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				subject, err := sidecar.ParseId(params.MemberId)
				if err != nil {
					return nil, errors.New("a share names its member by an id")
				}
				client, err := evs.evsClientOf(params.Network)
				if err != nil {
					return nil, err
				}
				mounts, mount, err := urMountOf(client, params.Dir)
				if err != nil {
					return nil, err
				}
				if mount == nil {
					return nil, fmt.Errorf("no repo is mounted for %s: run ur mount add first", params.Dir)
				}
				if !sidecar.ToolIdNames(params.RepoId, mount.RepoId) {
					return nil, fmt.Errorf("%s is mounted for repo %s now, which nobody was asked about: nothing is shared", params.Dir, mount.RepoId)
				}
				statements, err := urConfirmedStatements(ctx, target, params.Network)
				if err != nil {
					return nil, err
				}
				role := protocol.RepoGrantRole_REPO_GRANT_ROLE_READER
				if params.Write {
					role = protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER
				}
				if err := client.Repo(mount.RepoId).FiledBy(statements).Share(ctx, subject, role); err != nil {
					return nil, err
				}
				reply := &urMountShareReply{RepoId: mount.RepoId.String()}
				reply.Http, reply.Ssh, reply.Unserved = urMountServed(ctx, call, target, params.Network, mounts, mount)
				return reply, nil
			},
		},
		{
			Name:    urMethodMountCreate,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMountRepoParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				name := filepath.Base(params.Dir)
				if !filepath.IsAbs(params.Dir) || name == string(filepath.Separator) {
					return nil, errors.New("a new repo takes its name from its directory, by an absolute path")
				}
				client, err := evs.evsClientOf(params.Network)
				if err != nil {
					return nil, err
				}
				statements, err := urConfirmedStatements(ctx, target, params.Network)
				if err != nil {
					return nil, err
				}
				repo, err := client.CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{
					Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: name, Private: params.Private, Confirmed: call.Confirmed,
					FileStatement: statements,
				})
				if err != nil {
					if repo != nil {
						return nil, fmt.Errorf("repo %s was made and is not ready: %w", repo.RepoId(), err)
					}
					return nil, err
				}
				return &urMountRepoReply{RepoId: repo.RepoId().String()}, nil
			},
		},
		{
			Name: urMethodGitCredential,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urGitCredentialParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				front, ok := target.(urGitHttpTarget)
				if !ok {
					return &urGitCredentialReply{}, nil
				}
				return front.gitHttpCredential(ctx, params)
			},
		},
	}
}

// A repo's ur:// address on the network client is of, by the network's id, which no relabeling moves.
func urMountAddress(client *sidecar.EvsClient, repoId sidecar.Id) string {
	return (&sidecar.GitRemoteUrl{Network: client.NetworkId().String(), RepoId: repoId}).String()
}

// What git gets for a path naming a mount, over http or https (plan-EVS1-git-http-credential): Basic's user and the mount's
// secret where served, which the caller has asked the daemon's listener of the host; for another port of this computer,
// which may be anybody's, no secret and the addresses that work. Nothing for any other host or path.
func urGitCredentialOf(ctx context.Context, client *sidecar.EvsClient, mounts *sidecar.EvsMounts, params *urGitCredentialParams, served bool) (*urGitCredentialReply, error) {
	if params.Protocol != "http" && params.Protocol != "https" {
		return &urGitCredentialReply{}, nil
	}
	host := params.Host
	if index := strings.LastIndex(host, ":"); index != -1 && !strings.HasSuffix(host, "]") {
		host = host[:index]
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if !served && host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return &urGitCredentialReply{}, nil
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(params.Path, "/"), "/")
	repoId, err := sidecar.EvsGitRepoOf("id:" + strings.TrimSuffix(first, ".git"))
	if err != nil {
		return &urGitCredentialReply{}, nil
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		return &urGitCredentialReply{}, nil
	}
	// a harness run is told where the repo's files are, or how to read them, as ur mount add tells it
	if err := mount.AdmitCaller(ctx); err != nil {
		return nil, err
	}
	// one that the listener doesn't serve, an agent's, gets no secret of it: git is told the ur:// address
	if served && mount.Served() {
		if mount.HttpPassword() == "" {
			return &urGitCredentialReply{}, nil
		}
		return &urGitCredentialReply{Username: sidecar.EvsGitHttpUser, Password: mount.HttpPassword()}, nil
	}
	return &urGitCredentialReply{Address: urMountAddress(client, repoId), BareDir: mount.BareDir}, nil
}

// ur mount add or share.
func runUrMount(ctx context.Context, cli *urCli, options docopt.Opts) error {
	dir, _ := options.String("<dir>")
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	switch {
	case urOptionBool(options, "listen"):
		return runUrMountListen(ctx, cli, options)
	case urOptionBool(options, "share"):
		return runUrMountShare(ctx, cli, absolute, options)
	case urOptionBool(options, "add"):
		repoId, _ := options.String("--repo")
		agent, _ := options.String("--agent")
		private := urOptionBool(options, "--private")
		network := urOptionString(options, "--network")
		if repoId != "" && private {
			return errors.New("--private goes with a new repo: leave --repo out")
		}
		// before a repo is made: a jj clone that cannot be made leaves nothing behind
		var jj *sidecar.EvsJj
		if urOptionBool(options, "--jj") {
			if jj, err = cli.openMountJj(ctx, absolute); err != nil {
				return err
			}
		}
		created := false
		if repoId == "" {
			if repoId, created, err = urMountRepo(ctx, cli, network, absolute, private); err != nil {
				return err
			}
			if repoId == "" {
				cli.printf("nothing changed\n")
				return nil
			}
		}
		params := &urMountAddParams{Network: network, Dir: absolute, RepoId: repoId, Agent: agent, Jj: jj != nil}
		reply := &urMountAddReply{}
		if err := cli.callDaemon(ctx, urMethodMountAdd, params, false, reply); err != nil {
			if created {
				return fmt.Errorf("repo %s was made and is not mounted, so run this again with --repo=%s: %w", repoId, repoId, err)
			}
			return err
		}
		if jj != nil {
			return cli.mountAddJj(ctx, jj, params, reply)
		}
		cli.printf("repo %s is mounted for %s\n", reply.RepoId, absolute)
		cli.printf("  the daemon keeps it in %s\n", reply.BareDir)
		cli.printMountHistory(reply)
		printUrMountServed(cli, absolute, reply.RepoId, reply.Http, reply.Ssh, reply.Unserved)
		if reply.Address != "" {
			cli.printf("  %s\n", urMountWays(reply.Address, reply.BareDir))
		}
		return nil
	}
	return errors.New("ur mount takes add, share or listen")
}

// How git on this computer reaches a mounted repo, whatever serves it.
func urMountWays(address string, bareDir string) string {
	return fmt.Sprintf("clone it and push to it as %s. Git on this computer can also read it from %s, not push there", address, bareDir)
}

// The person's jj for a new clone at dir, a directory that holds nothing yet.
func (self *urCli) openMountJj(ctx context.Context, dir string) (*sidecar.EvsJj, error) {
	if entries, err := os.ReadDir(dir); err == nil && 0 < len(entries) {
		return nil, fmt.Errorf("%s holds files, and --jj makes a new clone: name a new directory, or run ur jj setup in a jj repository you have", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return self.openJj(ctx)
}

// ur mount add --jj, once the repo is mounted as reply says: cloned through ur:// by the person's jj, set up as ur jj
// setup does, and its history borrowed from the mount's store.
func (self *urCli) mountAddJj(ctx context.Context, jj *sidecar.EvsJj, params *urMountAddParams, reply *urMountAddReply) error {
	identity := &urJjIdentityReply{}
	if err := self.callDaemon(ctx, sidecar.DaemonMethodJjIdentity, &urJjIdentityParams{Network: params.Network, RepoId: reply.RepoId, Agent: params.Agent}, false, identity); err != nil {
		return err
	}
	repoId, err := sidecar.ParseId(reply.RepoId)
	if err != nil {
		return err
	}
	// the network by its id, which no relabeling moves
	remote := &sidecar.GitRemoteUrl{Network: identity.NetworkId.String(), RepoId: repoId}
	result, err := jj.Clone(ctx, remote.String(), params.Dir, identity.committer())
	if err != nil {
		return err
	}
	// again, now that the clone stands: the git beside jj takes the same committer
	if err := self.callDaemon(ctx, urMethodMountAdd, params, false, reply); err != nil {
		return err
	}
	self.printf("repo %s is mounted for %s\n", reply.RepoId, params.Dir)
	self.printMountHistory(reply)
	printUrMountServed(self, params.Dir, reply.RepoId, reply.Http, reply.Ssh, reply.Unserved)
	self.printJjSetup(result, identity)
	return nil
}

// Where the clone's history is, for a person.
func (self *urCli) printMountHistory(reply *urMountAddReply) {
	for _, repoId := range reply.Replaced {
		self.printf("  repo %s, which this directory was mounted for, isn't mounted here any more. It stays in your network\n", repoId)
	}
	switch {
	case reply.Borrows:
		self.printf("  its pushed history is read from there, so it takes no space twice\n  if you move this folder, run git fetch in it once\n")
	case reply.KeepsOwn != "":
		self.printf("  it keeps its own copy of the history: %s\n", sidecar.ApprovalPrintable(reply.KeepsOwn))
	}
}

// Gives the repo mounted for dir to the member once the person says yes on the terminal.
func runUrMountShare(ctx context.Context, cli *urCli, dir string, options docopt.Opts) error {
	memberId, _ := options.String("<member_id>")
	params := &urMountShareParams{
		Network: urOptionString(options, "--network"), Dir: dir, MemberId: memberId, Write: urOptionBool(options, "--write"),
	}
	if _, err := sidecar.ParseId(memberId); err != nil {
		return errors.New("ur mount share names its member by an id")
	}
	right := "read"
	if params.Write {
		right = "read and write"
	}
	found := &urMountRepoReply{}
	if err := cli.callDaemon(ctx, urMethodMountFind, &urMountRepoParams{Network: params.Network, Dir: dir}, false, found); err != nil {
		return err
	}
	if found.RepoId == "" {
		return fmt.Errorf("no repo is mounted for %s: run ur mount add first", dir)
	}
	params.RepoId = found.RepoId
	mounted := "mounted"
	if found.AgentsChoice {
		mounted = "which an agent mounted"
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Let %s %s repo %s, %s for %s, its history included?", sidecar.ToolIdTextOf(memberId), right, found.RepoId, mounted, dir))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urMountShareReply{}
	if err := cli.callDaemon(ctx, urMethodMountShare, params, true, reply); err != nil {
		return err
	}
	cli.printf("%s may %s repo %s\n", sidecar.ToolIdTextOf(memberId), right, reply.RepoId)
	printUrMountServed(cli, dir, reply.RepoId, reply.Http, reply.Ssh, reply.Unserved)
	return nil
}

// The repo of a mount that names none: the directory's own, which the person says yes to on the terminal where only an agent
// mounted it, or a new one once they say yes to that, and whether it is new. No id: they said no.
func urMountRepo(ctx context.Context, cli *urCli, network string, dir string, private bool) (repoId string, created bool, err error) {
	reply := &urMountRepoReply{}
	if err := cli.callDaemon(ctx, urMethodMountFind, &urMountRepoParams{Network: network, Dir: dir}, false, reply); err != nil {
		return "", false, err
	}
	if reply.RepoId != "" {
		if private {
			return "", false, fmt.Errorf("%s is mounted for repo %s already: --private goes with a new one", dir, reply.RepoId)
		}
		if reply.AgentsChoice {
			confirmed, err := confirmOnTty(cli, fmt.Sprintf("An agent mounted repo %s for %s, not you. Mount it there as your own, so git's http and ssh serve it?", reply.RepoId, dir))
			if err != nil || !confirmed {
				return "", false, err
			}
		}
		return reply.RepoId, false, nil
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("No repo is mounted for %s. Make a new one named %q?", dir, filepath.Base(dir)))
	if err != nil || !confirmed {
		return "", false, err
	}
	if err := cli.callDaemon(ctx, urMethodMountCreate, &urMountRepoParams{Network: network, Dir: dir, Private: private}, true, reply); err != nil {
		return "", false, err
	}
	return reply.RepoId, true, nil
}

// ur git-credential get: git's credential fields on stdin, Basic's user and password on stdout for a mount the daemon
// serves, nothing for any other host, so git asks its next helper or the person. For a mount asked of another port of
// this computer a line on stderr, which git shows, says what works. store and erase do nothing, the secret living in the
// daemon.
func runUrGitCredential(ctx context.Context, cli *urCli, options docopt.Opts) error {
	operation, _ := options.String("<operation>")
	if operation != "get" {
		return nil
	}
	params := &urGitCredentialParams{}
	scanner := bufio.NewScanner(cli.stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		name, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch name {
		case "protocol":
			params.Protocol = value
		case "host":
			params.Host = value
		case "path":
			params.Path = value
		}
	}
	reply := &urGitCredentialReply{}
	if err := cli.callDaemon(ctx, urMethodGitCredential, params, false, reply); err != nil {
		return err
	}
	if reply.Username != "" {
		fmt.Fprintf(cli.stdout, "username=%s\npassword=%s\n", reply.Username, reply.Password)
	}
	if reply.Address != "" {
		fmt.Fprintf(cli.stderr, "ur: this daemon serves nothing at %s: %s\n", params.Host, urMountWays(reply.Address, reply.BareDir))
	}
	return nil
}
