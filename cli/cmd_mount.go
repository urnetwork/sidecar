// ur mount (§11.11, owner decision 24; EVS1-M2-38) and git's credential helper for a mount's http front
// (plan-EVS1-git-http-credential):
//
//	ur mount add <dir> [--repo=<repo_id>] [--agent=<label>] [--private] [--network=<network>]
//	                                                        mounts the repo for stock git, the daemon serving it from a
//	                                                        plain bare repository, its committer set in <dir>'s clone;
//	                                                        without --repo the repo <dir> is mounted for already, or a
//	                                                        new one named as <dir> is, after the person's yes on
//	                                                        /dev/tty, --private keeping it out of a team's directory
//	ur mount share <dir> <member_id> [--write] [--network=<network>]
//	                                                        after the person's yes, files a RepoGrant for reading, or
//	                                                        with --write for writing too, or an EvsShare for an
//	                                                        owner-bound kind
//	ur git-credential <operation>                           git's credential helper: Basic's user and the mount's
//	                                                        secret for a host the daemon serves, over its peer-checked
//	                                                        socket, never a url or an environment variable
//
// A mount's work is the daemon's, through its control methods over the network's evs client, which ur daemon's
// composition builds once a host makes one per network (CORE's): until then the methods refuse, saying so. A new repo is
// a confirmed call of its own, before the mount: a mount that then fails is run again with the --repo it prints. The
// add and the share open git's http listener (Daemon.GitHttp) and print where it serves the repo, plaintext on this
// computer alone, with the pin of the certificate another one meets. A listener that cannot open is said and the mount
// stands: git reaches it as ur:// either way. They open git's ssh listener too (Daemon.GitSsh), for the network's
// devices whose registered SSH key may use the repo, and print its address and host key once it serves; until a device
// has such a key the port stays closed, and they say so.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
			"  ur mount add <dir> [--repo=<repo_id>] [--agent=<label>] [--private] [--network=<network>]",
			"  ur mount share <dir> <member_id> [--write] [--network=<network>]",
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
	confirmedStatements(network string) (sidecar.EvsFileStatementFunction, error)
}

func (self *urDaemonNetwork) confirmedStatements(network string) (sidecar.EvsFileStatementFunction, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ConfirmedStatements(self.presenceCheck(running)), nil
}

// The poster of a confirmed command over target, nil where the target has none, which leaves the client's own.
func urConfirmedStatements(target any, network string) (sidecar.EvsFileStatementFunction, error) {
	if statements, ok := target.(urStatementTarget); ok {
		return statements.confirmedStatements(network)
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
	// the one listener serves them all. Nothing for a host that is not this daemon's listener.
	gitHttpCredential(params *urGitCredentialParams) (*urGitCredentialReply, error)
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

func (self *urDaemonNetwork) gitHttpCredential(params *urGitCredentialParams) (*urGitCredentialReply, error) {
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
		if !self.gitHttpAnswers(params.Host) {
			continue
		}
		if reply := urGitCredentialOf(mounts, params); reply.Username != "" {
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
			host, whom = "<this computer's address>", "for the network's devices whose registered SSH key may use the repo"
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
}

type urMountShareReply struct {
	RepoId string            `json:"repo_id"`
	Http   *urMountHttpReply `json:"http,omitempty"`
	Ssh    *urMountSshReply  `json:"ssh,omitempty"`
}

// evs.mount.add's params and reply.
type urMountAddParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	Dir     string `json:"dir"`
	RepoId  string `json:"repo_id"`
	Agent   string `json:"agent,omitempty"`
}

type urMountAddReply struct {
	RepoId  string            `json:"repo_id"`
	BareDir string            `json:"bare_dir"`
	Http    *urMountHttpReply `json:"http,omitempty"`
	Ssh     *urMountSshReply  `json:"ssh,omitempty"`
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
}

// The mount that serves dir already, nil for none.
func urMountOf(client *sidecar.EvsClient, dir string) (*sidecar.EvsMounts, *sidecar.EvsLocalRepo, error) {
	mounts, err := client.Mounts()
	if err != nil {
		return nil, nil, err
	}
	for _, mount := range mounts.List() {
		if mount.Dir == dir {
			return mounts, mount, nil
		}
	}
	return mounts, nil, nil
}

// evs.git.credential's params and reply: git's credential fields, and Basic's user and password.
type urGitCredentialParams struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Path     string `json:"path"`
}

type urGitCredentialReply struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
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
				mount, err := mounts.Add(ctx, repoId, &sidecar.EvsMountArgs{Dir: params.Dir, AgentLabel: params.Agent})
				if err != nil {
					return nil, err
				}
				if err := mount.Sync().ReplayFollowed(ctx); err != nil {
					return nil, fmt.Errorf("the repo is mounted and its first sync did not finish: %w", err)
				}
				return &urMountAddReply{
					RepoId: repoId.String(), BareDir: mount.BareDir,
					Http: urMountHttp(ctx, target, params.Network, mounts, mount), Ssh: urMountSsh(target, params.Network, mounts, mount),
				}, nil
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
				return &urMountRepoReply{RepoId: mount.RepoId.String()}, nil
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
				statements, err := urConfirmedStatements(target, params.Network)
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
				return &urMountShareReply{
					RepoId: mount.RepoId.String(),
					Http:   urMountHttp(ctx, target, params.Network, mounts, mount), Ssh: urMountSsh(target, params.Network, mounts, mount),
				}, nil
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
				statements, err := urConfirmedStatements(target, params.Network)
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
				return front.gitHttpCredential(params)
			},
		},
	}
}

// Basic's user and the mount's secret for a path naming a mount, over http or https to a host the daemon serves, which
// the caller has asked its listener; nothing for any other (plan-EVS1-git-http-credential).
func urGitCredentialOf(mounts *sidecar.EvsMounts, params *urGitCredentialParams) *urGitCredentialReply {
	if params.Protocol != "http" && params.Protocol != "https" {
		return &urGitCredentialReply{}
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(params.Path, "/"), "/")
	repoId, err := sidecar.EvsGitRepoOf("id:" + strings.TrimSuffix(first, ".git"))
	if err != nil {
		return &urGitCredentialReply{}
	}
	mount, ok := mounts.Get(repoId)
	if !ok || mount.HttpPassword() == "" {
		return &urGitCredentialReply{}
	}
	return &urGitCredentialReply{Username: sidecar.EvsGitHttpUser, Password: mount.HttpPassword()}
}

// ur mount add or share.
func runUrMount(ctx context.Context, cli *urCli, options docopt.Opts) error {
	dir, _ := options.String("<dir>")
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	switch {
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
		reply := &urMountAddReply{}
		if err := cli.callDaemon(ctx, urMethodMountAdd, &urMountAddParams{Network: network, Dir: absolute, RepoId: repoId, Agent: agent}, false, reply); err != nil {
			if created {
				return fmt.Errorf("repo %s was made and is not mounted, so run this again with --repo=%s: %w", repoId, repoId, err)
			}
			return err
		}
		cli.printf("repo %s is mounted for %s\n", reply.RepoId, absolute)
		cli.printf("  the daemon serves it from %s\n", reply.BareDir)
		reply.Http.print(cli)
		reply.Ssh.print(cli)
		cli.printf("  a clone also reaches it as ur://<network>/id:%s\n", reply.RepoId)
		return nil
	}
	return errors.New("ur mount takes add or share")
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
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Let %s %s the repo mounted for %s, its history included?", memberId, right, dir))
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
	cli.printf("%s may %s repo %s\n", memberId, right, reply.RepoId)
	reply.Http.print(cli)
	reply.Ssh.print(cli)
	return nil
}

// The repo of a mount that names none: the directory's own, or a new one once the person says yes on the terminal, and
// whether it is new. No id: they said no.
func urMountRepo(ctx context.Context, cli *urCli, network string, dir string, private bool) (repoId string, created bool, err error) {
	reply := &urMountRepoReply{}
	if err := cli.callDaemon(ctx, urMethodMountFind, &urMountRepoParams{Network: network, Dir: dir}, false, reply); err != nil {
		return "", false, err
	}
	if reply.RepoId != "" {
		if private {
			return "", false, fmt.Errorf("%s is mounted for repo %s already: --private goes with a new one", dir, reply.RepoId)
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
// serves, nothing for any other host; store and erase do nothing, the secret living in the daemon.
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
	return nil
}
