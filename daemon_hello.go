//go:build !js && (!ios || macos) && !android && !ios_extension

// §5.8's hello: the first line of every local session, newline-delimited JSON with ur_local 1, naming the mode the
// session speaks and the version of the ur that opened it. The mode selects a protocol, never a privilege (D-CORE-9).
// A hello of another version is refused, so a just-upgraded ur restarts an old daemon rather than relaying through it,
// in every mode but hook: between `ur update` and its restart an old daemon takes the new release's hook events, and
// nothing else of it, so an open session's record keeps every event and a --required hook does not stop the person's
// harness (DESIGN-COMPUTE §45.8; Daemon.dispatch).
//
// Like the client's file, it is on every desktop, gomobile's macOS slices included, whose binding step type-checks
// with GOOS=ios and the macos tag (§18.10's tags; owner decisions 493, 554).
//
// The daemon answers one line of its own, {"ur_local":1,"version":<its version>}, with "error" set when it refuses
// the session; §5.8 writes no answer, so this one is a reading, kept to what a client needs to tell a refusal from a
// session and to restart a daemon of another version.
//
// The socket mode (SOCK.md reading 13) is `ur socket dial`'s relay for `ssh -o ProxyCommand` and `ur share get`'s
// transfer: {mode: socket, version, socket: [<net>:]<name>, cwd, pid}, and socket_sidecar_id for `ur share get`, after
// which the session carries one status line and then raw bytes of one §9 stream (daemon_socket.go). Like git's, it
// selects a protocol and grants nothing: the dial it asks for passes every check a Dial does.
//
// The harness-rpc mode (HARN-M14-02, a reading: DESIGN-COMPUTE §7.10 names `ur harness rpc` Pi's RPC on stdio and says
// nothing of how it reaches the daemon) is `ur harness rpc`'s stdio relay: {mode: harness-rpc, version, cwd, pid,
// network?, rpc_mode, rpc_harness, rpc_session?, ur_confirmed?}, after which the session carries the attach link's RPC lines both ways
// (harness_rpc_daemon.go). ur_confirmed says ur relays lines the person typed at the terminal, as a control request's
// does, and any same-uid process can forge it (owner decision 47). It grants nothing past what the daemon's own reading
// of the session's origin allows.
//
// The web mode ({mode: web, version, cwd, pid}) carries one web request of curl's in ur bash and the bytes that the site
// answers (web_request_daemon.go). It grants nothing: who the caller is, the daemon reads from the peer's pid.
//
// How long a hello line may be is SidecarLocalSettings.HelloByteCount, which both ends read (QD-702).

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

// The hello's format values (§5.8).
const (
	daemonLocalProtocol = 1
	// The modes.
	DaemonModeMcp     = "mcp"
	DaemonModeControl = "control"
	DaemonModeHook    = "hook"
	DaemonModeGit     = "git"
	// A mount's git hook relayed by ur git-hook (DESIGN-DETAILS 8.2.8): service names the hook.
	DaemonModeGitHook = "git-hook"
	// git's services.
	daemonGitUploadPack  = "git-upload-pack"
	daemonGitReceivePack = "git-receive-pack"
	// A §9 stream's raw bytes past one status line: ur socket dial's stdio relay and ur share get (daemon_socket.go).
	DaemonModeSocket = "socket"
	// The attach link's RPC lines: ur harness rpc's stdio relay (harness_rpc_daemon.go).
	DaemonModeHarnessRpc = "harness-rpc"
	// One request to a web site and its answer's bytes, for curl in ur bash (web_request_daemon.go).
	DaemonModeWeb = "web"
	// git-hook's hooks.
	daemonGitHookPreReceive  = "pre-receive"
	daemonGitHookProcReceive = "proc-receive"
)

// The daemon's refusals of a hello, in its answer's error.
const (
	DaemonHelloErrorVersionSkew = "version_skew"
	DaemonHelloErrorMalformed   = "malformed"
	DaemonHelloErrorMode        = "mode"
)

// A hello the daemon refuses. The error names what was wrong, never the line.
var ErrDaemonHello = errors.New("daemon hello refused")

// §5.8's hello, as a session opens with it.
type DaemonHello struct {
	// Set only by the restricted in-process container dispatcher.
	fromContainer bool
	// The run whose harness made the call from the container, by the caller's process; nil for none.
	containerRunId *Id
	// Set only by parseDaemonHello, for a hook of a ur of another version: its session reaches hook.event alone.
	otherVersion bool
	UrLocal      int `json:"ur_local"`
	// mcp, control, hook, git, git-hook, socket, harness-rpc or web.
	Mode string `json:"mode"`
	// The ur's version, which must be the daemon's in every mode but hook.
	Version string `json:"version"`
	// mcp, control and hook: who is calling, for runs and records (§16).
	Harness string `json:"harness,omitempty"`
	Agent   string `json:"agent,omitempty"`
	// The caller's working directory, from which the daemon finds .ur (§5.8). A path on this device, never
	// logged (I-13).
	Cwd string `json:"cwd,omitempty"`
	Pid int64  `json:"pid,omitempty"`
	// git: <net>/<repo> and the service.
	Repo    string `json:"repo,omitempty"`
	Service string `json:"service,omitempty"`
	// socket: the address the session dials, [<net>:]<name> (§9.4). It names a socket in the clear, so it is never
	// logged (I-13).
	Socket string `json:"socket,omitempty"`
	// socket, for ur share get: the sharer's sidecar_id from the link, which the dial holds the listener's verified
	// Hello to before OPEN (§9.9). A share/ address needs it, and only a share/ address takes it.
	SocketSidecarId *Id `json:"socket_sidecar_id,omitempty"`
	// harness-rpc: the network whose Harness the session reaches, else §5.8's rule from cwd; the link's mode, manage or
	// session; its harness, ur alone; and whether ur relays what the person typed at the terminal.
	Network    string `json:"network,omitempty"`
	RpcMode    string `json:"rpc_mode,omitempty"`
	RpcHarness string `json:"rpc_harness,omitempty"`
	// harness-rpc's session mode: the open session's id, empty for a new one.
	RpcSession string `json:"rpc_session,omitempty"`
	Confirmed  bool   `json:"ur_confirmed,omitempty"`
	// The process at the session's other end, as the system reports it: the daemon fills it, never the line, so the
	// ancestry rules (§16.7) read a pid the caller cannot choose. 0 where the system names none.
	PeerPid int64 `json:"-"`
	// When that process started, read as its connection was taken: with the pid it names one process, where the pid
	// alone may be handed on (daemon_peer.go). 0 where nobody read it, and the pid alone counts.
	PeerStartMillis int64 `json:"-"`
	// The call the client sends with the hello, before the daemon answered it, for DaemonClient.Answer to read the answer
	// of: nil sends the hello alone. It is the client's and no part of the hello's line.
	First *DaemonFirstCall `json:"-"`
}

// A call that goes with its session's hello.
type DaemonFirstCall struct {
	Method string
	Params any
}

// The daemon's answer to a hello.
type daemonHelloAnswer struct {
	UrLocal int    `json:"ur_local"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
	// With an error: the daemon runs in the URnetwork app's own process, so the app is what to update or quit. A ur of a
	// release before this field reads past it.
	InApp bool `json:"in_app,omitempty"`
}

// Decodes and checks one hello line against version: exactly one JSON object of at most maxByteCount bytes
// (SidecarLocalSettings.HelloByteCount) with ur_local 1, a known mode with the fields it takes, and version equal to
// the daemon's, or mode hook, whose session then says it is of another version. A refusal names its error code, never
// the line.
func parseDaemonHello(line []byte, version string, maxByteCount int64) (*DaemonHello, string, error) {
	if maxByteCount < int64(len(line)) {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: too long", ErrDaemonHello)
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	hello := &DaemonHello{}
	if err := decoder.Decode(hello); err != nil {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: not a hello", ErrDaemonHello)
	}
	if decoder.More() {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: more than one value", ErrDaemonHello)
	}
	if hello.UrLocal != daemonLocalProtocol {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: not ur_local %d", ErrDaemonHello, daemonLocalProtocol)
	}
	if hello.otherVersion = hello.Version != version; hello.otherVersion && hello.Mode != DaemonModeHook {
		return nil, DaemonHelloErrorVersionSkew, fmt.Errorf("%w: another version", ErrDaemonHello)
	}
	if hello.Mode != DaemonModeSocket && (hello.Socket != "" || hello.SocketSidecarId != nil) {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: socket fields in mode %s", ErrDaemonHello, hello.Mode)
	}
	if hello.Mode != DaemonModeHarnessRpc && (hello.Network != "" || hello.RpcMode != "" || hello.RpcHarness != "" || hello.RpcSession != "" || hello.Confirmed) {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: harness-rpc fields in mode %s", ErrDaemonHello, hello.Mode)
	}
	switch hello.Mode {
	case DaemonModeMcp, DaemonModeControl, DaemonModeHook, DaemonModeWeb:
		if hello.Repo != "" || hello.Service != "" {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: git fields in mode %s", ErrDaemonHello, hello.Mode)
		}
	case DaemonModeGit:
		network, repo, found := strings.Cut(hello.Repo, "/")
		if !found || network == "" || repo == "" || strings.Contains(repo, "/") || path.Clean(hello.Repo) != hello.Repo {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: git's repo is not <net>/<repo>", ErrDaemonHello)
		}
		if hello.Service != daemonGitUploadPack && hello.Service != daemonGitReceivePack {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: git's service", ErrDaemonHello)
		}
	case DaemonModeGitHook:
		if hello.Repo != "" || (hello.Service != daemonGitHookPreReceive && hello.Service != daemonGitHookProcReceive) {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: git-hook's hook", ErrDaemonHello)
		}
	case DaemonModeSocket:
		if hello.Repo != "" || hello.Service != "" {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: git fields in mode %s", ErrDaemonHello, hello.Mode)
		}
		_, name, err := parseSocketAddressText(hello.Socket)
		if err != nil {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: socket's address", ErrDaemonHello)
		}
		_, namespace, err := ParseSocketName(name)
		// a share/ dial is ur share get's, which always names the sharer; nothing else names one
		if err != nil || (namespace == SocketNamespaceShare) != (hello.SocketSidecarId != nil) {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: socket's sidecar_id", ErrDaemonHello)
		}
	case DaemonModeHarnessRpc:
		// the mode's handler refuses a link mode or harness it does not serve, in the link's own protocol
		if hello.Repo != "" || hello.Service != "" || hello.RpcMode == "" || hello.RpcHarness == "" {
			return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: harness-rpc's link", ErrDaemonHello)
		}
		if hello.RpcSession != "" {
			if sessionId, err := ParseId(hello.RpcSession); err != nil || sessionId == (Id{}) || hello.RpcMode != string(HarnessRpcModeSession) {
				return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: harness-rpc's session", ErrDaemonHello)
			}
		}
	default:
		return nil, DaemonHelloErrorMode, fmt.Errorf("%w: no such mode", ErrDaemonHello)
	}
	if hello.Pid < 0 {
		return nil, DaemonHelloErrorMalformed, fmt.Errorf("%w: a negative pid", ErrDaemonHello)
	}
	return hello, "", nil
}

// One hello line, the client's half: the hello and its newline.
func encodeDaemonHello(hello *DaemonHello) ([]byte, error) {
	hello.UrLocal = daemonLocalProtocol
	encoded, err := json.Marshal(hello)
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}
