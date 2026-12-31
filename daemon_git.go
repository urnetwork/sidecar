//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// git mode (§5.8, §11.11, CORE-M2-08): after a hello of {mode: git, version, repo: <net>/<repo>, service}, the session
// carries raw pkt-line bytes for one repo of that network's Sidecar, the daemon running the system git-upload-pack or
// git-receive-pack behind its hooks. git-remote-ur pipes git's stdio to it (§4.10), so only a same-uid process
// reaches it, through the daemon's peer check. The hello already refused any service but those two and any repo not
// of the <net>/<repo> form (daemon_hello.go).
//
// This file resolves <net> and hands the session to the git service, EVS1-M2-38's EvsClient.ServeGit, which ur daemon
// registers (C-16: the seam is declared here and the service registers on it). <net> names a hosted network by its
// label or alias (§12) or its canonical id (§11.11, QD-1758). Legacy network_name is reserved for interactive input
// (D-DNS-2). The mode selects a protocol, never a privilege (D-CORE-9): a git session reaches no control method, since
// its bytes go to the git service and never to the JSON-RPC dispatcher, and it signs nothing a person must confirm.
//
// A session that cannot be served is refused in git's own protocol, an ERR pkt-line, which git shows as a remote
// error. The line names the reason and nothing the caller sent.

package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
)

// The refusal a git session gets before its service runs.
var ErrDaemonGitRefused = errors.New("git session refused")

// One git session past its hello, as the git service serves it.
type DaemonGitSession struct {
	Hello *DaemonHello
	// The network <net> named, and its Sidecar.
	NetworkId Id
	Sidecar   *Sidecar
	// <repo>: a display name from the config repo, or id:<repo_id> (§11.11). The service resolves it.
	Repo string
	// git-upload-pack or git-receive-pack.
	Service string
	// The session's raw pkt-line bytes, both ways.
	Stream io.ReadWriter
}

// Serves one git session on its Sidecar's repo, returning when the session ends: EVS1-M2-38's EvsClient.ServeGit.
type DaemonGitService func(ctx context.Context, session *DaemonGitSession) error

// The git mode's handler on daemon: <net> resolves among the networks daemon hosts and the session goes to service.
// A nil service refuses every session, as does a <net> naming no hosted network.
func NewDaemonGitMode(daemon *Daemon, service DaemonGitService) DaemonModeHandler {
	return func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		network, repo, found := strings.Cut(hello.Repo, "/")
		if !found || hello.Mode != DaemonModeGit {
			return refuseDaemonGit(stream, "ur: not a git session")
		}
		parsedNetworkId, parseErr := ParseId(network)
		idAllowed := parseErr == nil && parsedNetworkId.String() == network
		networkId, err := daemon.resolveNetworkName(network, false, idAllowed)
		if err != nil && parseErr == nil && !idAllowed {
			// a network's alias can be 32 digits, and goes first: they are the id only where no network has that name
			idAllowed = true
			networkId, err = daemon.resolveNetworkName(network, false, true)
		}
		if err != nil {
			return refuseDaemonGit(stream, "ur: "+err.Error())
		}
		if idAllowed {
			// the id as it was given, and in the one text that names it everywhere else
			for _, name := range slices.Compact([]string{network, parsedNetworkId.String()}) {
				if err := daemon.checkGitNetworkName(name, networkId); err != nil {
					return refuseDaemonGit(stream, "ur: "+err.Error())
				}
			}
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return refuseDaemonGit(stream, "ur: that network is not hosted here")
		}
		if service == nil {
			return refuseDaemonGit(stream, "ur: git is not served by this daemon yet")
		}
		// a harness run's git reads and writes what its evs tools may (evs_content_guard.go)
		ctx = withEvsContentGuard(withDaemonPeer(ctx, hello), daemonCallGuardOf(daemon, hello))
		return service(ctx, &DaemonGitSession{
			Hello:     hello,
			NetworkId: networkId,
			Sidecar:   sidecar,
			Repo:      repo,
			Service:   hello.Service,
			Stream:    stream,
		})
	}
}

// An id can also be an alias. Only a complete name lookup can establish that it has no competing hosted claim.
func (self *Daemon) checkGitNetworkName(name string, networkId Id) error {
	labels := self.labels()
	root := self.settings.LabelRoot
	var namedNetworkId Id
	var err error
	if hosted, ok := labels.(*daemonHostedLabels); ok {
		namedNetworkId, _, err = hosted.resolveNetworkLabel(root, name, false, true)
	} else {
		namedNetworkId, _, err = labels.ResolveNetworkLabel(root, name, false)
	}
	// Only the resolver's explicit negative result proves absence.
	if err == ErrNetworkLabelUnknown {
		return nil
	}
	if err != nil {
		var ambiguous *NetworkLabelAmbiguousError
		if errors.As(err, &ambiguous) {
			return &DaemonNetworkError{Reason: "ambiguous", Networks: self.hostedNetworkNames()}
		}
		return errDaemonNetworkLabelsUnavailable
	}
	if _, hosted := self.SidecarForNetwork(namedNetworkId); hosted && namedNetworkId != networkId {
		return errors.New("that network name is ambiguous")
	}
	return nil
}

// Writes git's ERR pkt-line with message and answers ErrDaemonGitRefused.
func refuseDaemonGit(stream io.Writer, message string) error {
	line, err := EvsPktLine{Kind: EvsPktLineData, Payload: []byte("ERR " + message + "\n")}.Encode()
	if err == nil {
		stream.Write(line)
	}
	return ErrDaemonGitRefused
}
