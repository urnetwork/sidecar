// ur erase (owner decisions 1170, 1172): everything this computer keeps of a network whose account was deleted goes for
// good, its keys first, the store it holds included (the root's identity_erase.go). The instance's other networks run on.
//
// network.erase is a Confirm method, and an agent's call is refused. No caller's word is enough: the daemon erases only
// once the server told it that the account is gone, by an answer to a token of the network (the root's
// identity_erase_heard.go). It asks at the call where it hasn't heard so yet. Offline it erases nothing and says so.
//
// network.erase_unenrolled is the app's, for a network this computer is not in: a login that was cut off may have left
// its keys. It ends no network this computer is in. The daemon has no token of that network, so the app gives the sign-in
// it deleted the account with, which the daemon asks the server with and keeps nowhere.
//
// What isn't saved of the network's sessions goes with it, so network.unsaved_work counts them, and ur erase and an app's
// page say it before the person confirms (owner decisions 1177, 1181). A count that couldn't be made is said too.
//
// ur logout is the act for an account that stands, and ends the network here the same way (finishErase). The folders a
// person opened from the network's repos are theirs and stay in either case.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodErase           = "network.erase"
	urMethodEraseUnenrolled = "network.erase_unenrolled"
	urMethodUnsavedWork     = "network.unsaved_work"
)

const (
	// How long an erase waits for the network's Sidecar to end, after the daemon's own CloseTimeout for it.
	urEraseCloseTimeout = 10 * time.Second
	// How long a call that ends a network waits for that: 5 s under the daemon's RequestTimeout, so that it is answered
	// for what was done, never as timed out. The erase goes on after it.
	urEraseAnswerTimeout = 25 * time.Second
)

func init() {
	registerUrCommand(&urCommand{
		name:    "erase",
		usage:   "  ur erase [--network=<name>]",
		summary: "erase what this computer keeps of a network whose account was deleted",
		run:     runUrErase,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEraseMethods)
}

type urEraseParams struct {
	Network string `json:"network,omitempty"`
	// the network the server's answer to the account's deletion named, from the app that deleted it; absent otherwise
	DeletedNetworkId *sidecar.Id `json:"deleted_network_id,omitempty"`
	// that app's sign-in to it, to ask the server with where this computer's own token is gone. A secret
	ByJwt string `json:"by_jwt,omitempty"`
}

type urUnsavedWorkParams struct {
	Network string `json:"network,omitempty"`
}

type urEraseUnenrolledParams struct {
	DeletedNetworkId sidecar.Id `json:"deleted_network_id"`
	// as urEraseParams' is
	ByJwt string `json:"by_jwt,omitempty"`
}

// A target that can erase one of its networks.
type urEraseTarget interface {
	// Erases networkId once the server told this computer that its account is gone (Sidecar.HearNetworkDeleted, which byJwt
	// goes to) and Sidecar.BeginNetworkErase accepts deletedNetworkId for it.
	erase(ctx context.Context, networkId sidecar.Id, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error
	// Erases what a login that was cut off left of a network this computer is not in, once the server told it the same.
	eraseUnenrolled(ctx context.Context, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error
	// The sessions whose unsaved work would go with networkId.
	unsavedWork(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarUnsavedWork, error)
}

func urEraseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	networks, ok := target.(urEraseTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodErase,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEraseParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, errors.New("network.erase takes a network and the id the account's deletion named")
			}
			deletedNetworkId := call.NetworkId
			if params.DeletedNetworkId != nil {
				deletedNetworkId = *params.DeletedNetworkId
			}
			return nil, networks.erase(ctx, call.NetworkId, deletedNetworkId, params.ByJwt, int(call.Hello.PeerPid))
		},
	}, {
		Name:    urMethodEraseUnenrolled,
		Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEraseUnenrolledParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, errors.New("network.erase_unenrolled takes the id the account's deletion named")
			}
			return nil, networks.eraseUnenrolled(ctx, params.DeletedNetworkId, params.ByJwt, int(call.Hello.PeerPid))
		},
	}, {
		Name:    urMethodUnsavedWork,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if err := decodeUrParams(call, &urUnsavedWorkParams{}); err != nil {
				return nil, errors.New("network.unsaved_work takes a network")
			}
			return networks.unsavedWork(ctx, call.NetworkId)
		},
	}}
}

// See urEraseTarget. The network's bridge, mail and other work of this daemon end between the mark and the files, so
// nothing of it writes to what goes.
func (self *urDaemonNetwork) erase(ctx context.Context, networkId sidecar.Id, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	if deletedNetworkId != networkId {
		return sidecar.ErrSidecarEraseOtherNetwork
	}
	ctx, cancel := context.WithTimeout(ctx, urEraseAnswerTimeout)
	defer cancel()
	if err := running.HearNetworkDeleted(ctx, networkId, byJwt); err != nil {
		return err
	}
	err := running.BeginNetworkErase(ctx, deletedNetworkId, sidecar.SidecarActConfirmed, running.HarnessAncestor(ctx, peerPid))
	if err != nil && !errors.Is(err, sidecar.ErrSidecarErasePending) {
		return err
	}
	return self.finishErase(ctx, running, networkId, "erased")
}

// Ends what this daemon runs of networkId, whose Sidecar has marked it for erasing, and then erases its files: the bridge
// stops listening before its settings and certificates go. done says what the person asked for. ErrSidecarErasePending once
// ctx ends: the erase goes on here all the same, and what it leaves goes at the daemon's next start.
func (self *urDaemonNetwork) finishErase(ctx context.Context, running *sidecar.Sidecar, networkId sidecar.Id, done string) error {
	erased := make(chan error, 1)
	go func() {
		err := self.eraseEnded(context.WithoutCancel(ctx), running, networkId, done)
		if err != nil && ctx.Err() != nil && self.log != nil {
			self.log.Warningf("[ur]a network that ended here is not all erased: %s", err)
		}
		erased <- err
	}()
	select {
	case err := <-erased:
		return err
	case <-ctx.Done():
		return sidecar.ErrSidecarErasePending
	}
}

// finishErase's work, which no caller cuts short.
func (self *urDaemonNetwork) eraseEnded(ctx context.Context, running *sidecar.Sidecar, networkId sidecar.Id, done string) error {
	// a Sidecar that can't start for the next login delays nothing of the erase
	stopErr := self.stopHosting(networkId)
	closeCtx, cancel := context.WithTimeout(ctx, urEraseCloseTimeout)
	defer cancel()
	if err := running.CloseAndWait(closeCtx); err != nil {
		// something of it still runs and could write to what goes: the daemon's next start erases it, before any network opens
		return errors.Join(sidecar.ErrSidecarErasePending, err, stopErr)
	}
	if err := self.instance.FinishNetworkErase(networkId); err != nil {
		return errors.Join(err, stopErr)
	}
	if stopErr != nil {
		return fmt.Errorf("%s, and no sidecar runs: %w", done, stopErr)
	}
	return nil
}

// Whether a call that ended a network here says that some of its data is still to be erased, which happens by itself.
func isUrErasePending(err error) bool {
	var refusal *sidecar.DaemonRpcError
	return errors.As(err, &refusal) && strings.Contains(refusal.Message, sidecar.ErrSidecarErasePending.Error())
}

// See urEraseTarget. The Sidecar that waits for the next login does it, which is in no network.
func (self *urDaemonNetwork) eraseUnenrolled(ctx context.Context, deletedNetworkId sidecar.Id, byJwt string, peerPid int) error {
	waiting, err := self.furtherSidecar()
	if err != nil {
		return err
	}
	if err := waiting.HearNetworkDeleted(ctx, deletedNetworkId, byJwt); err != nil {
		return err
	}
	return waiting.EraseDeletedNetwork(ctx, deletedNetworkId, sidecar.SidecarActConfirmed, self.eraseUnderHarness(ctx, peerPid))
}

// Whether peerPid runs under a harness of any hosted network's runs. The Sidecar that waits for a login has no runs, and
// would call every caller one. True too for a caller the daemon can't name.
func (self *urDaemonNetwork) eraseUnderHarness(ctx context.Context, peerPid int) bool {
	return peerPid <= 0 || slices.ContainsFunc(self.hosted(), func(hosted sidecar.DaemonNetwork) bool {
		return hosted.Sidecar.HarnessAncestor(ctx, peerPid)
	})
}

// See urEraseTarget.
func (self *urDaemonNetwork) unsavedWork(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarUnsavedWork, error) {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	work, err := running.UnsavedWork(ctx)
	if err != nil {
		// a path may be in the error
		return nil, errors.New("whether sessions here have unsaved work couldn't be read")
	}
	return work, nil
}

// What a person reads before they confirm, "" where every session's work is saved.
func urUnsavedWorkWords(work *sidecar.SidecarUnsavedWork, err error) string {
	if err != nil {
		return "Your agents' sessions here couldn't be checked for unsaved work. If they have any, it goes too. So do changes made here that aren't in your storage yet."
	}
	words := []string{}
	add := func(count int, one string, more string) {
		switch {
		case count == 1:
			words = append(words, one)
		case 1 < count:
			words = append(words, fmt.Sprintf(more, count))
		}
	}
	add(work.SessionCount, "1 session here has work that isn't saved anywhere else. It goes too.",
		"%d sessions here have work that isn't saved anywhere else. It goes too.")
	add(work.UnreadCount, "1 session here couldn't be checked for unsaved work. If it has any, it goes too.",
		"%d sessions here couldn't be checked for unsaved work. If they have any, it goes too.")
	add(work.ChangeCount, "1 change made here isn't in your storage yet. It goes too.",
		"%d changes made here aren't in your storage yet. They go too.")
	if work.ChangesUnread {
		words = append(words, "Whether changes made here still wait to be saved couldn't be read. If any do, they go too.")
	}
	return strings.Join(words, " ")
}

// Says what a person loses of their agents' sessions, before they are asked.
func sayUrUnsavedWork(ctx context.Context, cli *urCli, network string) {
	work := &sidecar.SidecarUnsavedWork{}
	err := cli.callDaemon(ctx, urMethodUnsavedWork, &urUnsavedWorkParams{Network: network}, false, work)
	if words := urUnsavedWorkWords(work, err); words != "" {
		cli.printf("%s\n", words)
	}
}

func runUrErase(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	sayUrUnsavedWork(ctx, cli, network)
	confirmed, err := confirmOnTty(cli, "erase everything this computer keeps of the deleted account's network, for good? An exported copy can't be opened afterwards.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodErase, &urEraseParams{Network: network}, true, nil); err != nil {
		return err
	}
	cli.printf("erased\n")
	return nil
}
