// ur logout (§5.6, CORE-M2-07): signs this device's SidecarRevoke{removed} for one network and posts it, removes its
// client and wipes that network's state, in that order, leaving the instance's other networks running (CORE-M6-01).
// The network is --network, else the project's .ur, else the only one (§5.8). While the sign-out cannot land, as when
// api is out of reach, nothing is removed or wiped, and the next ur logout posts the same signed bytes.
//
// It is the terminal's half of the reviewed sign-out (identity_logout_review.go), as an app's own-device row is
// (sdk/sidecar_sign_out.go). ur first says what goes with the device: each repo whose only copy it holds, with the move
// and the export that keep it, asked about by itself; the changes it has not sent; and each shared inbox whose keys nobody
// else is known to hold, once it handed them to whoever lacks them. A device that cannot tell, locked or without a
// verified network, says so and asks about that. A review that fails ends the command. The sign-out names the review the
// person confirmed, and the daemon refuses one that no longer holds, so nobody confirms a loss they were not shown: ur
// then reviews again, and asks again where more would be lost. The daemon takes it as a Confirm method, and from no
// harness (caller_harness.go).

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods of a sign-out: what it would lose, and the act.
const (
	urMethodLogout       = "logout"
	urMethodLogoutReview = "logout.review"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "logout",
		usage:   "  ur logout [--network=<name>]",
		summary: "sign this device out of a network, remove its client and wipe its network state",
		run:     runUrLogout,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urLogoutMethods)
}

// logout's params.
type urLogoutParams struct {
	Network string `json:"network,omitempty"`
	// The review the person confirmed; empty where it said that nothing can be told.
	ReviewSha256 string `json:"review_sha256,omitempty"`
}

// What logout.review answers: what a sign-out would lose now.
type urLogoutReviewReply struct {
	// The repos whose only copy this device holds.
	OnlyCopies []*urLogoutRepo `json:"only_copies,omitempty"`
	// How many changes written here have not reached the network's store.
	Queued int `json:"queued,omitempty"`
	// Each shared inbox whose keys may go with this device, in words for the person.
	Inboxes []string `json:"inboxes,omitempty"`
	// Why the device cannot tell what it would lose, in words for the person; empty where it can.
	Unknown string `json:"unknown,omitempty"`
	// Names this review to logout; empty where Unknown says why there is none.
	ReviewSha256 string `json:"review_sha256,omitempty"`
}

// A repo whose only copy goes with the device.
type urLogoutRepo struct {
	RepoId string `json:"repo_id"`
	Kind   string `json:"kind"`
	// Its name in the network's config, empty for none.
	Name string `json:"name,omitempty"`
}

// A daemon target that says what a sign-out would lose, with the names the network's config gives its repos.
type urLogoutReviewTarget interface {
	reviewLogout(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutReview, map[sidecar.Id]string, error)
}

// What the daemon signs out: a Sidecar.
type urLogoutSidecar interface {
	LogoutReviewed(ctx context.Context, args *sidecar.SidecarLogoutArgs) error
	Logout(ctx context.Context) error
}

// How ur logout reviews and signs out.
type urLogoutSettings struct {
	// How long the review waits for a daemon started a moment ago to verify its network: 10 s, which leaves the rest of
	// the call's 30 s to the review's own waits.
	StandTimeout time.Duration
	// How often a confirmed sign-out is sent while what it would lose changes under its review: 3.
	TryCount int
	// How long a confirmed sign-out waits for changes written since the person confirmed it to be sent, before it asks
	// about them: 5 s, as a device that is in use always has one on its way.
	SendTimeout time.Duration
	// How often it looks whether they were: 250 ms.
	SendPollInterval time.Duration
}

// The defaults, a fresh value each call.
func defaultUrLogoutSettings() *urLogoutSettings {
	return &urLogoutSettings{StandTimeout: 10 * time.Second, TryCount: 3, SendTimeout: 5 * time.Second, SendPollInterval: 250 * time.Millisecond}
}

// What logging networkId out would lose, its shared inboxes' keys handed on first.
func (self *urDaemonNetwork) reviewLogout(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutReview, map[sidecar.Id]string, error) {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, nil, fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	review, err := running.ReviewLogout()
	if errors.Is(err, sidecar.ErrSidecarActNoAuthority) {
		if err := awaitUrStanding(ctx, running, defaultUrLogoutSettings().StandTimeout); err != nil {
			return nil, nil, err
		}
		review, err = running.ReviewLogout()
	}
	if err != nil {
		return nil, nil, err
	}
	names, _ := running.RepoNames()
	return review, names, nil
}

// Signs running out as the person confirmed it by params, under telling whether a harness runs the caller. With no review
// it signs out only while none can be made, which is what the person was told; else it answers that the review is stale.
func signUrOut(ctx context.Context, running urLogoutSidecar, params *urLogoutParams, under bool) error {
	if under {
		return errUrCallerUnderHarness
	}
	err := running.LogoutReviewed(ctx, &sidecar.SidecarLogoutArgs{ReviewSha256: params.ReviewSha256, Origin: sidecar.SidecarActConfirmed})
	if params.ReviewSha256 == "" && urLogoutUnknown(err) != "" {
		return running.Logout(ctx)
	}
	return err
}

// The two states in which a device cannot tell what it would lose, in words for the person; empty for any other err.
func urLogoutUnknown(err error) string {
	switch {
	case errors.Is(err, sidecar.ErrSidecarDevicesPrecondition):
		return "this device is locked or not enrolled, so what only it holds of the network cannot be told; ur unlock opens a locked one"
	case errors.Is(err, sidecar.ErrSidecarActNoAuthority):
		return "this device has not verified the network yet, so what only it holds of it cannot be told; it can once it has been online"
	}
	return ""
}

// The sign-out's methods.
func urLogoutMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodLogoutReview,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reviewer, ok := target.(urLogoutReviewTarget)
				if !ok {
					return &urLogoutReviewReply{}, nil
				}
				review, names, err := reviewer.reviewLogout(ctx, call.NetworkId)
				if unknown := urLogoutUnknown(err); unknown != "" {
					return &urLogoutReviewReply{Unknown: unknown}, nil
				}
				if err != nil {
					return nil, err
				}
				return urLogoutReviewReplyOf(review, names), nil
			},
		},
		{
			Name:    urMethodLogout,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urLogoutParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return nil, target.logout(ctx, call.NetworkId, params, urCallPid(call))
			},
		},
	}
}

// A review as logout.review answers it, with the names the network's config gives its repos.
func urLogoutReviewReplyOf(review *sidecar.SidecarLogoutReview, names map[sidecar.Id]string) *urLogoutReviewReply {
	reply := &urLogoutReviewReply{Queued: review.Queued, ReviewSha256: review.ReviewSha256}
	for _, repo := range review.OnlyCopies {
		kind := strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(repo.Kind.String(), "REPO_KIND_")), "_", " ")
		reply.OnlyCopies = append(reply.OnlyCopies, &urLogoutRepo{RepoId: repo.RepoId.String(), Kind: kind, Name: names[repo.RepoId]})
	}
	for _, inbox := range review.Inboxes {
		reply.Inboxes = append(reply.Inboxes, inbox.Notice())
	}
	return reply
}

// Whether the review names anything to lose, or that it cannot tell.
func (self *urLogoutReviewReply) loses() bool {
	return 0 < len(self.OnlyCopies) || 0 < self.Queued || 0 < len(self.Inboxes) || self.Unknown != ""
}

// Whether changes wait to be sent now where none did in confirmed, which the person read.
func (self *urLogoutReviewReply) sending(confirmed *urLogoutReviewReply) bool {
	return 0 < self.Queued && confirmed.Queued == 0
}

// Whether everything this review loses is in confirmed, which the person read.
func (self *urLogoutReviewReply) within(confirmed *urLogoutReviewReply) bool {
	if self.Unknown != "" && confirmed.Unknown == "" || self.sending(confirmed) {
		return false
	}
	for _, repo := range self.OnlyCopies {
		if !slices.ContainsFunc(confirmed.OnlyCopies, func(known *urLogoutRepo) bool { return known.RepoId == repo.RepoId }) {
			return false
		}
	}
	return !slices.ContainsFunc(self.Inboxes, func(inbox string) bool { return !slices.Contains(confirmed.Inboxes, inbox) })
}

// Prints what the review loses and how to keep it, network being what the person names the network by, or empty.
func (self *urLogoutReviewReply) print(out io.Writer, network string) {
	if self.Unknown != "" {
		fmt.Fprintf(out, "  %s\n", self.Unknown)
	}
	if 0 < len(self.OnlyCopies) {
		option := ""
		if network != "" {
			option = " --network=" + network
		}
		fmt.Fprintf(out, "  this device holds the only copy of %d repo(s), which goes with it:\n", len(self.OnlyCopies))
		for _, repo := range self.OnlyCopies {
			if repo.Name == "" {
				fmt.Fprintf(out, "    %s, %s\n", repo.RepoId, repo.Kind)
			} else {
				fmt.Fprintf(out, "    %s (%s), %s\n", sidecar.HarnessSanitizeLine(repo.Name), repo.RepoId, repo.Kind)
			}
		}
		fmt.Fprintf(out, "  to move them to another device first: ur storage migrate%s\n", option)
		fmt.Fprintf(out, "  to save them first: ur storage export <dir>%s\n", option)
	}
	if 0 < self.Queued {
		fmt.Fprintf(out, "  %d change(s) written here have not reached the network's store and are lost with this device\n", self.Queued)
	}
	for _, inbox := range self.Inboxes {
		fmt.Fprintf(out, "  %s\n", inbox)
	}
}

// Shows the person what the sign-out loses and asks: about repos nobody else has a copy of, or a loss the device cannot
// tell, by itself, then about the sign-out.
func confirmUrLogout(cli *urCli, network string, review *urLogoutReviewReply) (bool, error) {
	if review.loses() {
		tty, err := cli.openTty()
		if err != nil {
			return false, fmt.Errorf("%w: %w", errUrNoTty, err)
		}
		review.print(tty, network)
		tty.Close()
	}
	question := ""
	switch {
	case 0 < len(review.OnlyCopies):
		question = fmt.Sprintf("lose the only copy of the %d repo(s) for good?", len(review.OnlyCopies))
	case review.Unknown != "":
		question = "go on without knowing what is lost?"
	}
	if question != "" {
		if confirmed, err := confirmOnTty(cli, question); err != nil || !confirmed {
			return false, err
		}
	}
	return confirmOnTty(cli, "sign this device out, remove its client and delete its keys for the network?")
}

// What signing out of network would lose now.
func reviewUrLogout(ctx context.Context, cli *urCli, network string) (*urLogoutReviewReply, error) {
	review := &urLogoutReviewReply{}
	if err := cli.callDaemon(ctx, urMethodLogoutReview, &urNetworkParams{Network: network}, false, review); err != nil {
		return nil, err
	}
	return review, nil
}

// reviewUrLogout once the person confirmed the review confirmed: changes written since then are given time to be sent.
func reviewUrLogoutAgain(ctx context.Context, cli *urCli, network string, confirmed *urLogoutReviewReply) (*urLogoutReviewReply, error) {
	ctxSend, cancel := context.WithTimeout(ctx, cli.settings.Logout.SendTimeout)
	defer cancel()
	for {
		review, err := reviewUrLogout(ctx, cli, network)
		if err != nil || !review.sending(confirmed) {
			return review, err
		}
		select {
		case <-ctxSend.Done():
			return review, ctx.Err()
		case <-time.After(cli.settings.Logout.SendPollInterval):
		}
	}
}

// Signs the device out of network by review, once confirm, which gets the reviews the person has not read, answers yes:
// confirmed is the one they have, nil for none. A sign-out the daemon refuses since its review no longer holds is
// reviewed again, and goes on without asking where nothing more would be lost, as when a waiting change was sent
// meanwhile. False where the person said no.
func signOutUrNetwork(ctx context.Context, cli *urCli, network string, confirmed *urLogoutReviewReply,
	confirm func(review *urLogoutReviewReply) (bool, error)) (bool, error) {
	review := confirmed
	for tryCount := 1; ; tryCount += 1 {
		var err error
		switch {
		case confirmed == nil:
			review, err = reviewUrLogout(ctx, cli, network)
		case 1 < tryCount:
			review, err = reviewUrLogoutAgain(ctx, cli, network, confirmed)
		}
		if err != nil {
			return false, err
		}
		if confirmed == nil || !review.within(confirmed) {
			if yes, err := confirm(review); err != nil || !yes {
				return false, err
			}
			confirmed = review
		}
		err = cli.callDaemon(ctx, urMethodLogout, &urLogoutParams{Network: network, ReviewSha256: review.ReviewSha256}, true, nil)
		if err == nil {
			return true, nil
		}
		if !isUrLogoutReviewStale(err) || cli.settings.Logout.TryCount <= tryCount {
			return false, err
		}
	}
}

// Whether the daemon refused a sign-out since what it would lose changed after its review.
func isUrLogoutReviewStale(err error) bool {
	rpcErr, ok := err.(*sidecar.DaemonRpcError)
	return ok && rpcErr.Code == sidecar.DaemonRpcFailed && rpcErr.Message == sidecar.ErrSidecarLogoutReviewStale.Error()
}

// ur logout: see the file header.
func runUrLogout(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	asked := false
	signedOut, err := signOutUrNetwork(ctx, cli, network, nil, func(review *urLogoutReviewReply) (bool, error) {
		if asked {
			cli.printf("what this device would lose has changed since you were asked\n")
		}
		asked = true
		return confirmUrLogout(cli, network, review)
	})
	if err != nil {
		return err
	}
	if !signedOut {
		cli.printf("nothing changed\n")
		return nil
	}
	cli.printf("logged out\n")
	return nil
}
