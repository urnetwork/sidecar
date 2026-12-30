// ur logout (§5.6, CORE-M2-07): signs this device's SidecarRevoke{removed} for one network and posts it, removes its
// client and wipes that network's state, in that order, leaving the instance's other networks running (CORE-M6-01).
// The network is --network, else the project's .ur, else the only one (§5.8). While the sign-out cannot land, as when
// api is out of reach, nothing is removed or wiped, and the next ur logout posts the same signed bytes.
//
// A device that holds the network's storage (owner decision 1187; the root's identity_logout_storage.go) says so first:
//
//	only this device uses it   what goes for good is named, and takes a yes of its own before the sign-out's. With --json,
//	                           or where there is no terminal, only --delete-storage says that yes
//	others use it              refused, naming the devices, and nothing changes. No flag overrides this
//	who uses it can't be read  a yes of its own leaves that storage on this device and signs out of everything else; with
//	                           --json, or no terminal, only --keep-unreadable-storage says it. ur storage kept lists it,
//	                           and ur storage kept delete deletes it for good (cmd_storage_kept.go)
//
// Neither flag stands for the other. logout.storage reads what is here, and changes nothing. The daemon reads it again as
// it signs out.
//
// Before the sign-out's own question it says what else goes with the device (identity_logout_review.go), as an app's
// own-device row does (sdk/sidecar_sign_out.go): each repo whose only copy it holds, with the move and the export that keep
// it, the changes it has not sent, and each shared inbox whose keys nobody else is known to hold, once it handed them to
// whoever lacks them. Only copies that the yes about the storage did not cover are asked about by themselves, and so is a
// device that cannot tell, locked or without a verified network. A review that fails ends the command. The sign-out names
// the review the person confirmed, and the daemon refuses one that no longer holds, so nobody confirms a loss they were
// not shown: ur then reviews again, and asks again where more would be lost. A flag's yes covers the storage and what
// can't be told of it; a shared inbox whose keys nobody else holds is other people's mail, and takes a person's yes at a
// terminal.
//
// Before the first question it also says what goes with the keys here: what is stored with URnetwork, where no other
// device of the person holds them (owner decisions 1167 and 1171). The daemon takes the call as the person's own yes,
// a Confirm method's, which a process below an agent's harness can't give (caller_harness.go).

package cli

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

// The control methods of a sign-out: what it means for the storage on this device, what it would lose, and the act.
const (
	urMethodLogout        = "logout"
	urMethodLogoutStorage = "logout.storage"
	urMethodLogoutReview  = "logout.review"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "logout",
		usage:   "  ur logout [--delete-storage | --keep-unreadable-storage] [--json] [--network=<name>]",
		summary: "sign this device out of a network, remove its client and wipe its network state",
		run:     runUrLogout,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urLogoutStorageMethods, urLogoutMethods)
}

var (
	// The storage would go for good, and nobody said yes to that.
	errUrLogoutUnasked = errors.New("signing out deletes the storage on this device for good, so nothing was changed: --delete-storage says yes to that")
	// The storage can't be read, and nobody said yes to leaving it here.
	errUrLogoutUnread = errors.New("the storage on this device can't be read, so nothing was changed: --keep-unreadable-storage signs out and leaves it here")
	// It can't be read because it is being moved.
	errUrLogoutMoving = errors.New("the storage on this device is being moved, so nothing was changed: run this again once that's finished (ur storage migrate shows a move that waits for you)")
)

// logout's params.
type urLogoutParams struct {
	Network string `json:"network,omitempty"`
	// The review the person confirmed; empty where it said that nothing can be told.
	ReviewSha256 string `json:"review_sha256,omitempty"`
	// the person said yes to losing the storage this device alone uses
	DeleteStorage bool `json:"delete_storage,omitempty"`
	// the person said yes to leaving storage here that can't be read
	KeepUnreadableStorage bool `json:"keep_unreadable_storage,omitempty"`
}

// ur logout --json's answer.
type urLogoutReply struct {
	LoggedOut bool `json:"logged_out"`
	// some of the network's data is still on this device, and goes by itself
	ErasePending bool                          `json:"erase_pending,omitempty"`
	Storage      *sidecar.SidecarLogoutStorage `json:"storage"`
}

// A target that can say what a sign-out means for the storage on this device.
type urLogoutStorageTarget interface {
	logoutStorage(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutStorage, error)
}

func urLogoutStorageMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	networks, ok := target.(urLogoutStorageTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name:    urMethodLogoutStorage,
		Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return networks.logoutStorage(ctx, call.NetworkId)
		},
	}}
}

// See urLogoutStorageTarget.
func (self *urDaemonNetwork) logoutStorage(ctx context.Context, networkId sidecar.Id) (*sidecar.SidecarLogoutStorage, error) {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	return running.LogoutStorage(ctx)
}

// What a person reads of the storage that a sign-out would delete, a line each.
func urLogoutLossLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := []string{"Only this device uses this network's storage, " + urStorageSizeText(storage.StoreByteCount) + "."}
	if storage.Removed {
		lines = urLogoutRemovedLines(storage)
	}
	if held := urStorageHeldText(storage); held != "" {
		lines = append(lines, strings.TrimSpace(held))
	}
	lines = append(lines, "Signing out deletes it for good: files, mail, saved logins and sessions. URnetwork has no copy.")
	if storage.Removed {
		lines = append(lines, "To save it first: ur storage export <dir>")
	}
	return lines
}

// Whose word the removal of this device is, what it still has, and who else used it, a line each.
func urLogoutRemovedLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := []string{"This device was removed from your network and still has the storage it kept, " + urStorageSizeText(storage.StoreByteCount) + "."}
	if storage.RemovedByServers {
		lines = []string{
			"URnetwork says that this device was removed from your network. Its own records don't say so.",
			"It still has the storage it kept, " + urStorageSizeText(storage.StoreByteCount) + ".",
		}
	}
	lines = append(lines, "If another device went on with your storage, it doesn't have what was saved only here.")
	if 0 < len(storage.Others) {
		lines = append(lines, "Others used the storage on this device too, and what they saved only here is deleted with it:")
		lines = append(lines, urLogoutOtherLines(storage)...)
	}
	return lines
}

// What a storage has, a sentence with a space after it, and "" where it has nothing to name.
func urStorageHeldText(storage *sidecar.SidecarLogoutStorage) string {
	held := []string{}
	for _, kind := range []struct {
		count int
		one   string
		many  string
	}{
		{storage.FolderCount, "folder of files", "folders of files"},
		{storage.MailboxCount, "mailbox", "mailboxes"},
		{storage.VaultCount, "vault of saved logins", "vaults of saved logins"},
	} {
		if kind.count == 1 {
			held = append(held, "1 "+kind.one)
		} else if 1 < kind.count {
			held = append(held, fmt.Sprintf("%d %s", kind.count, kind.many))
		}
	}
	if len(held) == 0 {
		return ""
	}
	return "It has " + strings.Join(held, ", ") + ". "
}

// Who else uses the storage, a line each, and what the person can do.
func urLogoutSharedLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := append([]string{"Others use the storage on this device:"}, urLogoutOtherLines(storage)...)
	return append(lines, "While they do, this device has to stay signed in, or give its storage to another device first: ur storage move",
		"If a device of yours is gone, remove it: ur devices revoke <device>")
}

// Each of the storage's others, a line each.
func urLogoutOtherLines(storage *sidecar.SidecarLogoutStorage) []string {
	lines := []string{}
	for _, other := range storage.Others {
		switch {
		case other.SidecarId == (sidecar.Id{}):
			lines = append(lines, fmt.Sprintf("  person %s", other.MemberId))
		case other.Name != "":
			lines = append(lines, fmt.Sprintf("  device %s (%s)", urSearchSafe(other.Name), other.SidecarId))
		default:
			lines = append(lines, fmt.Sprintf("  device %s", other.SidecarId))
		}
	}
	return lines
}

// What logout.review answers: what a sign-out would lose now.
type urLogoutReviewReply struct {
	// The repos whose only copy this device holds.
	OnlyCopies []*urLogoutRepo `json:"only_copies,omitempty"`
	// How many changes written here have not reached the network's store.
	Queued int `json:"queued,omitempty"`
	// Each shared inbox whose keys may go with this device, in words for the person.
	Inboxes []string `json:"inboxes,omitempty"`
	// The same inboxes for an app, which words each in the person's language.
	InboxRows []*sidecar.InboxKeysAnswer `json:"inbox_rows,omitempty"`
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

// What the daemon signs out: a Sidecar. The daemon ends what else it runs of the network, and the erase after it.
type urLogoutSidecar interface {
	BeginLogoutReviewed(ctx context.Context, args *sidecar.SidecarLogoutArgs) (sidecar.Id, error)
	BeginLogout(ctx context.Context, args *sidecar.SidecarLogoutArgs) (sidecar.Id, error)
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
// ErrSidecarErasePending is a sign-out that stands, whose erase the daemon goes on with.
func signUrOut(ctx context.Context, running urLogoutSidecar, params *urLogoutParams, under bool) error {
	if under {
		return errUrCallerUnderHarness
	}
	args := &sidecar.SidecarLogoutArgs{
		ReviewSha256: params.ReviewSha256, Origin: sidecar.SidecarActConfirmed,
		DeleteStorage: params.DeleteStorage, KeepUnreadableStorage: params.KeepUnreadableStorage,
	}
	_, err := running.BeginLogoutReviewed(ctx, args)
	if params.ReviewSha256 == "" && urLogoutUnknown(err) != "" {
		_, err = running.BeginLogout(ctx, args)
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
				if err := decodeUrParams(call, params); err != nil || params.DeleteStorage && params.KeepUnreadableStorage {
					return nil, errors.New("logout takes a network, its review, and one of delete_storage and keep_unreadable_storage")
				}
				return nil, target.logout(ctx, call.NetworkId, params, urCallPid(call))
			},
		},
	}
}

// A review as logout.review answers it, with the names the network's config gives its repos.
func urLogoutReviewReplyOf(review *sidecar.SidecarLogoutReview, names map[sidecar.Id]string) *urLogoutReviewReply {
	reply := &urLogoutReviewReply{Queued: review.Queued, InboxRows: sidecar.InboxKeysAnswersOf(review.Inboxes), ReviewSha256: review.ReviewSha256}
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

// How the person already answered before the review's own questions.
type urLogoutAnswered struct {
	// a yes to losing or leaving the storage here, which covers the only copies in it
	storage bool
	// that yes came by a flag, which also covers what can't be told and the sign-out itself
	flagged bool
	// where a flagged sign-out's losses are printed
	out io.Writer
}

// Shows the person what the sign-out loses and asks: about repos nobody else has a copy of, or a loss the device cannot
// tell, by itself, then about the sign-out. A flag answers all of it but the shared inboxes, whose mail is other
// people's too.
func confirmUrLogout(cli *urCli, network string, review *urLogoutReviewReply, answered *urLogoutAnswered) (bool, error) {
	if answered.flagged {
		if review.loses() {
			review.print(answered.out, network)
		}
		if len(review.Inboxes) == 0 {
			return true, nil
		}
		return confirmOnTty(cli, "sign this device out although nobody else is known to hold the keys of the above?")
	}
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
	case 0 < len(review.OnlyCopies) && !answered.storage:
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

// Signs the device out of params' network by review, with the yeses about the storage that params holds, once confirm, which gets the reviews the person has not read, answers yes:
// confirmed is the one they have, nil for none. A sign-out the daemon refuses since its review no longer holds is
// reviewed again, and goes on without asking where nothing more would be lost, as when a waiting change was sent
// meanwhile. False where the person said no.
func signOutUrNetwork(ctx context.Context, cli *urCli, params *urLogoutParams, confirmed *urLogoutReviewReply,
	confirm func(review *urLogoutReviewReply) (bool, error)) (bool, error) {
	network, review := params.Network, confirmed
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
		err = cli.callDaemon(ctx, urMethodLogout, &urLogoutParams{
			Network: network, ReviewSha256: review.ReviewSha256,
			DeleteStorage: params.DeleteStorage, KeepUnreadableStorage: params.KeepUnreadableStorage,
		}, true, nil)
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
	network := urOptionString(options, "--network")
	params := &urLogoutParams{Network: network, DeleteStorage: urOptionBool(options, "--delete-storage"),
		KeepUnreadableStorage: urOptionBool(options, "--keep-unreadable-storage")}
	asJson, flagged := urOptionBool(options, "--json"), params.DeleteStorage || params.KeepUnreadableStorage
	storage, erasePending := &sidecar.SidecarLogoutStorage{}, false
	if err := cli.callDaemon(ctx, urMethodLogoutStorage, &urNetworkParams{Network: network}, false, storage); err != nil {
		return err
	}
	answer := func(loggedOut bool, err error) error {
		if !asJson {
			return err
		}
		encoded, encodeErr := urSearchJson(&urLogoutReply{LoggedOut: loggedOut, ErasePending: erasePending, Storage: storage})
		if encodeErr == nil {
			_, encodeErr = cli.stdout.Write(encoded)
		}
		return errors.Join(err, encodeErr)
	}
	say := func(lines []string) {
		if asJson {
			return
		}
		for _, line := range lines {
			cli.printf("%s\n", line)
		}
	}
	// the yes that the storage takes by itself: the flag's, or the terminal's
	var yes *bool
	var lines []string
	question, unasked := "", error(nil)
	switch storage.State {
	case sidecar.SidecarLogoutStorageNone:
	case sidecar.SidecarLogoutStorageOwn:
		yes, lines, unasked = &params.DeleteStorage, urLogoutLossLines(storage), errUrLogoutUnasked
		question = "delete the storage on this device for good?"
	case sidecar.SidecarLogoutStorageShared:
		say(urLogoutSharedLines(storage))
		return answer(false, sidecar.ErrSidecarLogoutStorageShared)
	default:
		yes, unasked = &params.KeepUnreadableStorage, errUrLogoutUnread
		lines = []string{"The storage on this device can't be read. It stays here, and other devices of your network may still need it."}
		if storage.Moving {
			unasked = errUrLogoutMoving
			lines = []string{"Your storage is being moved. This device can leave your network once that's finished. If you sign out now, it stays here, and other devices of your network may still need it."}
		}
		question = "sign out and leave that storage on this device?"
	}
	if yes != nil && !*yes && (asJson || flagged) {
		return answer(false, unasked)
	}
	if loss := urLogoutKeyLoss(ctx, cli, network); loss != "" {
		if asJson {
			// stdout is the answer's alone
			fmt.Fprintln(cli.stderr, loss)
		}
		say([]string{loss})
	}
	if yes != nil && !*yes {
		say(lines)
		confirmed, err := confirmOnTty(cli, question)
		if errors.Is(err, errUrNoTty) {
			return errors.Join(unasked, err)
		}
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		*yes = true
	}
	if !flagged && !asJson {
		sayUrUnsavedWork(ctx, cli, network)
	}
	// with --json stdout is the answer's alone
	answered := &urLogoutAnswered{storage: yes != nil, flagged: flagged, out: cli.printed()}
	if asJson {
		answered.out = cli.stderr
	}
	asked := false
	signedOut, err := signOutUrNetwork(ctx, cli, params, nil, func(review *urLogoutReviewReply) (bool, error) {
		if asked {
			fmt.Fprintln(answered.out, "what this device would lose has changed since you were asked")
		}
		asked = true
		return confirmUrLogout(cli, network, review, answered)
	})
	// this device is signed out by then
	if erasePending = isUrErasePending(err); err != nil && !erasePending {
		return err
	}
	if !signedOut && !erasePending {
		if !asJson {
			cli.printf("nothing changed\n")
		}
		return answer(false, nil)
	}
	if !asJson {
		cli.printf("logged out\n")
	}
	if erasePending {
		fmt.Fprintln(cli.stderr, "Some of the network's data is still being erased from this device. If ur ends before that is done, it goes when ur starts again.")
	}
	return answer(true, nil)
}

// What goes for good with the keys on this device, "" where another device of the person has them too. A list that can't be
// read is said as what may be lost: a sign-out goes on without it, since a device that api ended doesn't answer that call.
func urLogoutKeyLoss(ctx context.Context, cli *urCli, network string) string {
	devices := &sidecar.DaemonDevicesListReply{}
	err := cli.callDaemon(ctx, sidecar.DaemonMethodDevicesList, &sidecar.DaemonDevicesListParams{Network: network}, false, devices)
	const lost = "your mail, saved logins, sessions and files in this network are lost for good, unless you have a recovery code"
	if err != nil {
		return "If this is your only device in the network, " + lost + "."
	}
	if slices.ContainsFunc(devices.Devices, func(device *sidecar.DaemonDevice) bool {
		// a browser's and an ephemeral machine's keys end with them
		return !device.This && !device.Ephemeral && !device.ReadOnly && device.State == sidecar.MemberDeviceLive
	}) {
		return ""
	}
	return "This is your only device in the network. Its keys are the only ones: without them " + lost + "."
}
