// What removed devices had deleted of the person's logins and mail, and nobody can check (DESIGN-UI.md D-UI-102; the apps'
// "Deletions to check"):
//
//	ur mail deletions [--json] [--network=<net>]
//	    one line for each removed device, with how much it had deleted. All of it is still there
//	ur mail deletions delete <device> [--network=<net>]
//	    deletes all of one device's for good, asked on /dev/tty and then by the computer's unlock
//	ur mail deletions keep <device> [--network=<net>]
//	    keeps it, asked on /dev/tty: this computer doesn't ask about it again
//
// They call the daemon methods a desktop app calls (mail_unchecked_daemon.go), which refuse an agent and ask for the
// unlock. What is sent is the answer to exactly what the question named: a list that changed meanwhile is refused.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The usage of the commands above, which cmd_mail.go's holds.
const urMailDeletionsUsage = "  ur mail deletions [--json] [--network=<net>]\n" +
	"  ur mail deletions delete <device> [--network=<net>]\n" +
	"  ur mail deletions keep <device> [--network=<net>]"

// The list isn't the one the person answered.
var errUrMailDeletionsChanged = errors.New("this list changed, and nothing was deleted: ur mail deletions shows it again")

func runUrMailDeletions(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urOwnScope(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	reviews, err := urMailDeletions(ctx, cli, scope)
	if err != nil {
		return err
	}
	switch {
	case urOptionBool(options, "delete"):
		return answerUrMailDeletions(ctx, cli, scope, reviews, urOptionString(options, "<device>"), sidecar.MailUncheckedDelete)
	case urOptionBool(options, "keep"):
		return answerUrMailDeletions(ctx, cli, scope, reviews, urOptionString(options, "<device>"), sidecar.MailUncheckedKeep)
	case urOptionBool(options, "--json"):
		return printUrMailJson(cli, &sidecar.DaemonMailUncheckedReply{Reviews: reviews})
	case len(reviews) == 0:
		cli.printf("no removed device had deleted anything that waits for your answer\n")
		return nil
	}
	cli.printf("Devices you removed had deleted these. URnetwork can't tell whether you wanted that, so nothing is gone yet.\n")
	for _, review := range reviews {
		cli.printf("%s: %s\n", urMailDeletionsDevice(reviews, review), urMailDeletionsWords(review))
	}
	cli.printf("ur mail deletions delete <device> deletes them for good, and ur mail deletions keep <device> keeps them\n")
	return nil
}

// What the daemon lists. It takes the person's own call alone, and asks for no unlock.
func urMailDeletions(ctx context.Context, cli *urCli, scope *sidecar.MemberReviewScope) ([]*sidecar.MailUncheckedReview, error) {
	reply := &sidecar.DaemonMailUncheckedReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailUnchecked, &sidecar.DaemonMailUncheckedParams{MemberReviewScope: *scope}, true, reply); err != nil {
		return nil, err
	}
	if reply.Refused != "" {
		return nil, urMailDeletionsRefused("nothing was listed", reply)
	}
	reviews := []*sidecar.MailUncheckedReview{}
	for _, review := range reply.Reviews {
		if review != nil {
			reviews = append(reviews, review)
		}
	}
	return reviews, nil
}

// Asks about the one device that name means, and sends the answer.
func answerUrMailDeletions(ctx context.Context, cli *urCli, scope *sidecar.MemberReviewScope, reviews []*sidecar.MailUncheckedReview, name string, answer sidecar.MailUncheckedAnswer) error {
	review, err := urMailDeletionsOf(reviews, name)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("%s that %s had deleted", urMailDeletionsWords(review), urMailDeletionsDevice(reviews, review))
	question := fmt.Sprintf("Delete %s? They are deleted for good on all your devices, and this can't be undone.", what)
	if answer == sidecar.MailUncheckedKeep {
		question = fmt.Sprintf("Keep %s? This computer won't ask about them again.", what)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params := &sidecar.DaemonMailUncheckedAnswerParams{MemberReviewScope: *scope, SidecarId: review.SidecarId, Review: review.Review, Answer: answer}
	reply := &sidecar.DaemonMailUncheckedReply{}
	if answer == sidecar.MailUncheckedKeep {
		err = cli.callDaemon(ctx, sidecar.DaemonMethodMailUncheckedAnswer, params, true, reply)
	} else {
		err = cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodMailUncheckedAnswer, params, reply)
	}
	switch {
	case err != nil && answer == sidecar.MailUncheckedDelete:
		return urAnswerLost(err, "ur mail deletions shows what is left")
	case err != nil:
		return err
	case reply.Refused == sidecar.PersonUnlockChanged:
		return &urExitError{code: urExitFailed, err: errUrMailDeletionsChanged}
	case reply.Refused != "":
		return urMailDeletionsRefused("nothing was deleted", reply)
	case reply.Answered == nil:
		return errors.New("it isn't known what was done: ur mail deletions shows what is left")
	case answer == sidecar.MailUncheckedKeep:
		cli.printf("kept: this computer won't ask about them again\n")
		return nil
	}
	answered := reply.Answered
	cli.printf("deleted for good: %s\n", urMailDeletionsCounts(answered.LoginCount, "", answered.MessageCount))
	if 0 < answered.LoginLeftCount || 0 < answered.MessageLeftCount {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("%s could not be deleted yet: ur mail deletions still lists them",
			urMailDeletionsCounts(answered.LoginLeftCount, "", answered.MessageLeftCount))}
	}
	return nil
}

// err of a daemon call that deletes, with what it leaves open: where no answer was read, it may have been done all the same,
// and look says which command shows that. The daemon's own refusal, and a daemon that never ran, leave nothing open.
func urAnswerLost(err error, look string) error {
	rpcErr, noDaemon := (*sidecar.DaemonRpcError)(nil), (*urNoDaemonError)(nil)
	if errors.As(err, &rpcErr) || errors.As(err, &noDaemon) {
		return err
	}
	return fmt.Errorf("%w. It may have been done all the same: %s", err, look)
}

// Why the daemon did nothing, as the person reads it.
func urMailDeletionsRefused(what string, reply *sidecar.DaemonMailUncheckedReply) error {
	words := urUnlockRefusalWords(&sidecar.DaemonMailSecretReply{Refused: reply.Refused, LostNetworkId: reply.LostNetworkId})
	return &urExitError{code: urExitFailed, err: errors.New(what + ": " + words)}
}

// The one device that name means: its name or its whole id, in either form. The start of an id means none, since the
// answer deletes for good.
func urMailDeletionsOf(reviews []*sidecar.MailUncheckedReview, name string) (*sidecar.MailUncheckedReview, error) {
	matches := []*sidecar.MailUncheckedReview{}
	for _, review := range reviews {
		if sidecar.ToolIdNames(name, review.SidecarId) || review.Device != "" && strings.EqualFold(sidecar.HarnessSanitizeLine(review.Device), name) {
			matches = append(matches, review)
		}
	}
	switch len(matches) {
	case 0:
		return nil, errors.New("no removed device of that name had deleted anything that waits for your answer: ur mail deletions lists them")
	case 1:
		return matches[0], nil
	}
	ids := []string{}
	for _, review := range matches {
		ids = append(ids, review.SidecarId.String())
	}
	return nil, fmt.Errorf("more than one removed device is called that: name one by its id, %s", strings.Join(ids, " or "))
}

// review's device as the list and the question name it: its name, with its id where another in the list has the same one,
// or that alone where it has none.
func urMailDeletionsDevice(reviews []*sidecar.MailUncheckedReview, review *sidecar.MailUncheckedReview) string {
	id := review.SidecarId.String()
	name := sidecar.HarnessSanitizeLine(review.Device)
	if strings.TrimSpace(name) == "" {
		return id
	}
	for _, other := range reviews {
		if other.SidecarId != review.SidecarId && strings.EqualFold(sidecar.HarnessSanitizeLine(other.Device), name) {
			return fmt.Sprintf("%s (%s)", name, id)
		}
	}
	return name
}

// How much review holds, with the names of the first logins.
func urMailDeletionsWords(review *sidecar.MailUncheckedReview) string {
	names := []string{}
	for _, name := range review.LoginNames {
		names = append(names, sidecar.HarnessSanitizeLine(name))
	}
	named := strings.Join(names, ", ")
	if 0 < len(names) && 0 < review.LoginMoreCount {
		named += fmt.Sprintf(" and %d more", review.LoginMoreCount)
	}
	return urMailDeletionsCounts(review.LoginCount, named, review.MessageCount)
}

// Counts of logins and messages as words. named goes in brackets after the logins, "" for none.
func urMailDeletionsCounts(loginCount int, named string, messageCount int) string {
	count := func(count int, one string) string {
		if count == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", count, one)
	}
	logins := count(loginCount, "login")
	if named != "" {
		logins += " (" + named + ")"
	}
	switch {
	case messageCount == 0:
		return logins
	case loginCount == 0:
		return count(messageCount, "message")
	}
	return logins + " and " + count(messageCount, "message")
}
