// A person's saved logins in a terminal, beside ur burner password (burner_password_cmd.go), as a category's page in the
// apps has them (§15.8, §15.9; DESIGN-UI.md B7):
//
//	ur burner logins [--json] [--network=<net>]
//	    each login, with what it holds and never the value
//	ur burner password <login> --new [--length=<n>] [--network=<net>]
//	    draws a password, saves it in the login and shows it on the terminal. The old one goes into the login's notes
//	ur burner rotate <burner> [--stop-now] [--network=<net>]
//	    gives a category a new address. The old one receives for a while longer, or burns now
//	ur burner moved <login> [--network=<net>]
//	    says that a login's site was given its category's address now: the login moves to it, and its user name with it
//	    where that was the address before
//	ur burner done <login> [--network=<net>]
//	    ends a login: leaves its site's lists, burns its address where no other login uses it, and puts it in Trash. Shown
//	    first, asked on /dev/tty, and done after the computer's unlock
//	ur burner trash [--json] [--network=<net>]
//	ur burner put-back <login> [--network=<net>]
//	    the logins in Trash, and one of them put back
//
// Every step is the daemon's own method for the apps, so what a person may see and change is decided there.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urBurnerLoginUsage = "  ur burner rotate <burner> [--stop-now] [--network=<net>]\n" +
	"  ur burner logins [--json] [--network=<net>]\n" +
	"  ur burner password <login> --new [--length=<n>] [--network=<net>]\n" +
	"  ur burner moved <login> [--network=<net>]\n" +
	"  ur burner done <login> [--network=<net>]\n" +
	"  ur burner trash [--json] [--network=<net>]\n" +
	"  ur burner put-back <login> [--network=<net>]" + urBurnerBrowsersUsage

// The apps' length for a new password (sdk's PasswordLength).
const urBurnerPasswordLength = 24

// Every class a new password is drawn from, as the apps draw one.
var urBurnerPasswordClasses = []string{"lowercase", "uppercase", "digits", "symbols"}

// Runs a command of urBurnerLoginUsage, false for any other.
func runUrBurnerLogins(ctx context.Context, cli *urCli, options docopt.Opts) (bool, error) {
	switch {
	case urOptionBool(options, "browsers"):
		return true, runUrBurnerBrowsers(ctx, cli, options)
	case urOptionBool(options, "logins"):
		return true, runUrBurnerLoginList(ctx, cli, options)
	case urOptionBool(options, "password") && urOptionBool(options, "--new"):
		return true, runUrBurnerNewPassword(ctx, cli, options)
	case urOptionBool(options, "rotate"):
		return true, runUrBurnerRotate(ctx, cli, options)
	case urOptionBool(options, "moved"):
		return true, runUrBurnerMoved(ctx, cli, options)
	case urOptionBool(options, "done"):
		return true, runUrBurnerDone(ctx, cli, options)
	case urOptionBool(options, "trash"):
		return true, runUrBurnerTrash(ctx, cli, options)
	case urOptionBool(options, "put-back"):
		return true, runUrBurnerPutBack(ctx, cli, options)
	}
	return false, nil
}

func runUrBurnerLoginList(ctx context.Context, cli *urCli, options docopt.Opts) error {
	logins := &urMailVaultListReply{}
	if err := cli.callDaemon(ctx, urMethodMailVaultList, &urMailAppParams{Network: urOptionString(options, "--network")}, true, logins); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, logins)
	}
	if len(logins.Entries) == 0 {
		cli.printf("no logins\n")
	}
	for _, login := range logins.Entries {
		holds := []string{}
		for _, held := range []struct {
			name string
			has  bool
		}{{"password", login.HasPassword}, {"code", login.HasTotp}, {"notes", login.HasNotes}, {"passkey", login.Passkey != nil}} {
			if held.has {
				holds = append(holds, held.name)
			}
		}
		line := fmt.Sprintf("%s  %s  %s", login.EntryId, urBurnerLoginName(login), login.Address)
		if login.State != "live" {
			line += "  " + login.State
		}
		if 0 < len(holds) {
			line += "  (" + strings.Join(holds, ", ") + ")"
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	return nil
}

// What a login is called: its title, else its user name.
func urBurnerLoginName(login *urMailVaultEntry) string {
	if login.Title != "" {
		return login.Title
	}
	return login.Username
}

func runUrBurnerNewPassword(ctx context.Context, cli *urCli, options docopt.Opts) error {
	length := urBurnerPasswordLength
	if text := urOptionString(options, "--length"); text != "" {
		bounds := sidecar.DefaultMailPasswordSettings()
		asked, err := strconv.Atoi(text)
		if err != nil || asked < bounds.MinLength || bounds.MaxLength < asked {
			return fmt.Errorf("--length takes a number from %d to %d", bounds.MinLength, bounds.MaxLength)
		}
		length = asked
	}
	network := urOptionString(options, "--network")
	login, err := urBurnerLogin(ctx, cli, network, urOptionString(options, "<login>"))
	if err != nil {
		return err
	}
	scope, err := urOwnScope(ctx, cli, network)
	if err != nil {
		return err
	}
	name := sidecar.HarnessSanitizeLine(urBurnerLoginName(login))
	question := fmt.Sprintf("Save a new password for %s?", name)
	if login.HasPassword {
		question = fmt.Sprintf("Save a new password for %s? The old password goes into its notes, with today's date.", name)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	drawn := &sidecar.DaemonMailSecretReply{}
	err = cli.callDaemon(ctx, sidecar.DaemonMethodMailPasswordGenerate, &sidecar.DaemonMailPasswordGenerateParams{
		MemberReviewScope: *scope, Length: length, Classes: urBurnerPasswordClasses,
	}, true, drawn)
	defer clear(drawn.Value)
	if err != nil {
		return err
	}
	if drawn.Refused != "" || len(drawn.Value) == 0 {
		return urBurnerRefused(drawn.Refused, drawn.LostNetworkId)
	}
	if err := saveUrBurnerPassword(ctx, cli, network, scope, login, string(drawn.Value)); err != nil {
		return err
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("the new password is saved: ur burner password shows it. %w", err)
	}
	defer tty.Close()
	shown := urTerminalBytes(drawn.Value)
	defer clear(shown)
	if _, err := tty.Write(shown); err != nil {
		return err
	}
	cli.printf("saved. Now change it at %s\n", name)
	return nil
}

// Puts password into login, whose old one the daemon keeps in its history and its notes.
func saveUrBurnerPassword(ctx context.Context, cli *urCli, network string, scope *sidecar.MemberReviewScope, login *urMailVaultEntry, password string) error {
	if !login.HasPassword {
		return cli.callDaemon(ctx, urMethodMailVaultPut, &urMailVaultPutParams{Network: network, EntryId: login.EntryId, Password: &password}, true, &urMailVaultEntryReply{})
	}
	reply := &sidecar.DaemonMailPasswordRotateReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailPasswordRotate, &sidecar.DaemonMailPasswordRotateParams{
		MemberReviewScope: *scope, EntryId: *login.EntryId, Password: password,
		Note: "Old password, replaced " + time.Now().Format(time.DateOnly) + ":",
	}, true, reply); err != nil {
		return err
	}
	if reply.Refused != "" {
		return urBurnerRefused(reply.Refused, reply.LostNetworkId)
	}
	return nil
}

// Why the daemon changed nothing, as the person reads it.
func urBurnerRefused(refused sidecar.PersonUnlockReason, lost *sidecar.Id) error {
	return &urExitError{code: urExitFailed, err: errors.New("nothing changed: " + urUnlockRefusalWords(&sidecar.DaemonMailSecretReply{Refused: refused, LostNetworkId: lost}))}
}

func runUrBurnerRotate(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urBurnerParams{
		Network: urOptionString(options, "--network"), Burner: urOptionString(options, "<burner>"), StopNow: urOptionBool(options, "--stop-now"),
	}
	name := sidecar.HarnessSanitizeLine(params.Burner)
	question := fmt.Sprintf("Give %s a new address? The old one keeps receiving for %d days. Mail already here stays.",
		name, int(sidecar.DefaultMailBurnerSettings().RotationKeep/(24*time.Hour)))
	if params.StopNow {
		question = fmt.Sprintf("Give %s a new address and burn the old one now? Mail to the old one will bounce, and you can't undo this.", name)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urBurnerReply{}
	where, err := callUrApproved(ctx, cli, func() (*sidecar.Id, error) {
		*reply = urBurnerReply{}
		err := cli.callDaemon(ctx, urMethodBurnerRotate, params, true, reply)
		return reply.ApprovalId, err
	})
	if err != nil {
		return err
	}
	if where != "" {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("the new address waits for approval: run %s, then this command again", where)}
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(reply.Address))
	previous := sidecar.HarnessSanitizeLine(reply.PreviousAddress)
	if params.StopNow {
		cli.printf("%s is burned: its mail is refused from now on\n", previous)
	} else {
		cli.printf("%s receives until %s, then is burned\n", previous, time.UnixMilli(reply.EndsMs).UTC().Format(time.DateOnly))
	}
	fmt.Fprintf(cli.stderr, "Change your address at the sites that use %s, then say so for each: ur burner moved <login>.\n", previous)
	return nil
}

func runUrBurnerMoved(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	login, err := urBurnerLogin(ctx, cli, network, urOptionString(options, "<login>"))
	if err != nil {
		return err
	}
	burners := &urBurnerListReply{}
	if err := cli.callDaemon(ctx, urMethodBurnerList, &urBurnerParams{Network: network}, false, burners); err != nil {
		return err
	}
	address := urBurnerAddressNow(burners.Burners, login.Address)
	if address == "" {
		return errors.New("this login's address is not one of a category that has a new one")
	}
	put := &urMailVaultPutParams{Network: network, EntryId: login.EntryId, Address: &address}
	if strings.EqualFold(login.Username, login.Address) {
		put.Username = &address
	}
	if err := cli.callDaemon(ctx, urMethodMailVaultPut, put, true, &urMailVaultEntryReply{}); err != nil {
		return err
	}
	cli.printf("%s\n", sidecar.HarnessSanitizeLine(urBurnerLoginName(login)+" has "+address))
	return nil
}

// The address that the category of address, name@label.zone, has now, "" where
// address is that one already or no category's.
func urBurnerAddressNow(burners []*urBurnerItem, address string) string {
	_, domain, _ := strings.Cut(address, "@")
	label, zone, _ := strings.Cut(strings.ToLower(domain), ".")
	byLabel := map[string]*urBurnerItem{}
	for _, burner := range burners {
		byLabel[burner.Label] = burner
	}
	burner := byLabel[label]
	if burner == nil || zone == "" {
		return ""
	}
	name := burner.Name
	// bounded, so that records that name each other end
	for range burners {
		next := byLabel[burner.Successor]
		if next == nil || next.Predecessor != burner.Label {
			break
		}
		burner = next
		if burner.Name != "" {
			name = burner.Name
		}
	}
	if burner.Label == label || name == "" {
		return ""
	}
	return name + "@" + burner.Label + "." + zone
}

// The steps of a login's end as they came out.
func printUrLoginEnd(cli *urCli, state *sidecar.MailLoginEndState) {
	switch {
	case state.Unsubscribe == sidecar.MailLoginEndDone:
		cli.printf("unsubscribed from its lists\n")
	case state.Unsubscribe == sidecar.MailLoginEndFailed && state.UnsubscribeReason == sidecar.MailLoginEndRefused:
		cli.printf("a list refused to unsubscribe you\n")
	case state.Unsubscribe == sidecar.MailLoginEndFailed && state.UnsubscribeReason == sidecar.MailLoginEndNoAnswer:
		cli.printf("a list didn't answer, so you may still be subscribed\n")
	case state.Unsubscribe == sidecar.MailLoginEndFailed:
		cli.printf("couldn't reach a list, so you're still subscribed\n")
	}
	switch state.Burn {
	case sidecar.MailLoginEndDone:
		cli.printf("address burned\n")
	case sidecar.MailLoginEndFailed:
		cli.printf("couldn't burn the address. The login stays until it's burned\n")
	}
	switch state.Delete {
	case sidecar.MailLoginEndDone:
		cli.printf("login in Trash for 30 days: ur burner put-back takes it out\n")
	case sidecar.MailLoginEndFailed:
		cli.printf("couldn't move the login to Trash\n")
	}
}

func runUrBurnerDone(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	login, err := urBurnerLogin(ctx, cli, network, urOptionString(options, "<login>"))
	if err != nil {
		return err
	}
	scope, err := urOwnScope(ctx, cli, network)
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonMailLoginEndReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailLoginEndReview, &sidecar.DaemonMailLoginParams{MemberReviewScope: *scope, EntryId: *login.EntryId}, true, reply); err != nil {
		return err
	}
	if reply.Refused != "" {
		return urBurnerRefused(reply.Refused, reply.LostNetworkId)
	}
	review := reply.Review
	if review == nil || review.EntryId != *login.EntryId || review.Review == "" {
		return errors.New("the daemon answered no review of this login")
	}
	var text strings.Builder
	line := func(format string, values ...any) {
		text.WriteString(sidecar.HarnessSanitizeLine(fmt.Sprintf(format, values...)))
		text.WriteByte('\n')
	}
	if 0 < review.ListCount {
		line("Unsubscribe from %s's lists: %d", review.Site, review.ListCount)
	}
	burns := review.State.Burn != sidecar.MailLoginEndSkipped && review.State.Burn != sidecar.MailLoginEndDone
	if burns {
		line("Burn %s. Its mail will bounce, and you can't undo this", review.Address)
	} else if 0 < len(review.KeptFor) {
		line("%s stays, because it's used for other logins too: %s", review.Address, strings.Join(review.KeptFor, ", "))
	}
	line("Move the login to Trash for 30 days")
	line("Your account at %s is still there. To delete it, open the site first", review.Site)
	confirmed, err := urImportConfirm(cli, text.String(), fmt.Sprintf("Done with %s?", review.Site))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply = &sidecar.DaemonMailLoginEndReply{}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodMailLoginEnd, &sidecar.DaemonMailLoginEndParams{
		MemberReviewScope: *scope, EntryId: *login.EntryId, Review: review.Review,
	}, reply); err != nil {
		return urAnswerLost(err, "ur burner logins and ur burner trash show it")
	}
	if reply.Refused != "" {
		return urBurnerRefused(reply.Refused, reply.LostNetworkId)
	}
	if reply.State == nil {
		return errors.New("it isn't known what became of the login, and it may have ended: ur burner logins and ur burner trash show it")
	}
	printUrLoginEnd(cli, reply.State)
	if reply.Failed {
		return &urExitError{code: urExitFailed, err: errors.New("the login isn't ended: run this command again")}
	}
	return nil
}

// The logins in Trash.
func urBurnerTrash(ctx context.Context, cli *urCli, scope *sidecar.MemberReviewScope) ([]*sidecar.MailTrashedLogin, error) {
	reply := &sidecar.DaemonMailLoginTrashReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailLoginTrash, &sidecar.DaemonMailLoginTrashParams{MemberReviewScope: *scope}, true, reply); err != nil {
		return nil, err
	}
	if reply.Refused != "" {
		return nil, urBurnerRefused(reply.Refused, reply.LostNetworkId)
	}
	return reply.Logins, nil
}

func runUrBurnerTrash(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urOwnScope(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	logins, err := urBurnerTrash(ctx, cli, scope)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, &sidecar.DaemonMailLoginTrashReply{Logins: logins})
	}
	if len(logins) == 0 {
		cli.printf("no logins in Trash\n")
	}
	for _, login := range logins {
		line := fmt.Sprintf("%s  %s  %s  deleted for good on %s", login.EntryId, login.Name, login.Address, time.UnixMilli(login.EndsMillis).Local().Format(time.DateOnly))
		if login.Burned {
			line += "  address burned"
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(line))
	}
	return nil
}

func runUrBurnerPutBack(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urOwnScope(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	logins, err := urBurnerTrash(ctx, cli, scope)
	if err != nil {
		return err
	}
	name := urOptionString(options, "<login>")
	found := []*sidecar.MailTrashedLogin{}
	for _, login := range logins {
		if sidecar.ToolIdNames(name, login.EntryId) {
			found = []*sidecar.MailTrashedLogin{login}
			break
		}
		if strings.EqualFold(login.Name, name) || strings.EqualFold(login.Address, name) {
			found = append(found, login)
		}
	}
	switch len(found) {
	case 0:
		return errors.New("no login in Trash has that id, name or address: ur burner trash lists them")
	case 1:
	default:
		return errors.New("more than one login in Trash has that name: name one by its id, which ur burner trash shows")
	}
	reply := &sidecar.DaemonMailLoginTrashReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailLoginPutBack, &sidecar.DaemonMailLoginParams{MemberReviewScope: *scope, EntryId: found[0].EntryId}, true, reply); err != nil {
		return err
	}
	if reply.Refused != "" {
		return urBurnerRefused(reply.Refused, reply.LostNetworkId)
	}
	if found[0].Burned {
		cli.printf("the login is back. Its address stays burned\n")
	} else {
		cli.printf("the login is back\n")
	}
	return nil
}
