// ur takeout (owner decisions 1497 and 1500; sidecar's takeout.go): a readable copy of everything a person has, for every
// network, also after its plan ended. The page Take everything out of every app says the same with the same words.
//
//	ur takeout <folder>        counts what there is, says what goes in, what stays out and why, and what room it takes,
//	                           asks on /dev/tty, and has the daemon ask for this computer's unlock. The copy gets a folder
//	                           of its own in <folder>. Run again with the same folder it goes on with an unfinished one
//	  --with-logins            saved logins too, as plain text; never where this computer can't ask for its unlock
//	ur takeout --status        how far the copy is, or how the last one ended
//	ur takeout --cancel        stops it. What is there stays
//
// The daemon does the work: it goes on when the command ends. Only a person starts one. A script has no terminal to be
// asked on, and the daemon refuses an agent and every program under one.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urTakeoutExamples = "  ur takeout ~/takeout                 copy everything into a new folder there, after a yes and your password\n" +
	"  ur takeout ~/takeout --with-logins   saved logins too, as plain text\n" +
	"  ur takeout --status                  how far it is; the same command as before goes on with one that stopped\n" +
	"  ur takeout --cancel                  stop it; what is there stays"

func init() {
	registerUrCommand(&urCommand{
		name:     "takeout",
		usage:    "  ur takeout <folder> [--with-logins] [--network=<name>]\n  ur takeout (--status | --cancel) [--network=<name>]",
		examples: urTakeoutExamples,
		summary:  "copy your files, repositories, mail, sessions and programs into files that open with ordinary programs",
		run:      runUrTakeout,
	})
}

// A part of a copy, as the apps name it.
var urTakeoutPartWords = map[sidecar.TakeoutPartKind]string{
	sidecar.TakeoutPartFiles:        "Files",
	sidecar.TakeoutPartRepositories: "Repositories",
	sidecar.TakeoutPartMail:         "Mail",
	sidecar.TakeoutPartLogins:       "Saved logins",
	sidecar.TakeoutPartSessions:     "Sessions",
	sidecar.TakeoutPartPrograms:     "Programs",
	sidecar.TakeoutPartSettings:     "Notes and settings",
}

// What stays out and why, as the apps say it, with the count where a line has one.
var urTakeoutLeftWords = map[sidecar.TakeoutLeftKind]string{
	sidecar.TakeoutLeftOldVersions:   "%d older versions of files",
	sidecar.TakeoutLeftElsewhere:     "%d folders that this device can't open",
	sidecar.TakeoutLeftMailElsewhere: "Your mail is kept on another device. Take it out there too.",
	sidecar.TakeoutLeftCalendars:     "Calendars. They're only linked here, so export them where you keep them.",
	sidecar.TakeoutLeftPasskeys:      "Passkeys. They can't be copied, so add another way to sign in at those sites first.",
	sidecar.TakeoutLeftLogins:        "Saved logins, unless you add --with-logins",
	sidecar.TakeoutLeftLoginsHere:    "Saved logins. This computer can't ask for your password, so take them out on one that can.",
	sidecar.TakeoutLeftTeam:          "%d folders of your Team. Its Owner can take them out.",
	sidecar.TakeoutLeftTeamClosed:    "%d folders and repositories of your Team that its Owner can't open. Whoever made them has them in their copy.",
	sidecar.TakeoutLeftGroups:        "Mail of %d groups in your Team that you aren't in. It goes into their members' copies.",
	sidecar.TakeoutLeftUnread:        "%d things that couldn't be read",
	sidecar.TakeoutLeftMembers:       "%d folders and repositories that other members keep to themselves",
	sidecar.TakeoutLeftDrafts:        "%d branches that only one device keeps",
}

// Why nothing began, or why a copy stopped.
var urTakeoutProblemWords = map[sidecar.TakeoutProblem]string{
	sidecar.TakeoutProblemFolder:      "the folder can't be written to: choose another one",
	sidecar.TakeoutProblemFolderGone:  "the folder of this copy isn't there: connect the disk, or start a new copy in another folder",
	sidecar.TakeoutProblemFolderOther: "this folder has no unfinished copy of yours: choose the one you started in, or start a new copy in another folder",
	sidecar.TakeoutProblemNoRoom:      "there's no more room there: make some and run the same command again, or start a new copy in another folder",
	sidecar.TakeoutProblemNetwork:     "your storage can't be reached: run the same command again when you're connected",
	sidecar.TakeoutProblemLocked:      "ur is locked or signed out here: unlock it first",
	sidecar.TakeoutProblemBusy:        "a copy is being made already: ur takeout --status shows it",
	sidecar.TakeoutProblemTyped:       "that isn't the word, so nothing was copied",
	sidecar.TakeoutProblemUnlock:      "nothing was copied, because this computer wasn't unlocked",
	sidecar.TakeoutProblemPersonOnly:  "only you can start this, in the app or in a terminal",
	sidecar.TakeoutProblemUnavailable: "this isn't available here right now",
	sidecar.TakeoutProblemFailed:      "the copy stopped: run the same command again",
}

// Why the unlock didn't come, where urUnlockReasonWords speaks of a login.
var urTakeoutUnlockWords = map[sidecar.PersonUnlockReason]string{
	sidecar.PersonUnlockOtherAsked: "another program asked for your unlock at the same moment, so ur took neither",
	sidecar.PersonUnlockChanged:    "something changed while you were asked: try again",
	sidecar.PersonUnlockKeysLost:   "a network has lost its keys on this computer, and nothing is copied until it is opened again or started new",
}

var (
	errUrTakeoutLoginsHere  = errors.New("saved logins can't be taken out here, because this computer can't ask for your password: run it again without --with-logins")
	errUrTakeoutLoginsBegun = errors.New("the unfinished copy in this folder was begun without saved logins, and goes on without them: leave --with-logins out, or choose another folder for a new copy")
)

// A refusal in a person's words.
func urTakeoutProblemError(problem sidecar.TakeoutProblem, reason sidecar.PersonUnlockReason) error {
	words := urTakeoutProblemWords[problem]
	if words == "" {
		words = urTakeoutProblemWords[sidecar.TakeoutProblemFailed]
	}
	if problem != sidecar.TakeoutProblemUnlock || reason == "" {
		return errors.New(words)
	}
	why := urTakeoutUnlockWords[reason]
	if why == "" {
		why = urUnlockReasonWords[reason]
	}
	if why == "" {
		return errors.New(words)
	}
	return fmt.Errorf("nothing was copied: %s", why)
}

// One run of the command.
type urTakeout struct {
	cli     *urCli
	network string
	// what follow said last
	toldPart    sidecar.TakeoutPartKind
	toldTenth   int64
	toldWaiting bool
}

func runUrTakeout(ctx context.Context, cli *urCli, options docopt.Opts) error {
	takeout := &urTakeout{cli: cli, network: urOptionString(options, "--network")}
	switch {
	case urOptionBool(options, "--status"):
		return takeout.status(ctx)
	case urOptionBool(options, "--cancel"):
		return takeout.cancel(ctx)
	}
	dir, err := urStorageAbsoluteDir(urOptionString(options, "<folder>"))
	if err != nil {
		return err
	}
	// before anything is counted: a script has nobody to ask
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	tty.Close()
	return takeout.run(ctx, dir, urOptionBool(options, "--with-logins"))
}

// Sends one method, and answers its reply or why it was refused. The refusal word is the reply's own: it asks for more.
func (self *urTakeout) call(ctx context.Context, method string, params any) (*sidecar.DaemonTakeoutReply, error) {
	reply := &sidecar.DaemonTakeoutReply{}
	err := error(nil)
	switch method {
	case sidecar.DaemonMethodTakeoutStatus, sidecar.DaemonMethodTakeoutMeasure:
		err = self.cli.callDaemon(ctx, method, params, false, reply)
	case sidecar.DaemonMethodTakeoutStart, sidecar.DaemonMethodTakeoutGoOn:
		err = self.cli.callDaemonUnlocking(ctx, method, params, reply)
	default:
		err = self.cli.callDaemon(ctx, method, params, true, reply)
	}
	switch {
	case isUrPersonOnly(err):
		return nil, urTakeoutProblemError(sidecar.TakeoutProblemPersonOnly, "")
	case err != nil:
		return nil, err
	case reply.Refusal != sidecar.TakeoutProblemNone && reply.Refusal != sidecar.TakeoutProblemWord:
		return nil, urTakeoutProblemError(reply.Refusal, reply.UnlockReason)
	case reply.Takeout == nil:
		return nil, urTakeoutProblemError(sidecar.TakeoutProblemUnavailable, "")
	}
	return reply, nil
}

// A method that takes nothing but the network, and where the copy stands after it.
func (self *urTakeout) plain(ctx context.Context, method string) (*sidecar.TakeoutStanding, error) {
	reply, err := self.call(ctx, method, &sidecar.DaemonTakeoutParams{Network: self.network})
	if err != nil {
		return nil, err
	}
	return reply.Takeout, nil
}

func (self *urTakeout) run(ctx context.Context, dir string, logins bool) error {
	standing, err := self.plain(ctx, sidecar.DaemonMethodTakeoutStatus)
	if err != nil {
		return err
	}
	switch copied := standing.Copy; {
	case (standing.State == sidecar.TakeoutRunning || standing.State == sidecar.TakeoutWaiting) && copied != nil:
		if copied.PlaceName != dir {
			return urTakeoutProblemError(sidecar.TakeoutProblemBusy, "")
		}
		// begun in an app or before: this one only looks
		return self.follow(ctx)
	case standing.State == sidecar.TakeoutStopped && copied != nil && copied.PlaceName == dir:
		return self.goOn(ctx, standing, logins)
	case standing.State == sidecar.TakeoutStopped && copied != nil:
		confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("An unfinished copy is in %s. What is there stays, but it can't go on any more once you start a new one. Start a new copy?", sidecar.ApprovalPrintable(copied.PlaceName)))
		if err != nil {
			return err
		}
		if !confirmed {
			self.cli.printf("nothing changed\n")
			return nil
		}
		if _, err := self.plain(ctx, sidecar.DaemonMethodTakeoutClearStopped); err != nil {
			return err
		}
	case standing.State == sidecar.TakeoutDone:
		if _, err := self.plain(ctx, sidecar.DaemonMethodTakeoutClearDone); err != nil {
			return err
		}
	}
	return self.begin(ctx, dir, logins)
}

// Counts, and answers what it found.
func (self *urTakeout) measure(ctx context.Context) (*sidecar.TakeoutStanding, error) {
	self.cli.printf("Counting what you have\n")
	standing, err := self.plain(ctx, sidecar.DaemonMethodTakeoutMeasure)
	for err == nil && standing.State == sidecar.TakeoutCounting {
		if err := urStorageSleep(ctx, self.cli.settings.StorageExportPollInterval); err != nil {
			return nil, err
		}
		standing, err = self.plain(ctx, sidecar.DaemonMethodTakeoutStatus)
	}
	if err != nil {
		return nil, err
	}
	switch standing.State {
	case sidecar.TakeoutReady:
	case sidecar.TakeoutRunning, sidecar.TakeoutWaiting:
		// begun in an app meanwhile
		return nil, urTakeoutProblemError(sidecar.TakeoutProblemBusy, "")
	default:
		return nil, urTakeoutProblemError(standing.Problem, "")
	}
	return standing, nil
}

func (self *urTakeout) begin(ctx context.Context, dir string, logins bool) error {
	standing, err := self.measure(ctx)
	if err != nil {
		return err
	}
	if logins && !standing.CanLogins {
		return errUrTakeoutLoginsHere
	}
	for _, line := range urTakeoutLines(standing, logins) {
		self.cli.printf("%s\n", line)
	}
	reply, err := self.call(ctx, sidecar.DaemonMethodTakeoutRoom, &sidecar.DaemonTakeoutPlaceParams{Network: self.network, Dir: dir, Logins: logins})
	if err != nil {
		return err
	}
	if room := reply.Room; room != nil {
		need, free := urStorageSizeText(room.NeedByteCount), urStorageSizeText(max(0, room.FreeByteCount))
		if !room.Fits() {
			return fmt.Errorf("there isn't enough room there: the copy needs %s, and %s is free", need, free)
		}
		if 0 <= room.FreeByteCount {
			self.cli.printf("Needs %s. %s is free there.\n", need, free)
		}
	}
	return self.start(ctx, sidecar.DaemonMethodTakeoutStart, standing.AsksWord, &sidecar.DaemonTakeoutStartParams{Network: self.network, Dir: dir, Logins: logins},
		fmt.Sprintf("Take everything out into %s?", sidecar.ApprovalPrintable(dir)))
}

func (self *urTakeout) goOn(ctx context.Context, standing *sidecar.TakeoutStanding, logins bool) error {
	if logins && !standing.Copy.Logins {
		return errUrTakeoutLoginsBegun
	}
	self.cli.printf("The copy isn't finished. What's there stays, and only the rest is copied.\n")
	if standing.Copy.Logins {
		self.cli.printf("It has your saved logins, as plain text.\n")
	}
	return self.start(ctx, sidecar.DaemonMethodTakeoutGoOn, standing.AsksWord, &sidecar.DaemonTakeoutStartParams{Network: self.network}, "Go on?")
}

// Asks, sends start or go_on, and follows the copy. asksWord is the word to type in place of a yes, "" where the computer
// asks for the unlock by itself, or where nobody knows yet that it can't.
func (self *urTakeout) start(ctx context.Context, method string, asksWord string, params *sidecar.DaemonTakeoutStartParams, question string) error {
	if asksWord == "" {
		confirmed, err := confirmOnTty(self.cli, question)
		if err != nil {
			return err
		}
		if !confirmed {
			self.cli.printf("nothing changed\n")
			return nil
		}
		reply, err := self.call(ctx, method, params)
		if err != nil {
			return err
		}
		if reply.Refusal == sidecar.TakeoutProblemNone {
			return self.began(ctx)
		}
		if params.Logins {
			return errUrTakeoutLoginsHere
		}
		if asksWord = reply.Takeout.AsksWord; asksWord == "" {
			return urTakeoutProblemError(sidecar.TakeoutProblemUnlock, reply.UnlockReason)
		}
	}
	typed, err := readLineOnTty(self.cli, fmt.Sprintf("%s\nThis computer can't ask for your password. Type %s to go on. Saved logins stay out of the copy: ", question, asksWord))
	if err != nil {
		return err
	}
	if typed == "" {
		self.cli.printf("nothing changed\n")
		return nil
	}
	params.Word = typed
	reply, err := self.call(ctx, method, params)
	if err != nil {
		return err
	}
	if reply.Refusal != sidecar.TakeoutProblemNone {
		return urTakeoutProblemError(sidecar.TakeoutProblemTyped, "")
	}
	return self.began(ctx)
}

func (self *urTakeout) began(ctx context.Context) error {
	self.cli.printf("It goes on if you leave. ur takeout --status shows it, and ur takeout --cancel stops it.\n")
	return self.follow(ctx)
}

// Shows the copy until it ends.
func (self *urTakeout) follow(ctx context.Context) error {
	for {
		standing, err := self.plain(ctx, sidecar.DaemonMethodTakeoutStatus)
		if err != nil {
			return err
		}
		switch standing.State {
		case sidecar.TakeoutRunning, sidecar.TakeoutWaiting:
			self.tell(standing)
		case sidecar.TakeoutDone:
			for _, line := range urTakeoutDoneLines(standing.Finished) {
				self.cli.printf("%s\n", line)
			}
			return nil
		default:
			if standing.Problem == sidecar.TakeoutProblemNone {
				return errors.New("the copy was stopped: what's there stays, and the same command goes on with it")
			}
			return urTakeoutProblemError(standing.Problem, "")
		}
		if err := urStorageSleep(ctx, self.cli.settings.StorageExportPollInterval); err != nil {
			return err
		}
	}
}

// Says each part once, each tenth of the whole once, and a wait once.
func (self *urTakeout) tell(standing *sidecar.TakeoutStanding) {
	if waiting := standing.State == sidecar.TakeoutWaiting; waiting != self.toldWaiting {
		self.toldWaiting = waiting
		if waiting {
			self.cli.printf("Waiting for the connection\n")
		}
	}
	copied := standing.Copy
	if copied == nil {
		return
	}
	if copied.PartKind != "" && copied.PartKind != self.toldPart {
		self.toldPart = copied.PartKind
		self.cli.printf("Copying: %s\n", urTakeoutPartText(copied.PartKind))
	}
	if copied.TotalByteCount <= 0 {
		return
	}
	// the total can grow, so a tenth that was said isn't said again
	if tenth := int64(10 * (float64(min(copied.DoneByteCount, copied.TotalByteCount)) / float64(copied.TotalByteCount))); self.toldTenth < tenth {
		self.toldTenth = tenth
		self.cli.printf("  %s\n", urTakeoutProgressText(copied))
	}
}

// ur takeout --status.
func (self *urTakeout) status(ctx context.Context) error {
	standing, err := self.plain(ctx, sidecar.DaemonMethodTakeoutStatus)
	if err != nil {
		return err
	}
	for _, line := range urTakeoutStatusLines(standing) {
		self.cli.printf("%s\n", line)
	}
	return nil
}

// ur takeout --cancel: at once, since what is there stays and the same command goes on with it.
func (self *urTakeout) cancel(ctx context.Context) error {
	standing, err := self.plain(ctx, sidecar.DaemonMethodTakeoutStatus)
	if err != nil {
		return err
	}
	if standing.State != sidecar.TakeoutRunning && standing.State != sidecar.TakeoutWaiting && standing.State != sidecar.TakeoutCounting {
		self.cli.printf("no copy is being made\n")
		return nil
	}
	if _, err := self.plain(ctx, sidecar.DaemonMethodTakeoutCancel); err != nil {
		return err
	}
	if standing.Copy == nil {
		self.cli.printf("stopped\n")
		return nil
	}
	self.cli.printf("stopped. What's there stays, and ur takeout %s goes on with it\n", urDoctorQuote(sidecar.ApprovalPrintable(standing.Copy.PlaceName)))
	return nil
}

// A part's name; a later ur's by its own word.
func urTakeoutPartText(kind sidecar.TakeoutPartKind) string {
	if words := urTakeoutPartWords[kind]; words != "" {
		return words
	}
	return string(kind)
}

func urTakeoutProgressText(copied *sidecar.TakeoutCopy) string {
	return urStorageSizeText(copied.DoneByteCount) + " of " + urStorageSizeText(copied.TotalByteCount)
}

func urTakeoutLeftLine(left *sidecar.TakeoutLeft) string {
	words := urTakeoutLeftWords[left.Kind]
	if strings.Contains(words, "%d") {
		return fmt.Sprintf(words, left.Count)
	}
	return words
}

// What a copy goes without though it belongs in it. count is of all, and missing has the first ones.
func urTakeoutMissingLines(missing []*sidecar.TakeoutMissing, count int64) []string {
	lines := []string{}
	for _, one := range missing {
		line := "  " + urTakeoutPartText(one.PartKind)
		if one.Name != "" {
			line += ": " + sidecar.ApprovalPrintable(one.Name)
		}
		if 0 < one.Count {
			line += fmt.Sprintf(", about %d missing", one.Count)
		}
		if 0 < one.ByteCount {
			line += ", " + urStorageSizeText(one.ByteCount)
		}
		lines = append(lines, line)
	}
	if more := count - int64(len(missing)); 0 < more {
		lines = append(lines, fmt.Sprintf("  and %d more, which the file index.csv names", more))
	}
	return lines
}

// What goes into the copy and what doesn't, before the question.
func urTakeoutLines(standing *sidecar.TakeoutStanding, logins bool) []string {
	lines := []string{"Copies what is below into files that open with ordinary programs. Nothing here is changed or deleted."}
	if standing.ReadOnly {
		lines = append(lines, "Your plan has ended. You can still read and take out everything here.")
	}
	for _, part := range standing.Parts {
		if part.Kind == sidecar.TakeoutPartLogins && !logins {
			continue
		}
		size := urStorageSizeText(part.ByteCount)
		if part.About {
			size = "about " + size
		}
		lines = append(lines, fmt.Sprintf("  %s: %d, %s", urTakeoutPartText(part.Kind), part.Count, size))
	}
	out := []string{}
	for _, left := range standing.Left {
		if left.Kind == sidecar.TakeoutLeftLogins && logins {
			continue
		}
		if line := urTakeoutLeftLine(left); line != "" {
			out = append(out, "  "+line)
		}
	}
	if 0 < len(out) {
		lines = append(append(lines, "Not in the copy:"), out...)
	}
	missing := slices.DeleteFunc(slices.Clone(standing.Missing), func(one *sidecar.TakeoutMissing) bool {
		return one.PartKind == sidecar.TakeoutPartLogins && !logins
	})
	if 0 < len(missing) {
		lines = append(append(lines, "Some things can't be read right now. A copy you make now goes without some or all of:"), urTakeoutMissingLines(missing, 0)...)
	}
	lines = append(lines, "The copy isn't encrypted. Anyone who has it can read all of it.")
	if logins {
		lines = append(lines, "Your passwords are written as plain text. Anyone who has the file can sign in as you. Delete it once you've moved them.")
	}
	return lines
}

func urTakeoutDoneLines(finished *sidecar.TakeoutFinished) []string {
	if finished == nil {
		return []string{"Your copy is ready"}
	}
	place := finished.Path
	if place == "" {
		place = finished.PlaceName
	}
	lines := []string{"Your copy is ready: " + sidecar.ApprovalPrintable(place)}
	if 0 < len(finished.Missing) || 0 < finished.MissingCount {
		lines = append([]string{"This copy isn't complete. Try again later, or on another device of yours. It goes without some or all of:"},
			urTakeoutMissingLines(finished.Missing, finished.MissingCount)...)
		lines = append(lines, "What could be read is in "+sidecar.ApprovalPrintable(place))
	}
	lines = append(lines, fmt.Sprintf("%s in %d files. Start with the file README.txt.", urStorageSizeText(finished.ByteCount), finished.FileCount))
	if 0 < finished.UnreadCount {
		lines = append(lines, urTakeoutLeftLine(&sidecar.TakeoutLeft{Kind: sidecar.TakeoutLeftUnread, Count: finished.UnreadCount})+". The file index.csv names them.")
	}
	return lines
}

func urTakeoutStatusLines(standing *sidecar.TakeoutStanding) []string {
	copied := standing.Copy
	switch {
	case standing.State == sidecar.TakeoutDone:
		return urTakeoutDoneLines(standing.Finished)
	case standing.State == sidecar.TakeoutCounting:
		return []string{"Counting what you have"}
	case copied == nil:
		return []string{"no copy is being made. ur takeout <folder> makes one"}
	case standing.State == sidecar.TakeoutStopped:
		lines := []string{fmt.Sprintf("The copy in %s isn't finished: %s", sidecar.ApprovalPrintable(copied.PlaceName), urTakeoutProgressText(copied))}
		if standing.Problem != sidecar.TakeoutProblemNone {
			lines = append(lines, urTakeoutProblemError(standing.Problem, "").Error())
		}
		return append(lines, fmt.Sprintf("ur takeout %s goes on with it", urDoctorQuote(sidecar.ApprovalPrintable(copied.PlaceName))))
	}
	lines := []string{fmt.Sprintf("Copying into %s: %s", sidecar.ApprovalPrintable(copied.PlaceName), urTakeoutProgressText(copied))}
	if copied.PartKind != "" {
		lines = append(lines, "Copying: "+urTakeoutPartText(copied.PartKind))
	}
	if standing.State == sidecar.TakeoutWaiting {
		lines = append(lines, "Waiting for the connection")
	}
	return lines
}
