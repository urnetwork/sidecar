// ur storage export, import and migrate (§5.8's storage.export, storage.import, storage.migrations, storage.migrate,
// storage.pause and storage.resume; D-CORE-22; STORAGE-814 T23; DESIGN-UI.md's ST7 to ST11; FS-132's, FS-133's and
// FS-138's CLI legs), the daemon's side in the root's daemon_storage_migrate.go:
//
//	ur storage export <dir>    seals the store this device holds into dir (§11.12). storage.export is plain, since an
//	                           export changes no store: the daemon starts the job and answers at once, and ur asks again
//	                           each StorageExportPollInterval, printing what is written, until it ends. Run again into
//	                           the same dir while it runs, it follows that job; after a kill, it resumes what dir holds
//	ur storage import <dir>    checks the export in dir, the newest where it holds several, or the one dir itself is,
//	                           whole, after the person's yes on /dev/tty, then restores the store it holds beside this
//	                           device's own (storage.import, a Confirm method). It takes as long as the export is large;
//	                           Ctrl-C stops it, and the same command goes on from there
//	ur storage migrate         the wizard on /dev/tty, for each migration not done, oldest first: what moves (ST7), its
//	                           destination asked where it offers more than one, then Continue; each clash, one at a time
//	                           in D-UI-5's order, with only its choices (ST8); moving, its progress from the storage
//	                           events (ST10); done, with what each clash became, what stayed and the sidecars to admit
//	                           again (ST11). Where none waits it offers the move to URnetwork that a Team needs
//	                           (cmd_storage_move.go)
//	ur storage migrate --resolve=<clash> <choice>
//	                           one clash answered: a detected clash by its id with keep-both, merge or skip among its
//	                           choices, or one a repo's run raised by its repo id with retry or skip,
//	                           or with take where this device may join the repo's admins and move it. Before a move whose
//	                           review waits starts, a repo by its id with skip is left out of it, and with retry goes along
//	ur storage migrate pause|resume
//	                           the migration that runs paused at its next barrier, or the one paused going on (ST10)
//
// Every act is the person's (D-CORE-13): ur asks on /dev/tty and sends the act confirmed, and with no terminal it asks
// nothing and sends nothing. A question answered with anything but one of its answers stops the wizard with nothing
// sent; each answer already given is in the migration's record, so the next ur storage migrate goes on from there.
// Leaving while a migration moves leaves it moving: the daemon runs it, and the next ur storage migrate follows it.
//
// An import restores the export's store beside the device's own, and what of it moves then is an ordinary migration, which
// ur storage migrate walks. An export of the very log the device's store has is checked, and restored nowhere.

package cli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur storage migrate's words for pausing and resuming, where --resolve names no clash.
const (
	urStorageMigratePause  = "pause"
	urStorageMigrateResume = "resume"
)

// Until when an export can be restored, as the apps say where one is made: StorageRestoreAloneStatus offers no restore to a
// network whose storage is on our servers.
const urStorageExportRestores = "You can restore it only while your network's storage is on your own devices, not once it is on our servers."

// ur storage export: the job started, then its progress each StorageExportPollInterval until it ends.
func runUrStorageExport(ctx context.Context, cli *urCli, network string, dir string) error {
	absolute, err := urStorageAbsoluteDir(dir)
	if err != nil {
		return err
	}
	params := &sidecar.DaemonStorageFolderParams{Network: network, Dir: absolute}
	printed := ""
	for {
		reply := &sidecar.DaemonStorageExportReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageExport, params, false, reply); err != nil {
			return err
		}
		if reply.Refusal != nil {
			return urStorageRefusalError(reply.Refusal)
		}
		job := reply.Export
		if job == nil {
			return errors.New("the daemon answered no export")
		}
		switch job.State {
		case sidecar.DaemonStorageExportDone:
			line := fmt.Sprintf("exported %d objects, %s, into %s", job.ObjectCount, urStorageSizeText(job.ByteCount), filepath.Join(absolute, job.Directory))
			if 0 < job.KeptByteCount {
				line += fmt.Sprintf(" (%s written now, %s already there)", urStorageSizeText(job.WrittenByteCount), urStorageSizeText(job.KeptByteCount))
			}
			cli.printf("%s\n%s\n", line, urStorageExportRestores)
			return nil
		case sidecar.DaemonStorageExportFailed:
			if job.Refusal != nil {
				return fmt.Errorf("the export stopped: %w", urStorageRefusalError(job.Refusal))
			}
			return fmt.Errorf("the export stopped: %s; run ur storage export into the same folder again to resume it", job.Error)
		}
		if line := fmt.Sprintf("exporting: %d objects, %s listed, %s written", job.ObjectCount,
			urStorageSizeText(job.ByteCount), urStorageSizeText(job.WrittenByteCount)); line != printed {
			cli.printf("%s\n", line)
			printed = line
		}
		if err := urStorageSleep(ctx, cli.settings.StorageExportPollInterval); err != nil {
			return err
		}
	}
}

// ur storage import: the person's yes on /dev/tty, then the confirmed check, its findings printed before a refusal.
func runUrStorageImport(ctx context.Context, cli *urCli, network string, dir string) error {
	absolute, err := urStorageAbsoluteDir(dir)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Check the export in %s and bring its store back to this device? What was erased since it was made comes back with it. The export itself is never changed or deleted.", absolute))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	cli.printf("reading the export: this takes as long as it is large, and stopped, the same command goes on\n")
	reply := &sidecar.DaemonStorageImportReply{}
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodStorageImport, &sidecar.DaemonStorageImportParams{Network: network, Dir: absolute}, true, reply); err != nil {
		return err
	}
	if check := reply.Import; check != nil {
		line := fmt.Sprintf("checked whole: %s, network %s, %d repos, %d objects", filepath.Join(absolute, check.Directory),
			check.NetworkId, check.RepoCount, check.ObjectCount)
		if check.TimeMs != 0 {
			line += ", exported " + time.UnixMilli(check.TimeMs).UTC().Format(time.RFC3339)
		}
		cli.printf("%s\n", line)
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	if text := urStorageRestoredText(reply.Restored); text != "" {
		cli.printf("the export's store is on this device now: %s\n", text)
	}
	return nil
}

// ur storage import --give-up: the person's yes on /dev/tty, then the copy an earlier import made is deleted.
func runUrStorageGiveUp(ctx context.Context, cli *urCli, network string) error {
	confirmed, err := confirmOnTty(cli, "Delete the store the import brought back to this device? The export it came from stays as it is.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonStorageImportReply{}
	if err := cli.awaitDaemon(ctx, sidecar.DaemonMethodStorageImport, &sidecar.DaemonStorageImportParams{Network: network, GiveUp: true}, true, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	cli.printf("the imported store is deleted; its export is unchanged\n")
	return nil
}

// What the store an import brought back waits for, in the person's words; "" for nothing.
func urStorageRestoredText(restored string) string {
	switch restored {
	case sidecar.StorageRestoredUnfinished:
		return "its import stopped part way: run ur storage import with the same folder again to go on"
	case sidecar.StorageRestoredWords:
		return "run ur login --recover and type your 12 words to open it"
	case sidecar.StorageRestoredWindow:
		return "the 12 words were given, and it opens once the 72-hour window has passed; then run ur login --recover again"
	}
	return ""
}

// dir as an absolute directory, read against ur's own working directory, since the daemon has another.
func urStorageAbsoluteDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("name the folder")
	}
	return filepath.Abs(dir)
}

// Waits wait, or until ctx ends.
func urStorageSleep(ctx context.Context, wait time.Duration) error {
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ur storage migrate: one clash answered, pause or resume, or the wizard.
func runUrStorageMigrate(ctx context.Context, cli *urCli, network string, resolve string, choice string) error {
	wizard := &urStorageWizard{cli: cli, network: network}
	switch {
	case resolve != "":
		if choice == "" {
			return errors.New("ur storage migrate --resolve=<clash> takes its answer: keep-both, merge or skip, or retry, skip or take for a repo's")
		}
		return wizard.resolveOne(ctx, resolve, choice)
	case choice == urStorageMigratePause:
		return wizard.pauseRunning(ctx)
	case choice == urStorageMigrateResume:
		return wizard.resumePaused(ctx)
	case choice != "":
		return fmt.Errorf("ur storage migrate takes pause or resume, or --resolve=<clash> with its answer: %q", choice)
	}
	return wizard.run(ctx)
}

// The wizard over one network's migrations.
type urStorageWizard struct {
	cli     *urCli
	network string
	// the network's plans once read (paid)
	plans *sidecar.ComputeTiers
	// what the person has answered and the daemon may still list (urStorageMoveQuestion)
	answered string
}

// The migrations the daemon lists, oldest id first.
func (self *urStorageWizard) list(ctx context.Context) ([]*sidecar.DaemonStorageMigration, error) {
	reply := &sidecar.DaemonStorageMigrationsReply{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageMigrations, &sidecar.DaemonStorageMigrationsParams{Network: self.network}, false, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, urStorageRefusalError(reply.Refusal)
	}
	return reply.Migrations, nil
}

// The migration of migrationId as the daemon lists it now.
func (self *urStorageWizard) get(ctx context.Context, migrationId sidecar.Id) (*sidecar.DaemonStorageMigration, error) {
	migrations, err := self.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, migration := range migrations {
		if migration.MigrationId == migrationId {
			return migration, nil
		}
	}
	return nil, errors.New("the daemon no longer lists the migration")
}

// Sends a confirmed migration act, answering the migration as the act left or took it.
func (self *urStorageWizard) act(ctx context.Context, method string, params any) (*sidecar.DaemonStorageMigration, error) {
	migration, err := self.send(ctx, method, params)
	if err == nil && migration == nil {
		err = errors.New("the daemon answered no migration")
	}
	return migration, err
}

// act where the daemon may have no migration to answer. For some acts the daemon asks the person to unlock this computer
// first, so each may take as long as that prompt stands.
func (self *urStorageWizard) send(ctx context.Context, method string, params any) (*sidecar.DaemonStorageMigration, error) {
	return self.sendOrAsk(ctx, method, params, nil)
}

// send, and ask for a refusal that names what can't be kept: it answers the params of the person's next yes, nil for none.
func (self *urStorageWizard) sendOrAsk(ctx context.Context, method string, params any, ask func(left []*sidecar.DaemonStorageLeft) (any, error)) (*sidecar.DaemonStorageMigration, error) {
	reply := &sidecar.DaemonStorageMigrateReply{}
	if err := self.cli.callDaemonUnlocking(ctx, method, params, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil && 0 < len(reply.TurnOn) {
		return nil, &urStorageTurnOnError{devices: reply.TurnOn, cause: urStorageRefusalError(reply.Refusal)}
	}
	if reply.Refusal != nil && 0 < len(reply.Left) && ask != nil {
		next, err := ask(reply.Left)
		if err != nil {
			return nil, err
		}
		if next != nil {
			return self.sendOrAsk(ctx, method, next, ask)
		}
		return nil, errUrStorageNothingChanged
	}
	if reply.Refusal != nil {
		return nil, urStorageRefusalError(reply.Refusal)
	}
	return reply.Migration, nil
}

// Whether a migration has ended. One that failed waits to be tried again from where it stopped.
func urStorageMigrationEnded(migration *sidecar.DaemonStorageMigration) bool {
	return migration.State == string(sidecar.SidecarMigrationDone)
}

// The wizard: each migration not done, oldest first, until all have ended or the person stops.
func (self *urStorageWizard) run(ctx context.Context) error {
	migrations, err := self.list(ctx)
	if err != nil {
		return err
	}
	open := slices.DeleteFunc(slices.Clone(migrations), func(migration *sidecar.DaemonStorageMigration) bool { return !urStorageMigrationOpen(migration) })
	if len(open) == 0 {
		return self.lookForTeam(ctx)
	}
	for i, migration := range open {
		if 1 < len(open) {
			self.cli.printf("migration %d of %d\n", i+1, len(open))
		}
		finished, err := self.walk(ctx, migration)
		if err != nil || !finished {
			return err
		}
	}
	return nil
}

// Walks one migration from where its record stands to its end, answering whether it ended; false where the person
// stopped, with nothing sent for the question they declined.
func (self *urStorageWizard) walk(ctx context.Context, migration *sidecar.DaemonStorageMigration) (bool, error) {
	var err error
	for {
		switch question := urStorageMoveQuestion(migration); {
		case urStorageMoveElsewhere(migration) && urStorageMigrationOpen(migration):
			return false, self.moveElsewhere(ctx, migration)
		case self.rests(ctx, migration):
			self.printMove(migration)
			return false, nil
		case question != "" && question != self.answered:
			next, err := self.answerMove(ctx, migration)
			if err != nil || next == nil {
				return false, err
			}
			migration, self.answered = next, question
			continue
		}
		if migration.LogStep == sidecar.StorageMoveUnpaid {
			// paid since: looking has the daemon ask at once, and the walk shows what comes of it
			self.lookAgain(ctx)
		}
		if migration.Running {
			if migration, err = self.follow(ctx, migration.MigrationId); err != nil {
				return false, err
			}
			if migration.JobError != "" {
				return false, fmt.Errorf("the migration stopped: %s; run ur storage migrate again to resume it", urSearchSafe(migration.JobError))
			}
			continue
		}
		var next *sidecar.DaemonStorageMigration
		switch migration.State {
		case string(sidecar.SidecarMigrationDone):
			self.printDone(migration)
			return true, nil
		case string(sidecar.SidecarMigrationFailed):
			if migration.Stage == "" {
				next, err = self.ask(ctx, fmt.Sprintf("The move stopped: %s. Try it again from where it stopped?", urSearchSafe(migration.Error)), sidecar.DaemonMethodStorageMigrate,
					&sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String()})
				break
			}
			self.cli.printf("The move stopped: %s\n%s If it stops again, ur support send reaches URnetwork.\n", urLastingName(migration.Error), urStorageMoveStaysWords)
			next, err = self.ask(ctx, "Try again?", sidecar.DaemonMethodStorageMigrate,
				&sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String()})
		case string(sidecar.SidecarMigrationPending):
			next, err = self.start(ctx, migration)
		case string(sidecar.SidecarMigrationClashed):
			next, err = self.answerNext(ctx, migration)
		case string(sidecar.SidecarMigrationPaused):
			next, err = self.goOn(ctx, migration)
		default:
			// running with no act in this daemon: a kill or a restart stopped it, and the repeat call resumes it
			next, err = self.ask(ctx, "The move stopped where a restart left it. Resume it?", sidecar.DaemonMethodStorageMigrate,
				&sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String()})
		}
		if err != nil || next == nil {
			return false, err
		}
		migration = next
	}
}

// Asks question on /dev/tty, and on a yes sends method's act; nil for a no, the person's stop.
func (self *urStorageWizard) ask(ctx context.Context, question string, method string, params any) (*sidecar.DaemonStorageMigration, error) {
	confirmed, err := confirmOnTty(self.cli, question)
	if err != nil {
		return nil, err
	}
	if !confirmed {
		self.cli.printf("stopped; ur storage migrate goes on from here\n")
		return nil, nil
	}
	return self.act(ctx, method, params)
}

// ST7 for a pending migration: what moves, its destination chosen where it offers more than one, then Continue.
func (self *urStorageWizard) start(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	for _, line := range urStorageWhatMovesLines(migration) {
		self.cli.printf("%s\n", line)
	}
	if len(migration.Choices) == 0 {
		return nil, errors.New("the migration offers no store to move into")
	}
	chosen := migration.Choices[0]
	if 1 < len(migration.Choices) {
		answers := []string{}
		for _, store := range migration.Choices {
			answers = append(answers, urStorageStoreText(store))
		}
		index, err := chooseOnTty(self.cli, "Where does it go?", answers)
		if err != nil {
			return nil, err
		}
		if index < 0 {
			self.cli.printf("stopped; nothing moved\n")
			return nil, nil
		}
		chosen = migration.Choices[index]
	}
	destination := sidecar.DaemonStorageDestinationHosted
	if chosen.HolderId != nil {
		destination = chosen.HolderId.String()
	} else if err := urComputeStorageCheck(ctx, self.cli, self.network, migration.ByteCount); err != nil {
		return nil, err
	}
	from, to := urStorageStoreText(migration.Source), urStorageStoreText(chosen)
	question := fmt.Sprintf("Move it from %s to %s? Nothing is freed until the destination has checked every object.", from, to)
	if migration.Reason == string(sidecar.SidecarMigrationStoreRemoved) {
		question = fmt.Sprintf("Move it from %s to %s, and keep it there alone? Nothing is freed until the destination has checked every object.", from, to)
		if chosen.HolderId != nil && migration.Source.HolderId != nil && *chosen.HolderId == *migration.Source.HolderId {
			question = fmt.Sprintf("Keep it on %s alone?", to)
		}
	}
	return self.ask(ctx, question, sidecar.DaemonMethodStorageMigrate,
		&sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String(), Destination: destination})
}

// ST8: the next open clash, asked with only its choices; with every clash answered, the run goes on.
func (self *urStorageWizard) answerNext(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	clash := urStorageNextClash(migration)
	params := &sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String()}
	if clash == nil {
		return self.ask(ctx, "Every clash is answered. Go on moving?", sidecar.DaemonMethodStorageMigrate, params)
	}
	if clash.Review {
		return self.review(ctx, migration, clash)
	}
	for _, line := range urStorageClashLines(migration, clash) {
		self.cli.printf("%s\n", line)
	}
	answers := []string{}
	for _, choice := range clash.Choices {
		answers = append(answers, urStorageChoiceText(migration, clash, choice))
	}
	index, err := chooseOnTty(self.cli, "Your choice?", answers)
	if err != nil {
		return nil, err
	}
	if index < 0 {
		self.cli.printf("stopped; the clash waits for an answer, and nothing moved\n")
		return nil, nil
	}
	params.Clash, params.Choice = clash.Clash, clash.Choices[index]
	return self.act(ctx, sidecar.DaemonMethodStorageMigrate, params)
}

// ST9: the settings the destination does not have, each listed, then which of them come over, signed into its settings
// after the person's yes.
func (self *urStorageWizard) review(ctx context.Context, migration *sidecar.DaemonStorageMigration, clash *sidecar.DaemonStorageMigrationClash) (*sidecar.DaemonStorageMigration, error) {
	source, destination := urStorageStoreText(migration.Source), "the destination"
	if migration.Destination != nil {
		destination = urStorageStoreText(*migration.Destination)
	}
	self.cli.printf("Settings of %s that %s does not have:\n", source, destination)
	for i, item := range clash.ReviewItems {
		self.cli.printf("  %d) %s\n", i+1, urSearchSafe(item.Label))
	}
	line, err := readLineOnTty(self.cli, "Which come over? [all, none, their numbers, or Enter to stop] ")
	if err != nil {
		return nil, err
	}
	approved, answered, err := urStorageReviewAnswer(line, clash.ReviewItems)
	if err != nil {
		return nil, err
	}
	if !answered {
		self.cli.printf("stopped; the settings wait for your review, and nothing of them moved\n")
		return nil, nil
	}
	question := fmt.Sprintf("Sign %d of %d into the settings of %s?", len(approved), len(clash.ReviewItems), destination)
	if len(approved) == 0 {
		question = fmt.Sprintf("Bring none of them over? They stay with %s.", source)
	}
	return self.ask(ctx, question, sidecar.DaemonMethodStorageMigrate, &sidecar.DaemonStorageMigrateParams{
		Network: self.network, Migration: migration.MigrationId.String(), Clash: clash.Clash, Approve: true, Approved: approved,
	})
}

// The items a line answers a review with: all, none, or their numbers apart by spaces or commas. False for an empty
// line, which answers nothing.
func urStorageReviewAnswer(line string, items []*sidecar.StorageConfigReviewItem) ([]string, bool, error) {
	approved := []string{}
	fields := strings.FieldsFunc(line, func(char rune) bool { return char == ' ' || char == ',' || char == '\t' })
	switch {
	case len(fields) == 0:
		return nil, false, nil
	case len(fields) == 1 && strings.EqualFold(fields[0], "none"):
		return approved, true, nil
	case len(fields) == 1 && strings.EqualFold(fields[0], "all"):
		for _, item := range items {
			approved = append(approved, item.Id)
		}
		return approved, true, nil
	}
	for _, field := range fields {
		number, err := strconv.Atoi(field)
		if err != nil || number < 1 || len(items) < number {
			return nil, false, fmt.Errorf("%q is no number of the list: nothing was signed", field)
		}
		if id := items[number-1].Id; !slices.Contains(approved, id) {
			approved = append(approved, id)
		}
	}
	return approved, true, nil
}

// A paused migration: the inventory's review approved (ST7's Continue), or the run resumed (ST10).
func (self *urStorageWizard) goOn(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	params := &sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String()}
	if migration.NeedsReview && !migration.Reviewed {
		for _, line := range urStorageWhatMovesLines(migration) {
			self.cli.printf("%s\n", line)
		}
		return self.ask(ctx, "Continue with this move?", sidecar.DaemonMethodStorageMigrate, params)
	}
	return self.ask(ctx, "The move is paused. Resume it?", sidecar.DaemonMethodStorageResume,
		&sidecar.DaemonStorageMigrationParams{Network: self.network, Migration: migration.MigrationId.String()})
}

// ST10: the migration's progress, printed as it changes, from storage events and its listing, until no act of it runs or
// it waits for the person.
// Each wait is one events call of at most StorageEventsWait; a gap or a wait that passes reads the listing again.
func (self *urStorageWizard) follow(ctx context.Context, migrationId sidecar.Id) (*sidecar.DaemonStorageMigration, error) {
	cursor := &sidecar.DaemonEventsReply{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodEvents, &sidecar.DaemonEventsParams{}, false, cursor); err != nil {
		return nil, err
	}
	printed, trash := "", ""
	for {
		migration, err := self.get(ctx, migrationId)
		if err != nil {
			return nil, err
		}
		question := urStorageMoveQuestion(migration)
		if question == "" {
			self.answered = ""
		}
		if question != self.answered || self.rests(ctx, migration) {
			return migration, nil
		}
		// an answer that the move hasn't taken up yet is no news
		if line := urStorageProgressLine(migration); line != printed && question == "" {
			self.cli.printf("%s\n", line)
			printed = line
		}
		if line := urStorageMoveTrashLine(migration); line != "" && line != trash {
			self.cli.printf("%s\n", line)
			trash = line
		}
		if !migration.Running {
			return migration, nil
		}
		events := &sidecar.DaemonEventsReply{}
		params := &sidecar.DaemonEventsParams{After: cursor.Cursor, WaitMs: self.cli.settings.StorageEventsWait.Milliseconds()}
		if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodEvents, params, false, events); err != nil {
			return nil, err
		}
		cursor = events
	}
}

// --resolve: the clash found among the migrations, its answer checked against its choices, then asked y/N.
func (self *urStorageWizard) resolveOne(ctx context.Context, clashName string, choice string) error {
	migrations, err := self.list(ctx)
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		for _, clash := range migration.Clashes {
			if clash.Clash != clashName || !clash.Open {
				continue
			}
			if !slices.Contains(clash.Choices, choice) {
				return fmt.Errorf("%s offers %s, not %q", urStorageClashName(clash), strings.Join(clash.Choices, ", "), choice)
			}
			answered, err := self.ask(ctx, fmt.Sprintf("Answer %s with %s: %s?", urStorageClashName(clash), choice,
				urStorageChoiceText(migration, clash, choice)), sidecar.DaemonMethodStorageMigrate,
				&sidecar.DaemonStorageMigrateParams{Network: self.network, Migration: migration.MigrationId.String(), Clash: clashName, Choice: choice})
			if err != nil || answered == nil {
				return err
			}
			self.cli.printf("%s\n", urStorageProgressLine(answered))
			return nil
		}
		if repo := urStorageRepoInReview(migration, clashName); repo != nil {
			return self.pickOne(ctx, migration, repo, choice)
		}
	}
	return fmt.Errorf("no migration has an open clash %s: ur storage migrate lists them", clashName)
}

// The repo named by its id in a migration whose review of what moves waits, nil for none.
func urStorageRepoInReview(migration *sidecar.DaemonStorageMigration, repoName string) *sidecar.DaemonStorageMigrationRepo {
	if migration.State != string(sidecar.SidecarMigrationPaused) || !migration.NeedsReview || migration.Reviewed {
		return nil
	}
	for _, repo := range migration.Repos {
		if repo.RepoId.String() == repoName {
			return repo
		}
	}
	return nil
}

// Leaves repo out of a move not yet started, or takes it in again, after the person's yes, and prints what moves now.
func (self *urStorageWizard) pickOne(ctx context.Context, migration *sidecar.DaemonStorageMigration, repo *sidecar.DaemonStorageMigrationRepo, choice string) error {
	question := ""
	switch sidecar.SidecarMigrationResolution(choice) {
	case sidecar.SidecarMigrationSkip:
		question = fmt.Sprintf("Leave %s where it is?", urStorageRepoName(repo))
	case sidecar.SidecarMigrationRetry:
		question = fmt.Sprintf("Take %s along?", urStorageRepoName(repo))
	default:
		return fmt.Errorf("%s offers skip or retry before the move starts, not %q", urStorageRepoName(repo), choice)
	}
	picked, err := self.ask(ctx, question, sidecar.DaemonMethodStorageMigrate, &sidecar.DaemonStorageMigrateParams{
		Network: self.network, Migration: migration.MigrationId.String(), Clash: repo.RepoId.String(), Choice: choice,
	})
	if err != nil || picked == nil {
		return err
	}
	for _, line := range urStorageWhatMovesLines(picked) {
		self.cli.printf("%s\n", line)
	}
	return nil
}

// pause: each migration whose act runs, paused at its next barrier after the person's yes.
func (self *urStorageWizard) pauseRunning(ctx context.Context) error {
	migrations, err := self.list(ctx)
	if err != nil {
		return err
	}
	paused := 0
	for _, migration := range migrations {
		if migration.State != string(sidecar.SidecarMigrationRunning) || migration.LogStep == sidecar.StorageMoveUnpaid || urStorageMoveAsks(migration) {
			continue
		}
		if urStorageMoveElsewhere(migration) {
			return fmt.Errorf("%s does the moving: pause it there", urStorageMoveDevice(migration))
		}
		if migration.LogStep == sidecar.StorageMoveAccount {
			return errors.New("your settings are moving, which takes about a minute and can't be paused")
		}
		switch sidecar.StorageMoveStage(migration.Stage) {
		case sidecar.StorageMoveStageSwitch, sidecar.StorageMoveStageTogether:
			return errors.New("this computer is changing over to URnetwork's storage, which can't be paused")
		}
		answered, err := self.ask(ctx, fmt.Sprintf("Pause the move from %s? It stops at its next step and resumes where it stopped.",
			urStorageStoreText(migration.Source)), sidecar.DaemonMethodStoragePause,
			&sidecar.DaemonStorageMigrationParams{Network: self.network, Migration: migration.MigrationId.String()})
		if err != nil || answered == nil {
			return err
		}
		paused += 1
		self.cli.printf("%s\n", urStorageProgressLine(answered))
	}
	if paused == 0 {
		self.cli.printf("no migration is moving\n")
	}
	return nil
}

// resume: each paused migration whose review is given, and each an error stopped, going on after the person's yes.
func (self *urStorageWizard) resumePaused(ctx context.Context) error {
	migrations, err := self.list(ctx)
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if migration.State != string(sidecar.SidecarMigrationPaused) && migration.State != string(sidecar.SidecarMigrationFailed) {
			continue
		}
		if urStorageMoveElsewhere(migration) {
			return fmt.Errorf("%s does the moving: resume it there", urStorageMoveDevice(migration))
		}
		if migration.State == string(sidecar.SidecarMigrationPaused) && migration.NeedsReview && !migration.Reviewed {
			self.cli.printf("a migration waits for the review of what moves: ur storage migrate walks it\n")
			continue
		}
		answered, err := self.ask(ctx, fmt.Sprintf("Resume the move from %s?", urStorageStoreText(migration.Source)),
			sidecar.DaemonMethodStorageResume, &sidecar.DaemonStorageMigrationParams{Network: self.network, Migration: migration.MigrationId.String()})
		if err != nil || answered == nil {
			return err
		}
		self.cli.printf("%s\n", urStorageProgressLine(answered))
		return nil
	}
	self.cli.printf("no migration is paused\n")
	return nil
}

// ST11: what moved and its size, what each clash became, what stayed where it was, and the sidecars to admit again.
func (self *urStorageWizard) printDone(migration *sidecar.DaemonStorageMigration) {
	moved, movedBytes := 0, int64(0)
	stayed := []string{}
	for _, repo := range migration.Repos {
		switch {
		case repo.Step == string(sidecar.SidecarMigrationStepSkipped):
			stayed = append(stayed, urStorageRepoName(repo))
		case repo.Finished:
			moved += 1
			movedBytes += repo.ByteCount
		}
	}
	if len(migration.Repos) == 0 {
		// another device did it, and only the sizes are known here
		moved, movedBytes = migration.RepoCount, migration.ByteCount
	}
	destination := "the destination"
	if migration.Destination != nil {
		destination = urStorageStoreText(*migration.Destination)
	}
	self.cli.printf("done: %d repos, %s, moved to %s and freed on %s\n", moved, urStorageSizeText(movedBytes), destination, urStorageStoreText(migration.Source))
	for _, clash := range migration.Clashes {
		if clash.Choice != "" {
			self.cli.printf("  %s: %s\n", urStorageClashName(clash), clash.Choice)
		}
	}
	for _, name := range stayed {
		self.cli.printf("  stays on %s: %s\n", urStorageStoreText(migration.Source), name)
	}
	if 0 < migration.KeptByteCount {
		self.cli.printf("Some of it couldn't be read or compared and stays on this computer (%s).\n", urStorageSizeText(migration.KeptByteCount))
	}
	for _, line := range urStorageMoveReconnectLines(migration) {
		self.cli.printf("%s\n", line)
	}
	for _, line := range urStorageMoveDeviceLines(migration) {
		self.cli.printf("%s\n", line)
	}
	if 0 < len(migration.Readmit) {
		self.cli.printf("admit again under %s's settings, from a device that may:\n", destination)
		for _, readmit := range migration.Readmit {
			line := fmt.Sprintf("  %s %s", readmit.Kind, readmit.SidecarId)
			if readmit.RequiresNewId {
				line += " (revoked there before: it enrolls again with a new id)"
			}
			self.cli.printf("%s\n", line)
		}
	}
}

// One answer of answers from the terminal, by its number or its words, as its index; -1 for an empty or another
// answer, which stops the question with nothing chosen (none is chosen ahead, Q-UI-59).
func chooseOnTty(cli *urCli, question string, answers []string) (int, error) {
	tty, err := cli.openTty()
	if err != nil {
		return -1, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s\n", question)
	for i, answer := range answers {
		fmt.Fprintf(tty, "  %d) %s\n", i+1, answer)
	}
	fmt.Fprintf(tty, "[1-%d, or Enter to stop] ", len(answers))
	line, err := tty.readLine()
	if err != nil {
		return -1, err
	}
	line = strings.TrimSpace(line)
	if number, err := strconv.Atoi(line); err == nil && 1 <= number && number <= len(answers) {
		return number - 1, nil
	}
	for i, answer := range answers {
		if line != "" && strings.EqualFold(line, strings.SplitN(answer, ":", 2)[0]) {
			return i, nil
		}
	}
	return -1, nil
}

// A store as the wizard names it. A device's, a repo's or a setting's name is another device's text, so nothing in one
// moves the cursor or turns the words of a question the person answers with yes.
func urStorageStoreText(store sidecar.DaemonStorageStore) string {
	name := urSearchSafe(store.Name)
	switch {
	case store.Mode == string(sidecar.StorageModeHosted):
		return "the plan's hosted storage"
	case name != "":
		return name
	case store.HolderId != nil:
		return store.HolderId.String()
	default:
		return "a device not known yet"
	}
}

// A repo kind's words, from its wire name.
var urStorageKindWords = map[string]string{
	"REPO_KIND_GENERAL":     "files",
	"REPO_KIND_RECORD":      "record",
	"REPO_KIND_CONFIG":      "settings",
	"REPO_KIND_DIRECTORY":   "directory",
	"REPO_KIND_TEAM_RECORD": "team record",
	"REPO_KIND_MAILCFG":     "addresses",
	"REPO_KIND_VAULT":       "vault",
	"REPO_KIND_MAILBOX":     "mail",
	"REPO_KIND_SECRET":      "secret",
	"REPO_KIND_AGENTS":      "agents list",
	"REPO_KIND_AGENT":       "agent",
	"REPO_KIND_LISTENERS":   "listeners",
}

// A kind's words, "" for none.
func urStorageKindText(kind string) string {
	if words, ok := urStorageKindWords[kind]; ok {
		return words
	}
	return strings.ToLower(strings.TrimPrefix(kind, "REPO_KIND_"))
}

// A repo as the wizard names it: its name and kind; a repo with no name, a singleton such as the vault, by its kind;
// one with neither by its id.
func urStorageRepoText(repoId sidecar.Id, name string, kind string) string {
	name, words := urSearchSafe(name), urStorageKindText(kind)
	switch {
	case name != "" && words != "":
		return name + " (" + words + ")"
	case name != "":
		return name
	case words != "":
		return words
	default:
		return repoId.String()
	}
}

// A repo as the wizard names it.
func urStorageRepoName(repo *sidecar.DaemonStorageMigrationRepo) string {
	return urStorageRepoText(repo.RepoId, repo.Name, repo.Kind)
}

// A clash as the wizard names it.
func urStorageClashName(clash *sidecar.DaemonStorageMigrationClash) string {
	return urStorageRepoText(clash.RepoId, clash.Name, clash.Kind)
}

// ST7's lines: why it moves, from where to where, each repo with its kind, name and size, the total against the room,
// the time estimate and how many clashes need a choice.
func urStorageWhatMovesLines(migration *sidecar.DaemonStorageMigration) []string {
	to := []string{}
	for _, store := range migration.Choices {
		to = append(to, urStorageStoreText(store))
	}
	if migration.Destination != nil {
		to = []string{urStorageStoreText(*migration.Destination)}
	}
	lines := []string{fmt.Sprintf("what moves (%s): from %s to %s", migration.Reason, urStorageStoreText(migration.Source), strings.Join(to, " or "))}
	for _, line := range migration.Notice {
		lines = append(lines, "  "+urSearchSafe(line))
	}
	short := 0 <= migration.RoomByteCount && migration.RoomByteCount < migration.ByteCount
	for _, repo := range migration.Repos {
		line := fmt.Sprintf("  %s, %s", urStorageRepoName(repo), urStorageSizeText(repo.ByteCount))
		if repo.Step == string(sidecar.SidecarMigrationStepSkipped) {
			line += ", which stays where it is"
		} else if short {
			line += ", " + repo.RepoId.String()
		}
		if repo.Vault {
			line += ", a vault's history"
		}
		if repo.JoinsAdmins {
			line += ", another of your devices made it: the move makes this one an admin of it too, for good"
		}
		if !repo.Admin {
			line += ", which this device cannot move"
			if repo.AdminDeviceId != nil {
				line += "; " + repo.AdminDeviceId.String() + " can"
			}
		}
		lines = append(lines, line)
	}
	total := "total: " + urStorageSizeText(migration.ByteCount)
	if 0 <= migration.RoomByteCount {
		total += " of " + urStorageSizeText(migration.RoomByteCount) + " room there"
		if short {
			total += ": it does not fit, so make room there, or leave a repo out with ur storage migrate --resolve=<its id> skip"
		}
	}
	if 0 < migration.EstimateMs {
		total += fmt.Sprintf(", about %s", (time.Duration(migration.EstimateMs) * time.Millisecond).Round(time.Second))
		if migration.State != string(sidecar.SidecarMigrationPending) && (!migration.NeedsReview || migration.Reviewed) {
			// the total is the whole move's, and once it began the time is what is left of it, with no repo freed yet too
			total += " left"
		}
	}
	lines = append(lines, total)
	open := 0
	for _, clash := range migration.Clashes {
		if clash.Open {
			open += 1
		}
	}
	if 0 < open {
		lines = append(lines, fmt.Sprintf("%d clashes need a choice", open))
	}
	return lines
}

// The next open clash in D-UI-5's order: detected clashes by their order, then those a repo's run raised.
func urStorageNextClash(migration *sidecar.DaemonStorageMigration) *sidecar.DaemonStorageMigrationClash {
	var next *sidecar.DaemonStorageMigrationClash
	for _, clash := range migration.Clashes {
		if !clash.Open {
			continue
		}
		if next == nil || urStorageClashRank(clash) < urStorageClashRank(next) {
			next = clash
		}
	}
	return next
}

// A clash's place in the wizard: its order, a raised one's after every detected one.
func urStorageClashRank(clash *sidecar.DaemonStorageMigrationClash) int {
	if clash.Detected && 0 < clash.Order {
		return clash.Order
	}
	return math.MaxInt
}

// ST8's lines for clash: "2 of 5" and what it meets.
func urStorageClashLines(migration *sidecar.DaemonStorageMigration, clash *sidecar.DaemonStorageMigrationClash) []string {
	detected := 0
	for _, candidate := range migration.Clashes {
		if candidate.Detected {
			detected += 1
		}
	}
	source := urStorageStoreText(migration.Source)
	destination := "the destination"
	if migration.Destination != nil {
		destination = urStorageStoreText(*migration.Destination)
	}
	heading := "clash"
	if clash.Detected && 0 < clash.Order {
		heading = fmt.Sprintf("clash %d of %d", clash.Order, detected)
	}
	lines := []string{}
	switch clash.Reason {
	case sidecar.SidecarMigrationClashSingleton:
		lines = append(lines, fmt.Sprintf("%s: %s on %s meets %s's. Your network has one of these, so it can't keep two.", heading, urStorageClashName(clash), source, destination))
	case sidecar.SidecarMigrationClashDiverged:
		lines = append(lines, fmt.Sprintf("%s: %s changed on both %s and %s since they parted.", heading, urStorageClashName(clash), source, destination))
	case sidecar.SidecarMigrationClashNoAdmin:
		lines = append(lines, fmt.Sprintf("%s: %s needs a device that may move it.", heading, urStorageClashName(clash)))
	case sidecar.SidecarMigrationClashMismatch:
		lines = append(lines, fmt.Sprintf("%s: %s did not check out at %s, so %s keeps it untouched.", heading, urStorageClashName(clash), destination, source))
	case sidecar.SidecarMigrationClashRefused:
		lines = append(lines, fmt.Sprintf("%s: %s did not take %s, so %s keeps it untouched.", heading, destination, urStorageClashName(clash), source))
	case sidecar.SidecarMigrationClashNoRoom:
		lines = append(lines, fmt.Sprintf("%s: %s does not fit at %s.", heading, urStorageClashName(clash), destination))
	default:
		lines = append(lines, fmt.Sprintf("%s: %s on %s meets one of %s's with the same name.", heading, urStorageClashName(clash), source, destination))
	}
	switch {
	case clash.Error == "":
	case clash.Reason == sidecar.SidecarMigrationClashNoAdmin:
		lines = append(lines, "  this device could not be made one: "+urSearchSafe(clash.Error))
	default:
		lines = append(lines, "  the last answer could not take effect: "+urSearchSafe(clash.Error))
	}
	return lines
}

// ST8's words for a merge, by kind.
var urStorageMergeWords = map[string]string{
	"REPO_KIND_GENERAL":   "every file from both; where both changed one, both versions are kept",
	"REPO_KIND_MAILBOX":   "every message and saved login from both, once",
	"REPO_KIND_LISTENERS": "both lists, together",
	"REPO_KIND_CONFIG":    "the device names, tags and access rules go to a review, and what is approved is signed into the destination's settings",
	"REPO_KIND_MAILCFG":   "the addresses and per-use addresses join the destination's; one on both keeps the destination's settings",
	"REPO_KIND_RECORD":    "every entry from both, in time order",
	"REPO_KIND_AGENTS":    "every entry from both, in time order",
}

// An answer as the wizard offers it: its word, then what it does.
func urStorageChoiceText(migration *sidecar.DaemonStorageMigration, clash *sidecar.DaemonStorageMigrationClash, choice string) string {
	source := urStorageStoreText(migration.Source)
	destination := "the destination"
	if migration.Destination != nil {
		destination = urStorageStoreText(*migration.Destination)
	}
	name := urSearchSafe(clash.Name)
	if name == "" {
		name = "it"
	}
	switch choice {
	case string(sidecar.SidecarMigrationKeepBoth):
		if clash.KeepBothHeld {
			return fmt.Sprintf("%s: %s's comes over as %q, and the one beside it becomes %q", choice, source, clash.Name, clash.KeepBothName)
		}
		return fmt.Sprintf("%s: %s's comes over beside %s's as %q", choice, source, destination, clash.KeepBothName)
	case string(sidecar.SidecarMigrationMerge):
		if words, ok := urStorageMergeWords[clash.Kind]; ok {
			return choice + ": " + words
		}
		return choice + ": the two become one"
	case string(sidecar.SidecarMigrationSkip):
		return fmt.Sprintf("%s: %s stays only on %s until you move or delete it there", choice, name, source)
	case string(sidecar.SidecarMigrationRetry):
		return choice + ": its move runs again from its start"
	case string(sidecar.SidecarMigrationTake):
		return choice + ": this device becomes one of its admins, for good, and moves it"
	}
	return choice
}

// ST10's progress line: the state, the repos and bytes moved of the total, and the repo moving now or what the move waits
// for. The settings' part of a move to URnetwork has no number.
func urStorageProgressLine(migration *sidecar.DaemonStorageMigration) string {
	if migration.LogStep == sidecar.StorageMoveAccount {
		return urStorageMoveAccountWords
	}
	if urStorageMoveAsks(migration) {
		return urStorageMoveAskWords
	}
	repoCount := max(len(migration.Repos), migration.RepoCount)
	line := fmt.Sprintf("%s: %d of %d repos, %s of %s", migration.State, migration.FinishedRepoCount, repoCount,
		urStorageSizeText(migration.FinishedByteCount), urStorageSizeText(migration.ByteCount))
	if waits := urStorageMoveWaitsText(migration); waits != "" {
		return line + ". " + waits
	}
	for _, repo := range migration.Repos {
		if !repo.Finished && repo.Step != "" && repo.Step != string(sidecar.SidecarMigrationStepInventoried) {
			line += fmt.Sprintf("; now %s, %s", urStorageRepoName(repo), repo.Step)
			break
		}
	}
	return line
}
