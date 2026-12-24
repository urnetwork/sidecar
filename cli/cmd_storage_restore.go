// ur storage restore (DESIGN.md §18.8's Islands row, D-EVS-81; owner decisions 1158, 1271): a person whose only device is
// gone brings an export back on this computer with their 12 words. The daemon does it (sidecar's daemon_storage_restore.go):
//
//	ur storage restore <dir>        signs this computer in where it isn't yet, checks the export in dir whole, says when it
//	                                was made, which devices it knows and what is lost, and after the person's yes restores
//	                                it with the words. This computer may read and write 72 hours later
//	ur storage restore              says how far the restore is, and goes on with it by the words, entered again: once this
//	                                computer is let in, which ends every other device's access
//	ur storage restore --start-new  starts new, empty storage instead, before anything was restored
//
// ur starts new storage by itself on a computer that signs in to an account with none within reach, and an export goes
// into empty storage alone. So the sign-in here keeps ur from starting any (urEnrollParams.HoldsStart), until the export
// is in or the person asks for new storage.
//
// The words are read from the terminal alone, with echo off, never argv, the environment or stdin.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Why an act did nothing, as the person reads it (sidecar.DaemonStorageRestoreError*).
var urStorageRestoreErrors = map[string]string{
	sidecar.DaemonStorageRestoreErrorWordsOther:    "these words don't belong to this export. They are another person's, or you got them after this export was made. Try an export made after you got these words",
	sidecar.DaemonStorageRestoreErrorWordsReplaced: "you replaced these words before this export was made. Enter your newer 12 words",
	sidecar.DaemonStorageRestoreErrorNoWords:       "this export was made before you had 12 words, so they can't open it. Only a device that is in it can",
	sidecar.DaemonStorageRestoreErrorMembers:       "this export has other members. Ask one of them to open the app and let this computer in: ur login",
	sidecar.DaemonStorageRestoreErrorIndexer:       "this export is of storage that a separate indexer kept. It has to be set up again with its indexer",
	sidecar.DaemonStorageRestoreErrorKnown:         "this computer is one of the export's devices. Its own storage is still here",
	sidecar.DaemonStorageRestoreErrorInUse:         urStorageRestoreInUse,
	sidecar.DaemonStorageRestoreErrorFiles:         "there is no whole export of your account in this folder. Copy the export again, or try another one",
	sidecar.DaemonStorageRestoreErrorNoRoom:        "there isn't enough room on this computer's disk. Free up some space, then run the same command again",
	sidecar.DaemonStorageRestoreErrorUnchecked:     "the export changed while you read about it. Run the same command again",
	sidecar.DaemonStorageRestoreErrorRetry:         "that didn't work. Run the same command again. ur daemon's log says more",
}

const urStorageRestoreInUse = "an export goes into empty storage alone, and this computer's storage is in use or kept on another device. " +
	"If you need nothing of it, run ur logout, then this command again"

func urStorageRestoreError(errorId string) error {
	if text, ok := urStorageRestoreErrors[errorId]; ok {
		return errors.New(text)
	}
	return errors.New(urStorageRestoreErrors[sidecar.DaemonStorageRestoreErrorRetry])
}

// One run of ur storage restore.
type urStorageRestore struct {
	cli     *urCli
	network string
	// what was said last of the act that runs
	told string
}

func runUrStorageRestore(ctx context.Context, cli *urCli, options docopt.Opts) error {
	self := &urStorageRestore{cli: cli, network: urOptionString(options, "--network")}
	if urOptionBool(options, "--start-new") {
		return self.startNew(ctx)
	}
	dir := urOptionString(options, "<dir>")
	if dir != "" {
		absolute, err := urStorageAbsoluteDir(dir)
		if err != nil {
			return err
		}
		// before a sign-in, which would be for nothing
		if info, err := os.Stat(absolute); err != nil || !info.IsDir() {
			return fmt.Errorf("%s is no folder that can be read here", absolute)
		}
		dir = absolute
	}
	if err := self.signIn(ctx, dir, urOptionBool(options, "--device")); err != nil {
		return err
	}
	state, err := self.await(ctx, func(reply *sidecar.DaemonStorageRestoreReply) bool {
		return reply.Act == "" && reply.State != sidecar.DaemonStorageRestoreUnknown
	})
	if err != nil {
		return err
	}
	switch state.State {
	case sidecar.DaemonStorageRestoreReady, sidecar.DaemonStorageRestoreStopped:
		if dir == "" {
			if state.State == sidecar.DaemonStorageRestoreStopped {
				return errors.New("a restore stopped halfway. Name the same export's folder to go on: ur storage restore <dir>")
			}
			return errors.New("name the folder of your export: ur storage restore <dir>. To start new, empty storage instead: ur storage restore --start-new")
		}
		return self.restore(ctx, dir)
	case sidecar.DaemonStorageRestoreUnfiled, sidecar.DaemonStorageRestoreLapsed, sidecar.DaemonStorageRestoreAdmitted:
		return self.goOn(ctx, state.State)
	case sidecar.DaemonStorageRestoreWaiting:
		self.tellWaiting(state)
		return nil
	}
	if dir == "" {
		cli.printf("nothing is being restored on this computer\n")
		return nil
	}
	return errors.New(urStorageRestoreInUse)
}

// Signs this computer in as ur login does, where the daemon holds no client yet, and has it start no storage.
func (self *urStorageRestore) signIn(ctx context.Context, dir string, device bool) error {
	status := &urStatusReply{}
	if err := self.cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil {
		return err
	}
	if status.State != "" && status.State != string(sidecar.SidecarStateUnenrolled) {
		return nil
	}
	if dir == "" {
		return errors.New("name the folder of your export: ur storage restore <dir>")
	}
	login := self.cli.login
	if device {
		login = self.cli.loginDevice
	}
	if login == nil {
		return errors.New("ur storage restore signs this computer in, which this build can't do")
	}
	authKey, drop, err := login(ctx, self.cli, nil)
	// the OAuth token goes before anything else runs: only the single-use key outlives it
	if drop != nil {
		drop()
	}
	if err != nil {
		return err
	}
	_, err = enrollThroughDaemon(ctx, self.cli, &urEnrollParams{AuthKey: authKey, Network: self.network, HoldsStart: true})
	return err
}

func (self *urStorageRestore) call(ctx context.Context, method string, params any, confirmed bool) (*sidecar.DaemonStorageRestoreReply, error) {
	reply := &sidecar.DaemonStorageRestoreReply{}
	if err := self.cli.callDaemon(ctx, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// Asks for the state until is holds for it. A state that isn't known for StorageRestoreStateWait, with nothing being
// done, is an error.
func (self *urStorageRestore) await(ctx context.Context, is func(reply *sidecar.DaemonStorageRestoreReply) bool) (*sidecar.DaemonStorageRestoreReply, error) {
	unknown := time.Duration(0)
	for {
		reply, err := self.call(ctx, sidecar.DaemonMethodStorageRestoreState, &sidecar.DaemonStorageStatusParams{Network: self.network}, false)
		if err != nil {
			return nil, err
		}
		if is(reply) {
			return reply, nil
		}
		self.tellAct(reply.Act)
		interval := self.cli.settings.StorageExportPollInterval
		if unknown += interval; reply.Act != "" {
			unknown = 0
		}
		if self.cli.settings.StorageRestoreStateWait < unknown {
			return nil, errors.New("this computer couldn't read your account's storage yet. ur status says why. Run the same command again")
		}
		if err := urStorageSleep(ctx, interval); err != nil {
			return nil, err
		}
	}
}

func (self *urStorageRestore) tellAct(act string) {
	if act == self.told {
		return
	}
	self.told = act
	switch act {
	case sidecar.DaemonStorageRestoreActCheck:
		self.cli.printf("checking the export\n")
	case sidecar.DaemonStorageRestoreActBegin:
		self.cli.printf("restoring. If this is cut off, the same command goes on with it\n")
	}
}

// Begins an act, waits for its end and answers the state after it, or why it did nothing.
func (self *urStorageRestore) act(ctx context.Context, method string, params any) (*sidecar.DaemonStorageRestoreReply, error) {
	reply, err := self.call(ctx, method, params, true)
	if err != nil {
		return nil, err
	}
	self.tellAct(reply.Act)
	// the store is closed while an act has it, and reads as unknown until it is open again
	reply, err = self.await(ctx, func(reply *sidecar.DaemonStorageRestoreReply) bool {
		return reply.Act == "" && (reply.Error != "" || reply.State != sidecar.DaemonStorageRestoreUnknown)
	})
	if err != nil {
		return nil, err
	}
	if reply.Error != "" {
		return reply, urStorageRestoreError(reply.Error)
	}
	return reply, nil
}

func (self *urStorageRestore) restore(ctx context.Context, dir string) error {
	reply, err := self.act(ctx, sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Network: self.network, Dir: dir})
	if err != nil {
		return err
	}
	export := reply.Export
	if export == nil {
		return urStorageRestoreError(sidecar.DaemonStorageRestoreErrorUnchecked)
	}
	self.cli.printf("This export was made on %s. Everything newer will be gone.\n", urStorageRestoreTime(export.TimeMs))
	self.cli.printf("Devices in this export:\n")
	for _, device := range export.Devices {
		self.cli.printf("  %s  let in on %s\n", device.SidecarId, urStorageRestoreTime(device.AdmittedMs))
	}
	switch {
	case 1 < export.MemberCount:
		return urStorageRestoreError(sidecar.DaemonStorageRestoreErrorMembers)
	case !export.HasCode:
		return urStorageRestoreError(sidecar.DaemonStorageRestoreErrorNoWords)
	}
	self.cli.printf("If you still have one, answer no and let this computer in on it instead. That doesn't take three days.\n")
	self.tellDates(export.AdmitsAtMs, export.LapsesAtMs)
	confirmed, err := confirmOnTty(self.cli, "Do you have no other device left? Those above lose their access")
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing was restored\n")
		return nil
	}
	reply, err = self.enterWords(ctx, sidecar.DaemonMethodStorageRestoreBegin, &export.ExportId)
	switch {
	case reply != nil && reply.State == sidecar.DaemonStorageRestoreUnfiled:
		return errors.New("your storage is back. Run ur storage restore and enter your 12 words once more to start the three days")
	case err != nil:
		return err
	case reply.State == sidecar.DaemonStorageRestoreWaiting:
		self.tellWaiting(reply)
		return nil
	}
	self.cli.printf("restored. ur storage restore says how far it is\n")
	return nil
}

func (self *urStorageRestore) goOn(ctx context.Context, state string) error {
	switch state {
	case sidecar.DaemonStorageRestoreUnfiled:
		self.cli.printf("Your storage is back. Enter your 12 words once more to start the three days.\n")
	case sidecar.DaemonStorageRestoreLapsed:
		self.cli.printf("This request ran out. Enter your 12 words to ask again. The three days start over.\n")
	default:
		self.cli.printf("This computer is let in. Enter your 12 words to open your mail and sessions. Your other devices lose their access.\n")
	}
	reply, err := self.enterWords(ctx, sidecar.DaemonMethodStorageRestoreGoOn, nil)
	switch {
	case err != nil:
		return err
	case reply.State == sidecar.DaemonStorageRestoreWaiting:
		self.tellWaiting(reply)
		return nil
	case reply.State == sidecar.DaemonStorageRestoreNone:
		self.cli.printf("Your storage is back, on this computer alone. ur keychain recovery-rotate gives you new 12 words\n")
		return nil
	}
	return errors.New("this isn't finished yet. Run ur storage restore again")
}

// Reads the words from the terminal and begins method with them.
func (self *urStorageRestore) enterWords(ctx context.Context, method string, exportId *sidecar.Id) (*sidecar.DaemonStorageRestoreReply, error) {
	words, err := readRecoveryCodeFromTty(self.cli)
	if err != nil {
		return nil, err
	}
	defer clear(words)
	return self.act(ctx, method, &sidecar.DaemonStorageRestoreParams{Network: self.network, ExportId: exportId, Words: words})
}

func (self *urStorageRestore) tellWaiting(reply *sidecar.DaemonStorageRestoreReply) {
	self.cli.printf("Your storage is restored and waiting.\n")
	self.tellDates(reply.AdmitsAtMs, reply.LapsesAtMs)
}

func (self *urStorageRestore) tellDates(admitsAtMs int64, lapsesAtMs int64) {
	from, until := urStorageRestoreTime(admitsAtMs), urStorageRestoreTime(lapsesAtMs)
	self.cli.printf("You can read and write again from %s. Run ur storage restore between then and %s and enter your 12 words again. Keep them at hand.\n", from, until)
	self.cli.printf("Mail that arrives until then may be lost. Some senders keep trying for up to five days, others give up within a day.\n")
}

func (self *urStorageRestore) startNew(ctx context.Context) error {
	reply, err := self.call(ctx, sidecar.DaemonMethodStorageRestoreState, &sidecar.DaemonStorageStatusParams{Network: self.network}, false)
	if err != nil {
		return err
	}
	if reply.Act != "" || reply.State != sidecar.DaemonStorageRestoreReady {
		return errors.New("new storage can't start here now: this computer has storage, or a restore is on its way")
	}
	confirmed, err := confirmOnTty(self.cli, "Start new, empty storage on this computer? An export can't be restored into it afterwards")
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if _, err := self.call(ctx, sidecar.DaemonMethodStorageRestoreStartNew, &sidecar.DaemonStorageStatusParams{Network: self.network}, true); err != nil {
		return err
	}
	self.cli.printf("new storage starts on this computer: ur status says when it stands\n")
	return nil
}

func urStorageRestoreTime(ms int64) string {
	return time.UnixMilli(ms).Local().Format("2006-01-02 15:04")
}
