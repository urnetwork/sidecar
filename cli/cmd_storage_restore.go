// ur storage restore (DESIGN.md §18.8's Islands row, D-EVS-81; owner decisions 1158, 1271): a person whose only device is
// gone brings an export back on this computer with their 12 words. The daemon does it (sidecar's daemon_storage_restore.go),
// so a run of ur that ends leaves it going, and the next one finds it:
//
//	ur storage restore <dir>        signs this computer in where it isn't yet, checks the export in dir whole, says when it
//	                                was made, which devices it knows and what is lost, and after the person's yes restores
//	                                it with the words. This computer may read and write 72 hours later
//	ur storage restore              says how far the restore is, and goes on with it by the words, entered again: once this
//	                                computer is let in, which ends every other device's access. Where the export held a
//	                                request open by the same words, it then asks for new words, which close that one
//	ur storage restore --cancel     stops what runs. The same export goes on with it
//	ur storage restore --give-up    removes what a stopped restore wrote
//	ur storage restore --start-new  starts new, empty storage instead, before anything was restored
//
// ur starts new storage by itself on a computer that signs in to an account with none within reach, and an export goes
// into empty storage alone. So the sign-in here keeps ur from starting any (urEnrollParams.HoldsStart), until the export
// is in or the person asks for new storage.
//
// The words are read from the terminal alone, with echo off, never argv, the environment or stdin.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Where a restore stands, from sidecar.DaemonStorageRestoreStatus's phase and what it says beside it.
type urStorageRestoreStep string

const (
	// this device's storage isn't read yet: ur asks again
	urStorageRestoreUnknown urStorageRestoreStep = ""
	// this device holds no empty store of its own, so there is nothing to restore into
	urStorageRestoreNone    urStorageRestoreStep = "none"
	urStorageRestoreReady   urStorageRestoreStep = "ready"
	urStorageRestoreStopped urStorageRestoreStep = "stopped"
	// restored, and the words are entered again to begin the wait
	urStorageRestoreUnfiled urStorageRestoreStep = "unfiled"
	// the store wasn't open in the days the request stood: the words ask again, and the wait starts over
	urStorageRestoreLapsed   urStorageRestoreStep = "lapsed"
	urStorageRestoreWaiting  urStorageRestoreStep = "waiting"
	urStorageRestoreAdmitted urStorageRestoreStep = "admitted"
	// every other device is removed, and new words close the request that the export held open by the old ones
	urStorageRestoreNewCode urStorageRestoreStep = "new_code"
)

func urStorageRestoreStepOf(status *sidecar.DaemonStorageRestoreStatus) urStorageRestoreStep {
	switch {
	case status.Phase == sidecar.StorageRestoreAloneReady:
		return urStorageRestoreReady
	case status.Phase == sidecar.StorageRestoreAloneStopped:
		return urStorageRestoreStopped
	case status.Phase != sidecar.StorageRestoreAloneLocked && status.InUse:
		return urStorageRestoreNone
	case status.Phase != sidecar.StorageRestoreAloneLocked:
		return urStorageRestoreUnknown
	case status.Admitted && status.NeedsNewCode:
		return urStorageRestoreNewCode
	case status.Admitted:
		return urStorageRestoreAdmitted
	case status.Lapsed:
		return urStorageRestoreLapsed
	case status.AdmitsAtMs == 0:
		return urStorageRestoreUnfiled
	}
	return urStorageRestoreWaiting
}

// Why an act did nothing, as the person reads it (sidecar.StorageRestoreAloneReason*).
var urStorageRestoreReasons = map[string]string{
	sidecar.StorageRestoreAloneReasonWordsOther:    "these words don't belong to this export. They are another person's, or you got them after this export was made. Try an export made after you got these words",
	sidecar.StorageRestoreAloneReasonWordsReplaced: "you replaced these words before this export was made. Enter your newer 12 words",
	sidecar.StorageRestoreAloneReasonNoWords:       "this export was made before you had 12 words, so they can't open it. Only a device that is in it can",
	sidecar.StorageRestoreAloneReasonMembers:       "this export has other members. Ask one of them to open the app and let this computer in: ur login",
	sidecar.StorageRestoreAloneReasonIndexer:       "this export is of storage that a secure cloud computer kept. It can't be restored onto this computer",
	sidecar.StorageRestoreAloneReasonElsewhere: "another device has your storage online, with everything newer than this export. Let this computer in there. " +
		"If you don't have that device any more, remove it from your devices at ur.io, then run the same command again",
	sidecar.StorageRestoreAloneReasonOtherHolder: urStorageOtherHolderText,
	sidecar.StorageRestoreAloneReasonSignedIn: "nothing was removed, because our servers haven't said that your lost devices are signed out. Check that this computer is online. " +
		"Remove those devices from your devices at ur.io, then run the same command again",
	sidecar.StorageRestoreAloneReasonKnown:       "this computer is one of the export's devices. Its own storage is still here",
	sidecar.StorageRestoreAloneReasonInUse:       urStorageRestoreInUse,
	sidecar.StorageRestoreAloneReasonOtherExport: "a restore of another export, or with other words, stopped here. Go on with that export and its words, or remove what it wrote: ur storage restore --give-up",
	sidecar.StorageRestoreAloneReasonFiles:       "there is no whole export of your account in this folder. Copy the export again, or try another one",
	sidecar.StorageRestoreAloneReasonFolder:      "this folder can't be read here. Copy the export into a folder of your own, then name that one",
	sidecar.StorageRestoreAloneReasonNoRoom:      "there isn't enough room on this computer's disk. Free up some space, then run the same command again",
	sidecar.DaemonStorageRestoreUnchecked:        "the export changed while you read about it. Run the same command again",
	sidecar.StorageRestoreAloneReasonRetry:       "that didn't work. Run the same command again. ur daemon's log says more",
}

const urStorageRestoreInUse = "an export goes into empty storage alone, and this computer's storage is in use or kept on another device. " +
	"If you need nothing of it, run ur logout, then this command again"

func urStorageRestoreError(reason string) error {
	if reason == sidecar.StorageRestoreAloneReasonOtherHolder {
		return errUrStorageOtherHolder
	}
	if text, ok := urStorageRestoreReasons[reason]; ok {
		return errors.New(text)
	}
	return errors.New(urStorageRestoreReasons[sidecar.StorageRestoreAloneReasonRetry])
}

// One run of ur storage restore.
type urStorageRestore struct {
	cli     *urCli
	network string
	// what was said last of the act that runs
	told      sidecar.StorageRestoreAloneAct
	toldTenth int
}

func runUrStorageRestore(ctx context.Context, cli *urCli, options docopt.Opts) error {
	self := &urStorageRestore{cli: cli, network: urOptionString(options, "--network")}
	switch {
	case urOptionBool(options, "--start-new"):
		return self.startNew(ctx)
	case urOptionBool(options, "--cancel"):
		return self.cancel(ctx)
	case urOptionBool(options, "--give-up"):
		return self.giveUp(ctx)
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
	status, err := self.await(ctx)
	if err != nil {
		return err
	}
	switch step := urStorageRestoreStepOf(status); step {
	case urStorageRestoreReady, urStorageRestoreStopped:
		if self.told == sidecar.StorageRestoreAloneActRestore && status.Reason != "" {
			// it ran already as this command began, whose own command may be gone
			return urStorageRestoreError(status.Reason)
		}
		if dir == "" {
			if step == urStorageRestoreStopped {
				return errors.New(urStorageRestoreStoppedText(status))
			}
			return errors.New("name the folder of your export: ur storage restore <dir>. To start new, empty storage instead: ur storage restore --start-new")
		}
		return self.restore(ctx, dir)
	case urStorageRestoreUnfiled, urStorageRestoreLapsed, urStorageRestoreAdmitted:
		return self.goOn(ctx, step)
	case urStorageRestoreWaiting:
		self.tellWaiting(status)
		return nil
	case urStorageRestoreNewCode:
		self.tellNewCode()
		return nil
	}
	if dir == "" {
		cli.printf("nothing is being restored on this computer\n")
		return nil
	}
	return errors.New(urStorageRestoreInUse)
}

func urStorageRestoreStoppedText(status *sidecar.DaemonStorageRestoreStatus) string {
	of := "a restore"
	if status.StoppedExportTimeMs != 0 {
		of = "the restore of the export of " + urStorageRestoreTime(status.StoppedExportTimeMs)
	}
	return fmt.Sprintf("%s stopped halfway. Name that export's folder to go on: ur storage restore <dir>. "+
		"To remove the %s it wrote instead: ur storage restore --give-up", of, urStorageSizeText(status.StoppedByteCount))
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

// Sends one call for at most timeout and answers the status after it, or why it did nothing.
func (self *urStorageRestore) callWithin(ctx context.Context, timeout time.Duration, method string, params any, confirmed bool) (*sidecar.DaemonStorageRestoreStatus, error) {
	reply := &sidecar.DaemonStorageRestoreReply{}
	if err := self.cli.callDaemonWithin(ctx, timeout, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return reply.Restore, urStorageRestoreError(reply.Refusal.Code)
	}
	if reply.Restore == nil {
		return nil, errors.New("the daemon answered no restore")
	}
	return reply.Restore, nil
}

func (self *urStorageRestore) call(ctx context.Context, method string, params any, confirmed bool) (*sidecar.DaemonStorageRestoreStatus, error) {
	return self.callWithin(ctx, self.cli.settings.CallTimeout, method, params, confirmed)
}

// A call that names nothing but the network.
func (self *urStorageRestore) plain(ctx context.Context, method string, confirmed bool) (*sidecar.DaemonStorageRestoreStatus, error) {
	return self.call(ctx, method, &sidecar.DaemonStorageRestoreParams{Network: self.network}, confirmed)
}

// Follows what runs to its end, and answers where the restore stands then. Storage that can't be read for
// StorageRestoreStateWait, with nothing running, is an error.
func (self *urStorageRestore) await(ctx context.Context) (*sidecar.DaemonStorageRestoreStatus, error) {
	unknown := time.Duration(0)
	for {
		status, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreStatus, false)
		if err != nil {
			return nil, err
		}
		if status.Act == "" && urStorageRestoreStepOf(status) != urStorageRestoreUnknown {
			return status, nil
		}
		self.tellAct(status)
		interval := self.cli.settings.StorageExportPollInterval
		if unknown += interval; status.Act != "" {
			unknown = 0
		}
		if self.cli.settings.StorageRestoreStateWait < unknown {
			if status.Reason != "" {
				return status, nil
			}
			return nil, errors.New("this computer couldn't read your account's storage yet. ur status says why. Run the same command again")
		}
		if err := urStorageSleep(ctx, interval); err != nil {
			return nil, err
		}
	}
}

// Says what runs, and each tenth of it once.
func (self *urStorageRestore) tellAct(status *sidecar.DaemonStorageRestoreStatus) {
	if status.Act == "" {
		return
	}
	if status.Act != self.told {
		self.told, self.toldTenth = status.Act, 0
		if status.Act == sidecar.StorageRestoreAloneActCheck {
			self.cli.printf("checking the export\n")
		} else {
			self.cli.printf("restoring. It goes on if you leave, and ur storage restore finds it again\n")
		}
	}
	if status.TotalByteCount <= 0 {
		return
	}
	if tenth := int(10 * min(status.DoneByteCount, status.TotalByteCount) / status.TotalByteCount); self.toldTenth < tenth {
		self.toldTenth = tenth
		self.cli.printf("  %d%% of %s\n", 10*tenth, urStorageSizeText(status.TotalByteCount))
	}
}

// Starts an act, waits for its end and answers the status after it, or why it did nothing.
func (self *urStorageRestore) act(ctx context.Context, method string, params any) (*sidecar.DaemonStorageRestoreStatus, error) {
	status, err := self.call(ctx, method, params, true)
	if err != nil {
		return status, err
	}
	self.tellAct(status)
	if status, err = self.await(ctx); err != nil {
		return nil, err
	}
	if status.Reason != "" {
		return status, urStorageRestoreError(status.Reason)
	}
	return status, nil
}

func (self *urStorageRestore) restore(ctx context.Context, dir string) error {
	status, err := self.act(ctx, sidecar.DaemonMethodStorageRestoreCheck, &sidecar.DaemonStorageFolderParams{Network: self.network, Dir: dir})
	if err != nil {
		return err
	}
	export := status.Export
	if export == nil {
		return urStorageRestoreError(sidecar.DaemonStorageRestoreUnchecked)
	}
	self.cli.printf("This export was made on %s. Everything newer will be gone. What was erased since then comes back.\n", urStorageRestoreTime(export.TimeMs))
	self.cli.printf("It holds %s.\n", urStorageSizeText(export.ByteCount))
	self.cli.printf("Devices in this export:\n")
	for _, device := range export.Devices {
		self.cli.printf("  %s  let in on %s\n", device.SidecarId, urStorageRestoreTime(device.AdmittedMs))
	}
	switch {
	case 1 < export.MemberCount:
		return urStorageRestoreError(sidecar.StorageRestoreAloneReasonMembers)
	case !export.HasCode:
		return urStorageRestoreError(sidecar.StorageRestoreAloneReasonNoWords)
	case 0 <= export.FreeByteCount && export.FreeByteCount < export.NeedByteCount:
		self.cli.printf("It needs %s on this computer, and %s are free.\n", urStorageSizeText(export.NeedByteCount), urStorageSizeText(export.FreeByteCount))
		return urStorageRestoreError(sidecar.StorageRestoreAloneReasonNoRoom)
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
	words, err := readRecoveryCodeFromTty(self.cli)
	if err != nil {
		return err
	}
	defer clear(words)
	status, err = self.act(ctx, sidecar.DaemonMethodStorageRestoreStart,
		&sidecar.DaemonStorageRestoreWordsParams{Network: self.network, ExportId: &export.ExportId, Words: words})
	switch {
	case status != nil && urStorageRestoreStepOf(status) == urStorageRestoreUnfiled:
		return errors.New("your storage is back. Run ur storage restore and enter your 12 words once more to start the three days")
	case err != nil:
		return err
	case urStorageRestoreStepOf(status) == urStorageRestoreWaiting:
		self.tellWaiting(status)
		return nil
	case urStorageRestoreStepOf(status) == urStorageRestoreStopped:
		return errors.New(urStorageRestoreStoppedText(status))
	}
	self.cli.printf("restored. ur storage restore says how far it is\n")
	return nil
}

func (self *urStorageRestore) goOn(ctx context.Context, step urStorageRestoreStep) error {
	switch step {
	case urStorageRestoreUnfiled:
		self.cli.printf("Your storage is back. Enter your 12 words once more to start the three days.\n")
	case urStorageRestoreLapsed:
		self.cli.printf("This request ran out. Enter your 12 words to ask again. The three days start over.\n")
	default:
		self.cli.printf("This computer is let in. Enter your 12 words to open your mail and sessions. Your other devices lose their access.\n")
	}
	words, err := readRecoveryCodeFromTty(self.cli)
	if err != nil {
		return err
	}
	defer clear(words)
	return self.cli.withUrStorageOtherHolder(ctx, self.network, func() error { return self.goOnWith(ctx, words) })
}

func (self *urStorageRestore) goOnWith(ctx context.Context, words []byte) error {
	// it answers at its end: it may ask this computer's person, opens the storage and removes the other devices
	if _, err := self.callWithin(ctx, self.cli.settings.StorageRestoreGoOnTimeout, sidecar.DaemonMethodStorageRestoreContinue,
		&sidecar.DaemonStorageRestoreWordsParams{Network: self.network, Words: words}, true); err != nil {
		return err
	}
	status, err := self.await(ctx)
	if err != nil {
		return err
	}
	switch urStorageRestoreStepOf(status) {
	case urStorageRestoreWaiting:
		self.tellWaiting(status)
		return nil
	case urStorageRestoreNewCode:
		self.tellNewCode()
		return nil
	case urStorageRestoreNone:
		self.cli.printf("Your storage is back, on this computer alone. ur keychain recovery-rotate gives you new 12 words\n")
		return nil
	}
	return errors.New("this isn't finished yet. Run ur storage restore again")
}

func (self *urStorageRestore) tellWaiting(status *sidecar.DaemonStorageRestoreStatus) {
	self.cli.printf("Your storage is restored and waiting.\n")
	self.tellDates(status.AdmitsAtMs, status.LapsesAtMs)
}

func (self *urStorageRestore) tellNewCode() {
	self.cli.printf("Your storage is back, and one step is left. This export held an open request to let in another device by your 12 words, so somebody else may know them.\n")
	self.cli.printf("Get new words: ur keychain recovery-rotate. Until then no other device can use this storage.\n")
}

func (self *urStorageRestore) tellDates(admitsAtMs int64, lapsesAtMs int64) {
	from, until := urStorageRestoreTime(admitsAtMs), urStorageRestoreTime(lapsesAtMs)
	self.cli.printf("You can read and write again from %s. Run ur storage restore between then and %s and enter your 12 words again. Keep them at hand.\n", from, until)
	self.cli.printf("Mail that arrives until then may be lost. Some senders keep trying for up to five days, others give up within a day.\n")
}

// Stops what runs. What a restore wrote stays, for the same export to go on with.
func (self *urStorageRestore) cancel(ctx context.Context) error {
	before, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreStatus, false)
	if err != nil {
		return err
	}
	if before.Act == "" {
		self.cli.printf("nothing is being restored on this computer\n")
		return nil
	}
	status, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreCancel, true)
	if err != nil {
		return err
	}
	switch {
	case status.Phase == sidecar.StorageRestoreAloneStopped:
		self.cli.printf("%s\n", urStorageRestoreStoppedText(status))
	case before.Act == sidecar.StorageRestoreAloneActCheck:
		self.cli.printf("the check was stopped. Nothing was written\n")
	default:
		self.cli.printf("stopped. ur storage restore says where it stands\n")
	}
	return nil
}

// Removes what a stopped restore wrote, once the person said so to its size.
func (self *urStorageRestore) giveUp(ctx context.Context) error {
	status, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreStatus, false)
	if err != nil {
		return err
	}
	if status.Act != "" {
		return errors.New("a restore is running. Stop it first: ur storage restore --cancel")
	}
	if status.Phase != sidecar.StorageRestoreAloneStopped {
		self.cli.printf("no stopped restore is on this computer\n")
		return nil
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Remove the %s that the stopped restore wrote on this computer? Your export stays as it is", urStorageSizeText(status.StoppedByteCount)))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if _, err := self.callWithin(ctx, self.cli.settings.StorageRestoreGoOnTimeout, sidecar.DaemonMethodStorageRestoreGiveUp,
		&sidecar.DaemonStorageRestoreParams{Network: self.network}, true); err != nil {
		return err
	}
	self.cli.printf("removed. This computer waits for an export again: ur storage restore <dir>\n")
	return nil
}

func (self *urStorageRestore) startNew(ctx context.Context) error {
	status, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreStatus, false)
	if err != nil {
		return err
	}
	if status.Act != "" || status.Phase != sidecar.StorageRestoreAloneReady {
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
	if _, err := self.plain(ctx, sidecar.DaemonMethodStorageRestoreStartNew, true); err != nil {
		return err
	}
	self.cli.printf("new storage starts on this computer: ur status says when it stands\n")
	return nil
}

func urStorageRestoreTime(ms int64) string {
	return time.UnixMilli(ms).Local().Format("2006-01-02 15:04")
}
