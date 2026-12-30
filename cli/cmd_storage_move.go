// The move of a network's storage from its own devices to URnetwork, which a Team needs and a paid plan may make (owner
// decision 1322), as ur storage migrate and ur storage status show it. The settings and the list of devices move first and
// cost nothing, for a Team the person then pays, and the files follow by themselves. The daemon does the work and goes on
// with it when ur ends.
//
//	offer      no other move waits: what moves, and which devices get full access with it, then y/N. Until the yes
//	           nothing is sent
//	account    the settings move, about a minute
//	unpaid     the files stay on this computer until the Team is paid, and where that is done
//	ask        on the person's second device: what's on it joins what is there, after its own y/N (owner decision 1357)
//	the files  the wizard's own progress, or what the move waits for; a session or a removed device that it waits for is
//	           asked about
//
// On a device that doesn't do the moving it says which one does and when that was last heard from, and, once it counts as
// lost, asks whether the move goes on without it (owner decision 1292).

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon's answer to a method it doesn't have.
const urDaemonRpcMethodNotFound = -32601

const (
	urStorageMoveEncrypted    = "Your mail, sessions and files are encrypted so that only your devices can read them."
	urStorageMoveWhy          = "A Team's settings, mail, sessions and files are kept with URnetwork. " + urStorageMoveEncrypted
	urStorageMoveAccountWords = "Your settings and your list of devices are moving to URnetwork. It takes about a minute."
	urStorageMoveRunsWords    = "Keep this computer on and online until it's done: the files move only while ur runs on it."
	urStorageMoveStartWords   = "To have ur start with this computer: ur install-daemon."
	urStorageMoveInAppWords   = "Keep URnetwork open on this computer until it's done. If it closes, it goes on when you open it again."
	urStorageMoveStaysWords   = "What hasn't moved yet stays on this computer and works as before."
	urStorageMoveAskWords     = "What's on this computer isn't with URnetwork yet. It moves once you agree here."
)

// Whether a migration waits or runs. A move to URnetwork that failed goes on from its record, so it waits too.
func urStorageMigrationOpen(migration *sidecar.DaemonStorageMigration) bool {
	return !urStorageMigrationEnded(migration) ||
		migration.State == string(sidecar.SidecarMigrationFailed) && (migration.Stage != "" || urStorageMoveElsewhere(migration))
}

// Whether another device does this move to URnetwork, of which only the sizes are known here.
func urStorageMoveElsewhere(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Holder != nil && migration.Reason == string(sidecar.SidecarMigrationUpgrade) && len(migration.Repos) == 0
}

// Whether the move goes no further for now: the person pays, adds credit, frees up space or unlocks the enclave that
// restarted, which is a command of its own (ur storage unlock), another admin approves, or their first device is done.
func urStorageMoveRests(migration *sidecar.DaemonStorageMigration) bool {
	if migration.State != string(sidecar.SidecarMigrationRunning) {
		return false
	}
	switch sidecar.StorageMoveWait(migration.WaitsFor) {
	case sidecar.StorageMoveWaitCredit, sidecar.StorageMoveWaitRoom, sidecar.StorageMoveWaitPayment, sidecar.StorageMoveWaitApproval,
		sidecar.StorageMoveWaitEnclaveRestart:
		return true
	case sidecar.StorageMoveWaitNone:
		return migration.LogStep == sidecar.StorageMoveUnpaid || migration.Stage == string(sidecar.StorageMoveStageWait)
	}
	return false
}

// Whether the move waits for the person's own yes on this device, their second one.
func urStorageMoveAsks(migration *sidecar.DaemonStorageMigration) bool {
	return migration.State == string(sidecar.SidecarMigrationRunning) && migration.Stage == string(sidecar.StorageMoveStageAsk)
}

// What a move on this device asks the person, "" for nothing: the same text is the same question.
func urStorageMoveQuestion(migration *sidecar.DaemonStorageMigration) string {
	if urStorageMoveAsks(migration) {
		// with whom it names, so one that names others is asked again
		return strings.Join(slices.Concat([]string{urStorageMoveAskWords}, migration.ReaderNames, []string{""}, migration.DepositingNames), "\n")
	}
	switch sidecar.StorageMoveWait(migration.WaitsFor) {
	case sidecar.StorageMoveWaitSession, sidecar.StorageMoveWaitRemovedDevice:
		if migration.State == string(sidecar.SidecarMigrationRunning) && !urStorageMoveElsewhere(migration) {
			return urStorageMoveWaitsText(migration)
		}
	}
	return ""
}

// The device that does the moving, as a sentence names it.
func urStorageMoveDevice(migration *sidecar.DaemonStorageMigration) string {
	if !urStorageMoveElsewhere(migration) {
		return "this computer"
	}
	if name := urLastingDevice(migration.Source.Name, migration.Source.HolderId); name != "" {
		return name
	}
	return "another device"
}

// What a move waits for, or the step it is at where that isn't its files; "" for neither.
func urStorageMoveWaitsText(migration *sidecar.DaemonStorageMigration) string {
	device := urStorageMoveDevice(migration)
	switch sidecar.StorageMoveWait(migration.WaitsFor) {
	case sidecar.StorageMoveWaitNone:
		switch sidecar.StorageMoveStage(migration.Stage) {
		case sidecar.StorageMoveStageWait:
			return "What's on this computer follows once your first device's storage has moved."
		case sidecar.StorageMoveStageSwitch:
			return "This computer is changing over, which takes about a minute. You can read everything. What you write now is saved here and sent afterwards."
		case sidecar.StorageMoveStageTogether:
			return "Bringing your sessions and mail together."
		}
		return ""
	case sidecar.StorageMoveWaitCredit:
		credit := "credit"
		if 0 < migration.NeedNanoUsd {
			// never less than what is missing
			const cent = urComputeNanoUsdPerUsd / 100
			credit = urComputeEstimateUsd((migration.NeedNanoUsd + cent - 1) / cent * cent)
		}
		return fmt.Sprintf("Your credit doesn't cover the storage yet. Add %s with ur compute buy, and the move goes on.", credit)
	case sidecar.StorageMoveWaitPayment:
		return "Your plan isn't paid. What hasn't moved yet stays where it is and goes on working. The move goes on once you've paid."
	case sidecar.StorageMoveWaitApproval:
		return "The move waits for another admin to approve it."
	case sidecar.StorageMoveWaitRoom:
		return fmt.Sprintf("Free up some space on %s, and the move goes on: its disk is almost full.", device)
	case sidecar.StorageMoveWaitConnection:
		return fmt.Sprintf("The move goes on when %s is online again.", device)
	case sidecar.StorageMoveWaitServer:
		return "URnetwork doesn't answer right now. The move tries again by itself."
	case sidecar.StorageMoveWaitDevice:
		return fmt.Sprintf("The move waits for %s. Turn it on and start URnetwork there.", device)
	case sidecar.StorageMoveWaitEnclaveRestart:
		return "The enclave restarts once, to show that your storage opens there again. After a few minutes, unlock it: ur storage unlock."
	case sidecar.StorageMoveWaitUnmetered:
		return fmt.Sprintf("The move waits until %s has Wi-Fi, so that its mobile data isn't used.", device)
	case sidecar.StorageMoveWaitSession:
		if 1 < migration.WaitsForCount {
			return fmt.Sprintf("This computer changes over once these sessions are paused or finished: %s and %d more.", urLastingName(migration.WaitsForName), migration.WaitsForCount-1)
		}
		return fmt.Sprintf("This computer changes over once this session is paused or finished: %s.", urLastingName(migration.WaitsForName))
	case sidecar.StorageMoveWaitRemovedDevice:
		return fmt.Sprintf("You removed %s on this computer, but it's still in your network's list.", urStorageMoveNamed(migration.WaitsForName))
	}
	return "The move waits and goes on by itself."
}

// A device of the move by the name our servers or its own record have for it.
func urStorageMoveNamed(name string) string {
	if name = urLastingName(name); name != "" {
		return name
	}
	return "another device"
}

// How a move to URnetwork stands, nil for one that has ended and for every other migration.
func urStorageMoveLines(migration *sidecar.DaemonStorageMigration) []string {
	if urStorageHomeMove(migration) {
		return urStorageHomeLines(migration)
	}
	elsewhere, device := urStorageMoveElsewhere(migration), urStorageMoveDevice(migration)
	if !urStorageMigrationOpen(migration) || !elsewhere && migration.Stage == "" {
		return nil
	}
	lines := []string{}
	pay := fmt.Sprintf("Pay for it in the URnetwork app or at %s. Then the files follow by themselves.", urAdminTeamPageUrl)
	switch {
	case migration.LogStep == sidecar.StorageMoveUnpaid:
		lines = append(lines, fmt.Sprintf("Your settings and your list of devices are with URnetwork now. Your mail, sessions and files stay on %s until you've paid for the Team. Everything works as before.", device), pay)
	case migration.State == string(sidecar.SidecarMigrationFailed) && elsewhere:
		lines = append(lines, fmt.Sprintf("The move stopped on %s. Open URnetwork there to go on.", device))
	case migration.State == string(sidecar.SidecarMigrationFailed):
		lines = append(lines, "The move stopped: "+urLastingName(urStorageMoveReason(migration)), urStorageMoveStaysWords+" ur storage migrate tries again.")
	default:
		lines = append(lines, urStorageProgressLine(migration))
		switch {
		case migration.WaitsFor == string(sidecar.StorageMoveWaitPayment):
			lines = append(lines, pay)
		case elsewhere && migration.State == string(sidecar.SidecarMigrationPaused):
			lines = append(lines, fmt.Sprintf("Resume it on %s.", device))
		case elsewhere && migration.WaitsFor == "":
			lines = append(lines, fmt.Sprintf("%s does the moving. Keep URnetwork running there.", device))
		}
	}
	if name := urLastingName(migration.ClosedName); name != "" {
		lines = append(lines, fmt.Sprintf("Changes to %s wait until then. You can read it.", name))
	}
	if elsewhere && migration.HeardAtMs != 0 {
		lines = append(lines, "Last heard from it: "+urLastingTime(migration.HeardAtMs))
	}
	if trash := urStorageMoveTrashLine(migration); trash != "" {
		lines = append(lines, trash)
	}
	if readers := urStorageMoveReadersLine(migration); readers != "" {
		lines = append(lines, readers)
	}
	lines = append(lines, urStorageMoveReconnectLines(migration)...)
	if !elsewhere {
		lines = append(lines, urStorageStaysLines(migration, migration.Stays, "this computer")...)
	}
	return append(lines, urStorageMoveDeviceLines(migration)...)
}

// What the person would lose from this device's trash as it changes over, "" for nothing.
func urStorageMoveTrashLine(migration *sidecar.DaemonStorageMigration) string {
	if len(migration.TrashNames) == 0 {
		return ""
	}
	return fmt.Sprintf("These are still in the trash on this computer and can't be restored once it has changed over: %s. Restore now what you want to keep.", urStorageMoveNames(migration.TrashNames))
}

// Who can read the folders of this computer with the person's yes and couldn't before, "" for nobody.
func urStorageMoveReadersLine(migration *sidecar.DaemonStorageMigration) string {
	if migration.Stage != string(sidecar.StorageMoveStageAsk) || len(migration.ReaderNames) == 0 {
		return ""
	}
	return fmt.Sprintf("By the network's rules these can read the folders of this computer once they're there: %s.", urStorageMoveNames(migration.ReaderNames))
}

// Which agents and servers the person connects again once this computer has changed over, and which of them can't deliver
// into its folders until then, nil for none.
func urStorageMoveReconnectLines(migration *sidecar.DaemonStorageMigration) []string {
	lines := []string{}
	if 0 < len(migration.ReconnectNames) {
		lines = append(lines, "Connect these again: "+urStorageMoveNames(migration.ReconnectNames))
	}
	if depositing := urStorageMoveDepositingLine(migration); depositing != "" {
		lines = append(lines, depositing)
	}
	return lines
}

func urStorageMoveDepositingLine(migration *sidecar.DaemonStorageMigration) string {
	if len(migration.DepositingNames) == 0 {
		return ""
	}
	return fmt.Sprintf("These can't deliver into the folders of this computer until you've connected them again: %s.", urStorageMoveNames(migration.DepositingNames))
}

func urStorageMoveNames(names []string) string {
	clean := []string{}
	for _, name := range names {
		clean = append(clean, urLastingName(name))
	}
	return strings.Join(clean, ", ")
}

// Each device that brings a storage in, where there is more than one.
func urStorageMoveDeviceLines(migration *sidecar.DaemonStorageMigration) []string {
	if len(migration.Devices) < 2 {
		return nil
	}
	lines := []string{"Your devices:"}
	for _, device := range migration.Devices {
		name, stands := urStorageMoveNamed(device.Name), ""
		if device.This {
			name = "this computer"
		}
		switch device.State {
		case sidecar.StorageMoveDeviceMoving:
			stands = fmt.Sprintf("%s of %s", urStorageSizeText(device.MovedByteCount), urStorageSizeText(device.ByteCount))
		case sidecar.StorageMoveDeviceMoved:
			stands = "moved"
		case sidecar.StorageMoveDevicePaused:
			stands = "paused"
		case sidecar.StorageMoveDeviceFailed:
			stands = "stopped"
		case sidecar.StorageMoveDeviceWaiting:
			stands = "starts once you've paid"
			switch {
			case device.WaitsFor == sidecar.StorageMoveWaitDevice:
				stands = "starts once you agree there"
			case device.This && urStorageMoveAsks(migration):
				stands = "starts once you agree here"
			case device.This && migration.Stage == string(sidecar.StorageMoveStageWait):
				stands = "follows the first device"
			}
		default:
			continue
		}
		lines = append(lines, fmt.Sprintf("  %s: %s", name, stands))
	}
	return lines
}

// Why this device can't move the storage, from storage.look_for_team's blocked.
func urStorageMoveBlockedText(reply *sidecar.DaemonStorageLookForTeamReply, paid bool) string {
	device := urLastingName(reply.BlockedName)
	if device == "" {
		device = "the device that holds it"
	}
	switch reply.Blocked {
	case sidecar.StorageMoveBlockedDevice:
		choose := "choose Team"
		if paid {
			choose = "choose \"Move to URnetwork\" under Storage"
		}
		return fmt.Sprintf("Only %s can move it. Open URnetwork there and %s, or run ur storage migrate there.", device, choose)
	case sidecar.StorageMoveBlockedOwner:
		return "Only an Owner of this network can move its storage."
	case sidecar.StorageMoveBlockedUpdate:
		return fmt.Sprintf("Update URnetwork on %s first.", device)
	case sidecar.StorageMoveBlockedLetIn:
		return fmt.Sprintf("Let %s into your network first, or remove it.", device)
	case sidecar.StorageMoveBlockedRoom:
		room := "some space"
		if 0 < reply.NeedByteCount {
			room = urStorageSizeText(reply.NeedByteCount)
		}
		return fmt.Sprintf("Free up %s on this computer first. The move needs the space for a short time.", room)
	case sidecar.StorageMoveBlockedBusy:
		return "Another move isn't finished yet. Finish it first."
	case sidecar.StorageMoveBlockedConnection:
		return "This computer is offline. Try again when it's online."
	case sidecar.StorageMoveBlockedServer:
		return "URnetwork doesn't answer right now. Try again later."
	}
	return "URnetwork can't take this storage over. Nothing is lost, and it stays where it is."
}

// Whether the network has a paid plan, so that its files follow the settings without a payment. Without an answer it
// hasn't, and the person reads that they pay first.
func (self *urStorageWizard) paid(ctx context.Context) bool {
	if self.plans == nil {
		self.plans = &sidecar.ComputeTiers{}
		if err := callUrCompute(ctx, self.cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{Network: self.network}, false, self.plans); err != nil {
			self.plans = &sidecar.ComputeTiers{}
		}
	}
	return self.plans.NetworkPlan != "" && self.plans.NetworkPlan != "community"
}

// Whether the walk ends here for now (urStorageMoveRests). The files of a paid plan start by themselves.
func (self *urStorageWizard) rests(ctx context.Context, migration *sidecar.DaemonStorageMigration) bool {
	return urStorageMoveRests(migration) && (migration.LogStep != sidecar.StorageMoveUnpaid || !self.paid(ctx))
}

// Looks whether the network's storage can move to URnetwork for a Team, and offers it.
func (self *urStorageWizard) lookForTeam(ctx context.Context) error {
	reply := &sidecar.DaemonStorageLookForTeamReply{}
	err := self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageLookForTeam, &sidecar.DaemonStorageMigrationsParams{Network: self.network}, false, reply)
	if rpcErr := (*sidecar.DaemonRpcError)(nil); errors.As(err, &rpcErr) && rpcErr.Code == urDaemonRpcMethodNotFound {
		// an older daemon has only the moves it lists
		self.cli.printf("no migration waits\n")
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case reply.Refusal != nil:
		return urStorageRefusalError(reply.Refusal)
	case reply.Blocked != "":
		text, paid := "", self.paid(ctx)
		if !paid {
			text = urStorageMoveWhy + " "
		}
		self.cli.printf("no migration waits\n%s%s\n", text, urStorageMoveBlockedText(reply, paid))
		return nil
	case reply.Migration == nil:
		self.cli.printf("no migration waits\n")
		return nil
	}
	migration, err := self.offerMove(ctx, reply)
	if err != nil || migration == nil {
		return err
	}
	_, err = self.walk(ctx, migration)
	return err
}

// Has the daemon ask whether a plan that was just paid lets the files go. It asks by itself too, only later.
func (self *urStorageWizard) lookAgain(ctx context.Context) {
	self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageLookForTeam, &sidecar.DaemonStorageMigrationsParams{Network: self.network}, false, &sidecar.DaemonStorageLookForTeamReply{})
}

// The offer, then the person's yes, which starts the move; nil for a no.
func (self *urStorageWizard) offerMove(ctx context.Context, reply *sidecar.DaemonStorageLookForTeamReply) (*sidecar.DaemonStorageMigration, error) {
	migration, paid := reply.Migration, self.paid(ctx)
	title, why, follow := "For a Team, your storage moves to URnetwork first.", urStorageMoveWhy, "follow after you've paid."
	if paid {
		title, why, follow = "Your storage can move to URnetwork.", urStorageMoveEncrypted, "follow right after."
	}
	if 0 < migration.EstimateMs {
		follow += fmt.Sprintf(" It takes about %s, and you can use everything meanwhile.", (time.Duration(migration.EstimateMs) * time.Millisecond).Round(time.Second))
	} else {
		follow += " You can use everything meanwhile."
	}
	lines := []string{
		title,
		fmt.Sprintf("%s They're on this computer now (%s).", why, urStorageSizeText(migration.ByteCount)),
		"  Your settings and your list of devices move now. It usually takes about a minute. URnetwork can read the list, but not your settings' names or texts.",
		"  Your mail, sessions and files " + follow,
	}
	for _, line := range urStorageMoveRunsLines(self.cli, migration) {
		lines = append(lines, "  "+line)
	}
	if 0 < migration.IncludedByteCount {
		lines = append(lines, fmt.Sprintf("  %s of storage with URnetwork is included in your plan.", urStorageGbText(migration.IncludedByteCount)))
	}
	if 0 < migration.MonthNanoUsd {
		what, cost := "Storage with URnetwork", "about "+urComputeEstimateUsd(migration.MonthNanoUsd)
		if 0 < migration.IncludedByteCount {
			what = "What's above that"
		}
		if migration.MonthNanoUsd < urComputeNanoUsdPerUsd/100 {
			cost = "less than $0.01"
		}
		lines = append(lines, fmt.Sprintf("  %s is paid from your credit: %s a month.", what, cost))
	}
	lines = append(lines,
		"  When your plan ends, new mail and files need credit. Without credit, you can still read what you've stored for",
		"  90 days, or for 30 if you ended the plan yourself. Then we delete it. We'll email you first.")
	whole := []string{}
	for _, repo := range migration.Repos {
		if repo.WholeArrival && repo.Name != "" {
			whole = append(whole, repo.Name)
		}
	}
	if len(whole) != 0 {
		lines = append(lines, fmt.Sprintf("  While these move, you can read them, and changes to them wait until all of it has arrived: %s.", urStorageMoveNames(whole)))
	}
	for _, device := range migration.Devices {
		if name := urStorageMoveNamed(device.Name); !device.This && device.State == sidecar.StorageMoveDeviceWaiting {
			lines = append(lines, fmt.Sprintf("  What's on %s follows once you open URnetwork there and agree. Until then, everything on it goes on working as before. What was deleted on %s in the last 7 days can't be restored after that.", name, name))
		}
	}
	if migration.JoinsAdmins {
		lines = append(lines, "  The move makes this computer an admin of what your other devices made, too, for good. So it does for the Team's mail settings, if nobody else is one any more.")
	}
	for _, line := range urStorageStaysLines(migration, migration.Stays, "this computer") {
		lines = append(lines, "  "+line)
	}
	// the yes gives exactly these devices full access
	for _, device := range migration.Devices {
		if !device.LetIn {
			continue
		}
		line := fmt.Sprintf("  %s gets full access: it can then read all your mail, sessions and files. To take that back, you remove the device.", urStorageMoveNamed(device.Name))
		if 0 < device.PairedMillis {
			line += " Paired on " + urLastingTime(device.PairedMillis) + "."
		}
		lines = append(lines, line)
	}
	if reply.NeedsSecond {
		lines = append(lines, "  Another admin has to approve it too.")
	}
	last := "Nothing goes to URnetwork until you say yes."
	if !paid {
		last = "Nothing goes to URnetwork until you say yes, and you pay nothing before your settings have arrived. If you stop there, they stay with URnetwork, and your mail, sessions and files stay on this computer."
	}
	lines = append(lines, "  Once your plan has ended, you can move it back to a device of yours: ur storage home", last)
	self.cli.printf("%s\n", strings.Join(lines, "\n"))

	confirmed, err := confirmOnTty(self.cli, "Move and continue?")
	if err != nil {
		return nil, err
	}
	if !confirmed {
		self.cli.printf("stopped; nothing moved\n")
		return nil, nil
	}
	return self.act(ctx, sidecar.DaemonMethodStorageMigrate, &sidecar.DaemonStorageMigrateParams{
		Network: self.network, Migration: migration.MigrationId.String(), Destination: sidecar.DaemonStorageDestinationHosted,
	})
}

// Says how a move stands that waits for the person or is another device's.
func (self *urStorageWizard) printMove(migration *sidecar.DaemonStorageMigration) {
	for _, line := range urStorageMoveLines(migration) {
		self.cli.printf("%s\n", line)
	}
	if migration.WaitsFor == "" && !urStorageMoveElsewhere(migration) && !urStorageHomeElsewhere(migration) {
		// the daemon may end meanwhile
		self.cli.printf("%s\n", strings.Join(urStorageMoveRunsLines(self.cli, migration), "\n"))
	}
}

// What has to stay on until the files have moved.
func urStorageMoveRunsLines(cli *urCli, migration *sidecar.DaemonStorageMigration) []string {
	switch {
	case migration.InApp:
		return []string{urStorageMoveInAppWords}
	case urStartsWithComputer(cli):
		return []string{urStorageMoveRunsWords}
	}
	return []string{urStorageMoveRunsWords, urStorageMoveStartWords}
}

// The person's own yes on their second device (owner decision 1357): what of it moves, and what they lose with it.
func (self *urStorageWizard) agreeHere(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	size := ""
	if 0 < migration.ByteCount {
		size = " (" + urStorageSizeText(migration.ByteCount) + ")"
	}
	lines := []string{fmt.Sprintf("What's on this computer%s then joins what's already with URnetwork, encrypted so that only your devices can read it. Your network's settings count. This computer's own rules, tags and groups don't come over; you can still read them in a file.", size)}
	if trash := urStorageMoveTrashLine(migration); trash != "" {
		lines = append(lines, trash)
	}
	if readers := urStorageMoveReadersLine(migration); readers != "" {
		lines = append(lines, readers)
	}
	if 0 < len(migration.ReconnectNames) {
		lines = append(lines, "Connect these again afterwards: "+urStorageMoveNames(migration.ReconnectNames))
	}
	if depositing := urStorageMoveDepositingLine(migration); depositing != "" {
		lines = append(lines, depositing)
	}
	self.cli.printf("%s\n", strings.Join(append(lines, urStorageMoveRunsLines(self.cli, migration)...), "\n"))
	confirmed, err := confirmOnTty(self.cli, "Move this computer's storage to URnetwork too?")
	if err != nil {
		return nil, err
	}
	if !confirmed {
		self.cli.printf("stopped; nothing on this computer moved, and it works as before\n")
		return nil, nil
	}
	return self.act(ctx, sidecar.DaemonMethodStorageApproveSecond, &sidecar.DaemonStorageApproveSecondParams{
		Network: self.network, Migration: migration.MigrationId.String(), ReaderNames: migration.ReaderNames, DepositingNames: migration.DepositingNames,
	})
}

// Asks what a move waits to hear from the person; nil where they gave no answer, and the move goes on waiting.
func (self *urStorageWizard) answerMove(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	if urStorageMoveAsks(migration) {
		return self.agreeHere(ctx, migration)
	}
	self.cli.printf("%s\n", urStorageMoveWaitsText(migration))
	id := migration.MigrationId.String()
	if migration.WaitsFor == string(sidecar.StorageMoveWaitSession) {
		confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Pause %s now?", urLastingName(migration.WaitsForName)))
		if err != nil {
			return nil, err
		}
		if !confirmed {
			self.cli.printf("nothing paused; the move goes on once it has finished\n")
			return nil, nil
		}
		return self.act(ctx, sidecar.DaemonMethodStoragePauseSession, &sidecar.DaemonStorageMigrationParams{Network: self.network, Migration: id})
	}
	index, err := chooseOnTty(self.cli, "Should it leave your network too?", []string{"Remove it", "Keep it in the network"})
	if err != nil {
		return nil, err
	}
	if index < 0 {
		self.cli.printf("stopped; the move waits for an answer\n")
		return nil, nil
	}
	return self.act(ctx, sidecar.DaemonMethodStorageAnswerRemoved, &sidecar.DaemonStorageAnswerRemovedParams{Network: self.network, Migration: id, Remove: index == 0})
}

// The person kept what a second yes would give up.
var errUrStorageNothingChanged = errors.New("nothing changed")

// Another device's move: how it stands and, once that device counts as lost, whether it goes on without it.
func (self *urStorageWizard) moveElsewhere(ctx context.Context, migration *sidecar.DaemonStorageMigration) error {
	self.printMove(migration)
	if !migration.Lost {
		return nil
	}
	device, since, after := urStorageMoveDevice(migration), "for more than a day", "Changes made since it was last online"
	if migration.HeardAtMs != 0 {
		since = "since " + urLastingTime(migration.HeardAtMs)
		after = "Changes made after " + urLastingTime(migration.HeardAtMs)
	}
	self.cli.printf("The move stopped halfway, and %s hasn't answered %s. Only continue if it's lost or won't be used again. It will be removed from your network.\n", device, since)
	if words := urSignOutWords(migration.SignOut); words != "" {
		self.cli.printf("%s\n", words)
	}
	self.cli.printf("What was only on %s is gone: mail, sessions and files that no other device of yours has.\n", device)
	if migration.LostChanges {
		self.cli.printf("%s could be missing too: people or devices you added or removed, and settings. Your other devices bring back what they have seen, so keep them on until this is done. Afterwards, check your list of devices and people.\n", after)
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Continue without %s?", device))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed; the move waits for %s\n", device)
		return nil
	}
	params := &sidecar.DaemonStorageGoOnWithoutParams{Network: self.network, Migration: migration.MigrationId.String()}
	answered, err := self.sendOrAsk(ctx, sidecar.DaemonMethodStorageGoOnWithout, params, func(left []*sidecar.DaemonStorageLeft) (any, error) {
		self.cli.printf("These folders that %s brought can't be kept:\n", device)
		params.Leave = nil
		for _, repo := range left {
			why := "it didn't arrive whole, or is someone else's own"
			if repo.Keyless {
				why = "only " + device + " can read it"
			}
			self.cli.printf("  %s  %s\n", repo.RepoId, why)
			params.Leave = append(params.Leave, repo.RepoId)
		}
		self.cli.printf("Yours go to the trash for 7 days. If %s can still be turned on, turn it on instead: it goes on by itself.\n", device)
		if confirmed, err := confirmOnTty(self.cli, "Continue without these folders too?"); err != nil || !confirmed {
			return nil, err
		}
		return params, nil
	})
	if errors.Is(err, errUrStorageNothingChanged) {
		self.cli.printf("no folder was given up; the move waits for %s\n", device)
		return nil
	}
	if turnOn := (*urStorageTurnOnError)(nil); errors.As(err, &turnOn) {
		self.cli.printf("Another computer of your network may still be able to read what %s brought. Turn these on first, leave them on for a few minutes, and then run this again:\n", device)
		for _, holder := range turnOn.devices {
			self.cli.printf("  %s\n", urStorageTurnOnWords(holder))
		}
		self.cli.printf("Remove any that won't come back from your network. No folder was given up.\n")
		return nil
	}
	if err != nil {
		return err
	}
	self.cli.printf("the move goes on without %s\n", device)
	if answered != nil {
		self.printMove(answered)
	}
	return nil
}

// The refusal of a yes that has to wait for computers to be on.
type urStorageTurnOnError struct {
	devices []*sidecar.DaemonStorageTurnOn
	cause   error
}

func (self *urStorageTurnOnError) Error() string {
	return self.cause.Error()
}

func (self *urStorageTurnOnError) Unwrap() error {
	return self.cause
}

func urStorageTurnOnWords(device *sidecar.DaemonStorageTurnOn) string {
	name := urLastingDevice(device.Name, nil)
	if name == "" {
		name = "a device without a name"
	}
	if device.Phone {
		name += " (phone)"
	}
	if device.HeardAtMs != 0 {
		name += ", last online " + urLastingTime(device.HeardAtMs)
	}
	return name
}

// The lines ur storage status adds for each move to URnetwork that has begun. Without an answer it has none: the state
// above them stands by itself.
func urStorageStatusMoveLines(ctx context.Context, cli *urCli, network string) []string {
	migrations, err := (&urStorageWizard{cli: cli, network: network}).list(ctx)
	if err != nil {
		return nil
	}
	lines := []string{}
	for _, migration := range migrations {
		for _, line := range urStorageMoveLines(migration) {
			label := ""
			if len(lines) == 0 {
				label = "move:"
			}
			lines = append(lines, fmt.Sprintf("%-11s %s", label, line))
		}
	}
	return lines
}

// Why migration stopped, with the names of its repositories in the place of their ids: the core's words have those, since they
// go to a log too.
func urStorageMoveReason(migration *sidecar.DaemonStorageMigration) string {
	reason := migration.Error
	for _, repo := range migration.Repos {
		if repo.Name == "" {
			continue
		}
		if repo.Error == sidecar.StorageRepoDamagedWords {
			return fmt.Sprintf("%q: %s", repo.Name, repo.Error)
		}
		reason = strings.ReplaceAll(reason, repo.RepoId.String(), fmt.Sprintf("%q", repo.Name))
	}
	return reason
}
