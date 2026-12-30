// The storage's moves that the person chooses, as ur storage home, move and cancel show them (owner decision 1593; the
// core's storage_home.go, the daemon's daemon_storage_home.go):
//
//	ur storage home            from our servers to this computer, once no plan keeps it there
//	ur storage move [<device>] from the device that holds it to another one, by its name or id; without one ur lists them
//	                           and asks. An enclave in the person's cloud account is one of them, and so is URnetwork
//	                           while an enclave has the storage
//	ur storage cancel          takes such a move back while it has changed nothing for anybody
//
// What moves, what one device alone means and what is in the way is said first, then y/N on /dev/tty; until the yes
// nothing is sent. Then it is followed to its end, and it goes on by itself when ur ends. Run again, the first two follow
// the move that is under way, as ur storage migrate and ur storage status do.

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

const (
	urStorageHomeSecondCopy = "Keep a second copy: ur storage export <dir> writes one to a drive, and ur storage copies add <device> keeps a full one on another of your devices."
	urStorageHomeCommitted  = "The change-over has begun, so the move goes on to its end."
)

// ur storage home, and with home false ur storage move to device, "" for the one that the person picks.
func runUrStorageHome(ctx context.Context, cli *urCli, network string, home bool, device string) error {
	wizard := &urStorageWizard{cli: cli, network: network}
	migrations, err := wizard.list(ctx)
	if err != nil {
		return err
	}
	for _, migration := range migrations {
		if !urStorageMigrationOpen(migration) || urStorageHomeProposed(migration) {
			continue
		}
		if !urStorageHomeMove(migration) {
			return errors.New("another move isn't finished yet. Finish it first: ur storage migrate")
		}
		// one storage has one move at a time, so what stands is shown before anything else is asked
		cli.printf("Your storage is moving to %s already.\n", urStorageHomePlace(migration))
		_, err = wizard.walk(ctx, migration)
		return err
	}
	migration, err := wizard.startHome(ctx, home, device)
	if err != nil || migration == nil {
		return err
	}
	_, err = wizard.walk(ctx, migration)
	return err
}

// Looks at what would move home, or to device, says it and starts the move on the person's yes; nil for a no, and where
// there is nothing to move.
func (self *urStorageWizard) startHome(ctx context.Context, home bool, device string) (*sidecar.DaemonStorageMigration, error) {
	direction := sidecar.StorageHomeToDevice
	if home {
		direction = sidecar.StorageHomeFromServers
	}
	look := &sidecar.DaemonStorageLookHomeReply{}
	params := &sidecar.DaemonStorageLookHomeParams{Network: self.network, Direction: string(direction)}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageLookHome, params, false, look); err != nil {
		return nil, err
	}
	switch {
	case look.Refusal != nil:
		return nil, urStorageRefusalError(look.Refusal)
	case look.Migration == nil && home:
		self.cli.printf("Your storage is on a device of your own already. To move it to another one: ur storage move\n")
		return nil, nil
	case look.Migration == nil:
		self.cli.printf("Your storage is with URnetwork. To move it to this computer: ur storage home\n")
		return nil, nil
	}
	place, err := self.homePlace(look, home, device)
	if err != nil || place == nil {
		return nil, err
	}
	return self.offerHome(ctx, look, place)
}

// The device that takes the storage: this one for home, else the one named or picked; nil where the person picked none.
func (self *urStorageWizard) homePlace(look *sidecar.DaemonStorageLookHomeReply, home bool, device string) (*sidecar.DaemonStoragePlace, error) {
	places := look.Places
	if look.Blocked != "" {
		return nil, errors.New(urStorageHomeBlockedText(look.Blocked, look.BlockedName, look.NeedByteCount))
	}
	if len(places) == 0 {
		return nil, errors.New(urStorageHomeBlockedText(sidecar.StorageHomeBlockedNoDevice, "", 0))
	}
	place := places[0]
	switch {
	case home:
	case device != "":
		found := slices.DeleteFunc(slices.Clone(places), func(place *sidecar.DaemonStoragePlace) bool {
			if place.Servers {
				return !strings.EqualFold(device, "urnetwork")
			}
			return !strings.EqualFold(place.Name, device) && !strings.HasPrefix(place.ClientId.String(), strings.ToLower(device))
		})
		if len(found) == 0 {
			return nil, fmt.Errorf("no device that can hold your storage is called %q. ur storage move lists them", device)
		}
		if 1 < len(found) {
			return nil, fmt.Errorf("%q names more than one device: use its id, as ur storage move lists it", device)
		}
		place = found[0]
	default:
		answers := []string{}
		for _, place := range places {
			answers = append(answers, urStorageHomePlaceLine(place))
		}
		index, err := chooseOnTty(self.cli, "Which device will hold your storage?", answers)
		if err != nil {
			return nil, err
		}
		if index < 0 {
			self.cli.printf("stopped; nothing moved\n")
			return nil, nil
		}
		place = places[index]
	}
	if place.Blocked != "" {
		return nil, errors.New(urStorageHomeBlockedText(place.Blocked, place.Name, look.NeedByteCount))
	}
	return place, nil
}

// What moves to place and what it means, then the person's yes, which starts the move; nil for a no.
func (self *urStorageWizard) offerHome(ctx context.Context, look *sidecar.DaemonStorageLookHomeReply, place *sidecar.DaemonStoragePlace) (*sidecar.DaemonStorageMigration, error) {
	migration, to, alone := look.Migration, "this computer", "this computer"
	if !place.This && !place.Servers {
		to = urStorageMoveNamed(place.Name)
		alone = to
	}
	size := ""
	if 0 < migration.ByteCount {
		size = " (" + urStorageSizeText(migration.ByteCount) + ")"
	}
	lines := []string{fmt.Sprintf("Your settings, mail, sessions and files move to %s%s.", to, size)}
	if place.Servers {
		lines = append(lines, "  From there they go on to URnetwork by themselves, if you have a plan with storage. Without one they stay on this computer.")
	}
	if 0 < migration.EstimateMs {
		lines = append(lines, fmt.Sprintf("  It takes about %s, and you can use everything meanwhile. Near the end, changes wait until it's done.",
			(time.Duration(migration.EstimateMs)*time.Millisecond).Round(time.Second)))
	}
	switch {
	case place.Enclave:
		lines = append(lines,
			fmt.Sprintf("  %s restarts once first, to show that your storage opens there again. That takes a few minutes, and then you unlock it: ur storage unlock.", to),
			"  So it is each time your cloud provider restarts it, which can happen at any time: your storage stays locked until you unlock it.",
			"  After a restart, only one of your own devices can unlock it. If you lose your only device, everything on it is lost, and a recovery code doesn't help.",
			"  Sign in on a second device first, or write a copy to a drive: ur storage export <dir>")
		if place.EndsMs != 0 {
			lines = append(lines, "  "+urStorageEnclaveEndsText(to, place.EndsMs))
		}
	case place.This, place.Servers:
		for _, line := range urStorageMoveRunsLines(self.cli, migration) {
			lines = append(lines, "  "+line)
		}
	default:
		lines = append(lines, fmt.Sprintf("  Open URnetwork on %s and keep it open until your storage has moved.", to))
	}
	if place.Enclave {
		lines = append(lines, fmt.Sprintf("  From then on %s alone holds it, encrypted for your devices. If you delete it or stop paying for it, everything that's only there is lost. Move your storage away first.", alone))
	} else {
		lines = append(lines, fmt.Sprintf("  From then on %s alone holds it. If it breaks or gets lost, everything that's only there is lost too.", alone))
	}
	lines = append(lines, "  "+urStorageHomeSecondCopy)
	switch {
	case place.Phone:
		lines = append(lines, fmt.Sprintf("  Your other devices can open it only while URnetwork is open on %s.", to))
	case !place.Enclave:
		lines = append(lines, fmt.Sprintf("  Your other devices can open it while %s is on and online.", to))
	}
	if place.Browser {
		lines = append(lines, "  If that browser's data is cleared, all of it is gone. A phone or a computer keeps it safer.")
	}
	if place.JoinsAdmins {
		lines = append(lines, fmt.Sprintf("  The move makes %s an admin of what your other devices made, too, for good. So it does for the Team's mail settings, if nobody else is one any more.", to))
	}
	for _, line := range urStorageStaysLines(migration, place.Stays, "") {
		lines = append(lines, "  "+line)
	}
	if deleted := urStorageDeletedLine(look.DeletedRepoIds); deleted != "" {
		lines = append(lines, "  "+deleted)
	}
	lines = append(lines, "  The copy where it is now is deleted only once the new one was read back whole and both are the same.")
	if look.NeedsSecond {
		lines = append(lines, "  Another admin has to approve it too.")
	}
	self.cli.printf("%s\n", strings.Join(append(lines, "Nothing moves until you say yes."), "\n"))

	if place.EndsMs != 0 {
		// a yes of its own to the day, beside the one to the move
		confirmed, err := confirmOnTty(self.cli, urStorageEnclaveEndsText(to, place.EndsMs)+" Do you want to go on?")
		if err != nil {
			return nil, err
		}
		if !confirmed {
			self.cli.printf("stopped; nothing moved\n")
			return nil, nil
		}
	}
	question := fmt.Sprintf("Move your storage to %s?", to)
	if place.Servers {
		question = "Move your storage to URnetwork?"
	}
	confirmed, err := confirmOnTty(self.cli, question)
	if err != nil {
		return nil, err
	}
	if !confirmed {
		self.cli.printf("stopped; nothing moved\n")
		return nil, nil
	}
	begun, err := self.act(ctx, sidecar.DaemonMethodStorageMigrate, &sidecar.DaemonStorageMigrateParams{
		Network: self.network, Migration: migration.MigrationId.String(), Destination: place.ClientId.String(), EndsMs: place.EndsMs,
	})
	if err == nil {
		self.cli.printf("The move has begun. It goes on by itself when this command ends: ur storage status says how far it is.\n")
	}
	return begun, err
}

// What the person can restore only before the move, "" for nothing.
func urStorageDeletedLine(repoIds []sidecar.Id) string {
	if len(repoIds) == 0 {
		return ""
	}
	ids := []string{}
	for _, repoId := range repoIds {
		ids = append(ids, repoId.String())
	}
	return fmt.Sprintf("What was deleted in the last 7 days doesn't move and can't be restored afterwards: %s. Restore now what you want to keep: ur evs restore <repo_id>",
		strings.Join(ids, ", "))
}

// That the storage has to leave the enclave to again by the day of endsMs, or is lost.
func urStorageEnclaveEndsText(to string, endsMs int64) string {
	return fmt.Sprintf("%s can hold your storage only until %s. Move your storage out by then, or it's lost for good.",
		to, time.UnixMilli(endsMs).Local().Format("2 January 2006"))
}

// ur storage cancel: the move that is under way, taken back after the person's yes.
func runUrStorageCancel(ctx context.Context, cli *urCli, network string) error {
	wizard := &urStorageWizard{cli: cli, network: network}
	migrations, err := wizard.list(ctx)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(migrations, func(migration *sidecar.DaemonStorageMigration) bool {
		return urStorageHomeMove(migration) && !urStorageOwnPart(migration) && urStorageMigrationOpen(migration)
	})
	if index < 0 {
		cli.printf("no move to a device of yours is under way\n")
		return nil
	}
	migration := migrations[index]
	if !migration.CanCancel {
		return errors.New(urStorageHomeCommitted)
	}
	confirmed, err := confirmOnTty(cli, "Cancel the move? Your storage stays where it is. What was copied for the move is deleted again.")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed; the move goes on\n")
		return nil
	}
	// a move that is taken back leaves no record to answer
	if _, err := wizard.send(ctx, sidecar.DaemonMethodStorageCancelMove, &sidecar.DaemonStorageMigrationParams{Network: network, Migration: migration.MigrationId.String()}); err != nil {
		return err
	}
	cli.printf("cancelled; your storage stays where it is\n")
	return nil
}

// Whether the person chose this move: home from our servers or to another device.
func urStorageHomeMove(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Direction != ""
}

// Whether this computer only wrote down that the storage may come here, as a plan ended: nobody said yes to it, and
// ur storage home and ur storage migrate ask with the same words.
func urStorageHomeProposed(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Direction == "" && migration.State == string(sidecar.SidecarMigrationPending) &&
		(migration.Reason == string(sidecar.SidecarMigrationDowngrade) || migration.Reason == string(sidecar.SidecarMigrationLapse))
}

// Whether the storage arrives on this computer, which then does the moving.
func urStorageHomeArrivesHere(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Driver != nil && migration.Destination != nil && migration.Destination.HolderId != nil && *migration.Driver == *migration.Destination.HolderId
}

// Whether another device does such a move, which this one only shows.
func urStorageHomeElsewhere(migration *sidecar.DaemonStorageMigration) bool {
	return urStorageHomeMove(migration) && !urStorageHomeArrivesHere(migration)
}

// The device that such a move goes to, as a sentence names it.
func urStorageHomePlace(migration *sidecar.DaemonStorageMigration) string {
	switch {
	case urStorageHomeArrivesHere(migration):
		return "this computer"
	case migration.Destination != nil && migration.Destination.Mode == string(sidecar.StorageModeHosted):
		return "URnetwork"
	case migration.Destination != nil:
		return urStorageMoveNamed(migration.Destination.Name)
	}
	return "another device"
}

// A device in the list to choose from: its name, its id where the name alone is no way to name it, and what is in the way.
func urStorageHomePlaceLine(place *sidecar.DaemonStoragePlace) string {
	if place.Servers {
		line := "URnetwork, by way of this computer"
		if place.Blocked != "" {
			line += ". This computer can't take it now"
		}
		return line
	}
	line := urStorageMoveNamed(place.Name) + ", " + place.ClientId.String()
	if place.This {
		line += ", this computer"
	}
	if place.Phone {
		line += ", a phone"
	}
	if place.Browser {
		line += ", a browser"
	}
	if place.Enclave {
		line += ", an enclave in your cloud account"
	}
	if place.HeardAtMs != 0 {
		line += ", last heard from " + urLastingTime(place.HeardAtMs)
	}
	switch place.Blocked {
	case "":
	case sidecar.StorageHomeBlockedAway:
		line += ". It isn't online"
	case sidecar.StorageMoveBlockedRoom:
		line += ". It doesn't have enough room"
	default:
		line += ". It can't take it now"
	}
	return line
}

// Why the storage can't move to a device of the person's now, and what helps.
func urStorageHomeBlockedText(blocked string, name string, needByteCount int64) string {
	switch blocked {
	case sidecar.StorageHomeBlockedPlan:
		return "your plan keeps its storage with URnetwork. Once the plan has ended, you can move it to a device of yours"
	case sidecar.StorageHomeBlockedNoDevice:
		return "none of your other devices can hold your storage. Add a phone or a computer first"
	case sidecar.StorageHomeBlockedAway:
		return fmt.Sprintf("%s isn't online. Open URnetwork there, then try again", urStorageMoveNamed(name))
	case sidecar.StorageMoveBlockedDevice:
		return "run this on the computer that should hold your storage, or open URnetwork there and move it"
	}
	text := urStorageMoveBlockedText(&sidecar.DaemonStorageLookForTeamReply{Blocked: blocked, BlockedName: name, NeedByteCount: needByteCount}, true)
	return strings.TrimSuffix(text, ".")
}

// Why a move into an enclave stopped, "" for another reason.
func urStorageEnclaveStoppedText(code string) string {
	switch code {
	case sidecar.StorageRefusalEnclaveUnconfirmed:
		return "The enclave didn't open your storage again after its restart. Your storage is where it was, and nothing is lost."
	case sidecar.StorageRefusalEnclaveGone:
		return "The enclave was deleted before your storage was there. Your storage is where it was, and nothing is lost."
	case sidecar.StorageRefusalEnclaveBack:
		return "The move was taken back. Your storage is where it was."
	case sidecar.StorageRefusalEnclaveOpens:
		return "You have unlocked the enclave already, so your storage may be there now. To keep it here instead, delete the enclave first: ur cloud lists it."
	}
	return ""
}

// Such a move's one line: what is done now or what it waits for, and how far it is.
func urStorageHomeProgressLine(migration *sidecar.DaemonStorageMigration) string {
	place, here := urStorageHomePlace(migration), urStorageHomeArrivesHere(migration)
	line := ""
	switch waits := sidecar.StorageMoveWait(migration.WaitsFor); {
	case migration.State == string(sidecar.SidecarMigrationPaused):
		line = "Paused"
	case migration.State == string(sidecar.SidecarMigrationFailed):
		line = "The move stopped. Nothing is lost"
		if text := urStorageEnclaveStoppedText(migration.StoppedCode); text != "" {
			line = strings.TrimSuffix(text, ".")
		}
	case waits == sidecar.StorageMoveWaitDevice && here:
		// it is the device that the storage comes from
		line = fmt.Sprintf("%s isn't online. Open URnetwork there, and the move goes on", urStorageMoveNamed(migration.Source.Name))
	case waits == sidecar.StorageMoveWaitDevice, waits == sidecar.StorageMoveWaitConnection && !here:
		line = fmt.Sprintf("%s isn't online. Open URnetwork there, and the move goes on", place)
	case waits == sidecar.StorageMoveWaitRoom && !here:
		line = fmt.Sprintf("%s is almost full. Free up some space there, and the move goes on", place)
	case waits == sidecar.StorageMoveWaitEnclaveRestart:
		// it ends with the command to type, and nothing is copied before the enclave has restarted
		return urStorageMoveWaitsText(migration)
	case waits != sidecar.StorageMoveWaitNone:
		line = strings.TrimSuffix(urStorageMoveWaitsText(migration), ".")
	}
	if line == "" {
		switch sidecar.StorageHomeStage(migration.Phase) {
		case sidecar.StorageHomeStageArrive:
			line = "Changing over. What you write now is saved on your devices and sent afterwards"
		case sidecar.StorageHomeStageCheck:
			line = "Checking that nothing is missing"
		case sidecar.StorageHomeStageClear:
			return "Deleting the old copy."
		default:
			line = "Copying everything"
		}
	}
	if 0 < migration.ByteCount {
		line += fmt.Sprintf(": %s of %s", urStorageSizeText(migration.FinishedByteCount), urStorageSizeText(migration.ByteCount))
	}
	return line + "."
}

// How such a move stands, for ur storage status and where the walk ends for now; nil for one that has ended.
func urStorageHomeLines(migration *sidecar.DaemonStorageMigration) []string {
	if !urStorageMigrationOpen(migration) {
		return nil
	}
	place := urStorageHomePlace(migration)
	if urStorageOwnPart(migration) {
		return []string{fmt.Sprintf("Your own passwords, mail and sessions are moving to %s, where the network's storage is now.", place), urStorageHomeProgressLine(migration)}
	}
	lines := []string{fmt.Sprintf("Your storage is moving to %s.", place), urStorageHomeProgressLine(migration)}
	if migration.ThenUp {
		lines[0] = "Your storage is moving to this computer, and then on to URnetwork by itself."
	}
	switch {
	case migration.State == string(sidecar.SidecarMigrationFailed), migration.State == string(sidecar.SidecarMigrationPaused):
		lines = append(lines, "To go on: ur storage migrate")
	case !urStorageHomeArrivesHere(migration) && migration.Direction != string(sidecar.StorageHomeToEnclave):
		lines = append(lines, fmt.Sprintf("%s does the moving. Keep URnetwork open there.", place))
	}
	if migration.Phase != string(sidecar.StorageHomeStageClear) {
		lines = append(lines, "Everything stays where it is until it's checked where it goes.")
	}
	if migration.CanCancel {
		lines = append(lines, "To take it back: ur storage cancel")
	}
	return append(lines, urStorageStaysLines(migration, migration.Stays, "")...)
}

// Such a move at its end, and what the person does next about having one copy alone.
func (self *urStorageWizard) printHomeDone(migration *sidecar.DaemonStorageMigration) {
	self.cli.printf("done: your storage is on %s now (%s)\n%s\n", urStorageHomePlace(migration), urStorageSizeText(migration.ByteCount), urStorageHomeSecondCopy)
	for _, line := range urStorageStaysLines(migration, migration.Stays, "") {
		self.cli.printf("%s\n", line)
	}
}
