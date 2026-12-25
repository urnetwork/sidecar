// The move of a network's storage from its own devices to URnetwork, which a Team needs (owner decision 1322), as
// ur storage migrate and ur storage status show it. The settings and the list of devices move first and cost nothing, the
// person then pays, and the files follow by themselves. The daemon does the work and goes on with it when ur ends.
//
//	offer      no other move waits: what a Team needs, then y/N. Until the yes nothing is sent
//	account    the settings move, about a minute
//	unpaid     the files stay on this computer until the Team is paid, and where that is done
//	the files  the wizard's own progress, or what the move waits for
//
// On a device that doesn't do the moving it says which one does and when that was last heard from, and, once it counts as
// lost, asks whether the move goes on without it (owner decision 1292).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// storage.migrations' log_step, "" once the files move.
const (
	urStorageMoveOffer   = "offer"
	urStorageMoveAccount = "account"
	urStorageMoveUnpaid  = "unpaid"
)

// storage.migrations' waits_for. The person has to do something about the first two.
const (
	urStorageMoveWaitsCredit     = "credit"
	urStorageMoveWaitsRoom       = "room"
	urStorageMoveWaitsConnection = "connection"
	urStorageMoveWaitsServer     = "server"
	urStorageMoveWaitsDevice     = "device"
	urStorageMoveWaitsUnmetered  = "unmetered"
)

// A daemon's answer to a method it doesn't have.
const urDaemonRpcMethodNotFound = -32601

const (
	urStorageMoveWhy          = "A Team keeps its settings, mail, sessions and files with URnetwork, encrypted so that only your devices can read them."
	urStorageMoveAccountWords = "Your settings and your list of devices are moving to URnetwork. It takes about a minute."
	urStorageMoveRunsWords    = "Keep this computer on and online until it's done: the files move only while ur runs on it."
	urStorageMoveStartWords   = "To have ur start with this computer: ur install-daemon."
)

// Whether a migration waits or runs. An offer nobody agreed to is neither.
func urStorageMigrationOpen(migration *sidecar.DaemonStorageMigration) bool {
	return !urStorageMigrationEnded(migration) && migration.LogStep != urStorageMoveOffer
}

// Whether another device does this move to URnetwork, of which only the sizes are known here.
func urStorageMoveElsewhere(migration *sidecar.DaemonStorageMigration) bool {
	return migration.Holder != nil && migration.Reason == string(sidecar.SidecarMigrationUpgrade) && len(migration.Repos) == 0
}

// Whether the move goes no further before the person does something: pays, adds credit or frees up space.
func urStorageMoveRests(migration *sidecar.DaemonStorageMigration) bool {
	return !urStorageMigrationEnded(migration) && (migration.LogStep == urStorageMoveUnpaid ||
		migration.WaitsFor == urStorageMoveWaitsCredit || migration.WaitsFor == urStorageMoveWaitsRoom)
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

// What a move waits for, "" for nothing.
func urStorageMoveWaitsText(migration *sidecar.DaemonStorageMigration) string {
	device := urStorageMoveDevice(migration)
	switch migration.WaitsFor {
	case "":
		return ""
	case urStorageMoveWaitsCredit:
		credit := "credit"
		if 0 < migration.NeedNanoUsd {
			// never less than what is missing
			const cent = urComputeNanoUsdPerUsd / 100
			credit = urComputeEstimateUsd((migration.NeedNanoUsd + cent - 1) / cent * cent)
		}
		return fmt.Sprintf("Your credit doesn't cover the storage yet. Add %s with ur compute buy, and the move goes on.", credit)
	case urStorageMoveWaitsRoom:
		return fmt.Sprintf("Free up some space on %s, and the move goes on: its disk is almost full.", device)
	case urStorageMoveWaitsConnection:
		return fmt.Sprintf("The move goes on when %s is online again.", device)
	case urStorageMoveWaitsServer:
		return "URnetwork doesn't answer right now. The move tries again by itself."
	case urStorageMoveWaitsDevice:
		return fmt.Sprintf("The move waits for %s. Turn it on and start URnetwork there.", device)
	case urStorageMoveWaitsUnmetered:
		return fmt.Sprintf("The move waits until %s has Wi-Fi, so that its mobile data isn't used.", device)
	}
	return "The move waits and goes on by itself."
}

// How a move to URnetwork stands, nil for one that hasn't begun or has ended and for every other migration.
func urStorageMoveLines(migration *sidecar.DaemonStorageMigration) []string {
	if !urStorageMigrationOpen(migration) || migration.Reason != string(sidecar.SidecarMigrationUpgrade) && migration.WaitsFor == "" {
		return nil
	}
	elsewhere, device := urStorageMoveElsewhere(migration), urStorageMoveDevice(migration)
	lines := []string{}
	switch {
	case migration.LogStep == urStorageMoveAccount:
		lines = append(lines, urStorageMoveAccountWords)
	case migration.LogStep == urStorageMoveUnpaid:
		lines = append(lines, fmt.Sprintf("Your settings and your list of devices are with URnetwork now. Your mail, sessions and files stay on %s until you've paid for the Team. Everything works as before.", device),
			fmt.Sprintf("Pay for it in the URnetwork app or at %s. Then the files follow by themselves.", urAdminTeamPageUrl))
	default:
		lines = append(lines, urStorageProgressLine(migration))
		if elsewhere && migration.WaitsFor == "" {
			lines = append(lines, fmt.Sprintf("%s does the moving. Keep URnetwork running there.", device))
		}
	}
	if elsewhere && migration.HeardAtMs != 0 {
		lines = append(lines, "Last heard from it: "+urLastingTime(migration.HeardAtMs))
	}
	return lines
}

// Why this device can't move the storage, from storage.look_for_team's blocked.
func urStorageMoveBlockedText(blocked string, name string) string {
	device := urLastingName(name)
	if device == "" {
		device = "the device that holds it"
	}
	switch blocked {
	case "device":
		return fmt.Sprintf("Only %s can move yours. Open URnetwork there and choose Team, or run ur storage migrate there.", device)
	case "owner":
		return "Only an Owner of this network can move its storage."
	case "update":
		return fmt.Sprintf("Update URnetwork on %s first.", device)
	case "busy":
		return "Another move isn't finished yet. Finish it first."
	case urStorageMoveWaitsConnection:
		return "This computer is offline. Try again when it's online."
	case urStorageMoveWaitsServer:
		return "URnetwork doesn't answer right now. Try again later."
	}
	return "URnetwork can't take yours over. Nothing is lost, and it stays where it is."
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
		self.cli.printf("no migration waits\n%s %s\n", urStorageMoveWhy, urStorageMoveBlockedText(reply.Blocked, reply.BlockedName))
		return nil
	case reply.Migration == nil:
		self.cli.printf("no migration waits\n")
		return nil
	}
	_, err = self.walk(ctx, reply.Migration)
	return err
}

// The offer, then the person's yes, which starts the move.
func (self *urStorageWizard) offerMove(ctx context.Context, migration *sidecar.DaemonStorageMigration) (*sidecar.DaemonStorageMigration, error) {
	size := urStorageSizeText(migration.ByteCount)
	lines := []string{
		"For a Team, your storage moves to URnetwork first.",
		fmt.Sprintf("%s Yours are on this computer now (%s).", urStorageMoveWhy, size),
		"  Your settings and your list of devices move now. It takes about a minute.",
	}
	follow := "  Your mail, sessions and files follow after you've paid."
	if 0 < migration.EstimateMs {
		follow += fmt.Sprintf(" It takes about %s, and you can use everything meanwhile.", (time.Duration(migration.EstimateMs) * time.Millisecond).Round(time.Second))
	} else {
		follow += " You can use everything meanwhile."
	}
	lines = append(lines, follow, "  "+urStorageMoveRunsWords)
	if !urStartsWithComputer(self.cli) {
		lines = append(lines, "  "+urStorageMoveStartWords)
	}
	if 0 < migration.MonthNanoUsd {
		cost := "about " + urComputeEstimateUsd(migration.MonthNanoUsd)
		if migration.MonthNanoUsd < urComputeNanoUsdPerUsd/100 {
			cost = "less than $0.01"
		}
		lines = append(lines, fmt.Sprintf("  Storage with URnetwork is paid from your credit: %s a month for %s.", cost, size))
	}
	lines = append(lines, "  It can't be moved back to your own devices yet.", "You pay nothing before your settings have arrived.")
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
	if migration.LogStep == urStorageMoveUnpaid && !urStorageMoveElsewhere(migration) {
		self.cli.printf("%s\n", urStorageMoveRunsWords)
		if !urStartsWithComputer(self.cli) {
			self.cli.printf("%s\n", urStorageMoveStartWords)
		}
	}
}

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
	answered, err := self.act(ctx, sidecar.DaemonMethodStorageGoOnWithout, &sidecar.DaemonStorageMigrationParams{Network: self.network, Migration: migration.MigrationId.String()})
	if err != nil {
		return err
	}
	self.cli.printf("the move goes on without %s\n", device)
	self.printMove(answered)
	return nil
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
