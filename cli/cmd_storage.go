// ur storage (§5.8's storage methods; D-CORE-22; owner decision 816; FS-128's, FS-131's and FS-141's CLI cases):
//
//	ur storage status          where the network's content lives, as this device sees it: the owner's sentence and
//	                           which device holds it, then the mode, its holder, the holder's disk figures, this
//	                           device's cache, the queue and the migrations waiting (storage.status), and how a move to
//	                           URnetwork stands
//	ur storage cap <size>|none the held store's cap, which refuses the network's writes that add payload once
//	                           reached: asked y/N on /dev/tty, then sent confirmed (storage.cap, a Confirm method)
//	ur storage cache <size>|none|default
//	                           this device's cache of a store another device holds, at once (storage.cache)
//	ur storage conflicts       what was written here while the store's device was away and didn't get there
//	                           (cmd_storage_conflicts.go)
//	ur storage export|import|migrate
//	                           the store's export, an export's check and the migration wizard (cmd_storage_migrate.go)
//	ur storage restore         an export brought back with the 12 words where no other device is left
//	                           (cmd_storage_restore.go)
//
// A size is a whole number of bytes with an optional unit: B, KiB, MiB, GiB, TiB (powers of 1,024) or KB, MB, GB, TB
// (powers of 1,000), case aside, with or without a space before the unit.

package cli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrCommand(&urCommand{
		name: "storage",
		usage: strings.Join([]string{
			"  ur storage status [--network=<name>]",
			"  ur storage cap <size> [--network=<name>]",
			"  ur storage cache <size> [--network=<name>]",
			"  ur storage offline <repo> (on | off) [--network=<name>]",
			"  ur storage conflicts [--network=<name>]",
			"  ur storage conflicts save <id> <dir> [--network=<name>]",
			"  ur storage conflicts take <id> (mine | theirs | both) [--network=<name>]",
			"  ur storage conflicts (again | delete) <id> [--network=<name>]",
			"  ur storage export <dir> [--network=<name>]",
			"  ur storage import <dir> [--network=<name>]",
			"  ur storage restore [<dir>] [--device] [--network=<name>]",
			"  ur storage restore (--cancel | --give-up | --start-new) [--network=<name>]",
			"  ur storage migrate [--resolve=<clash>] [<choice>] [--network=<name>]",
			"  ur storage kept [delete <id>]",
		}, "\n"),
		summary: "show where the network's content lives, cap, export or restore the store this device holds, set this device's cache, or move the store",
		run:     runUrStorage,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urStorageMethods)
}

// The root's storage methods over target's daemon.
func urStorageMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	devices, ok := target.(urDevicesTarget)
	if !ok || devices.devicesDaemon() == nil {
		return nil
	}
	daemon := devices.devicesDaemon()
	// the migration, export and import methods beside them (storage-daemon-migrate), the restore's, and ur takeout's
	return slices.Concat(sidecar.DaemonStorageMethods(daemon), sidecar.DaemonStorageMigrateMethods(daemon), sidecar.DaemonStorageRestoreMethods(daemon), sidecar.DaemonTakeoutMethods(daemon))
}

// Runs the part of ur storage its first word names.
func runUrStorage(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	switch {
	case urOptionBool(options, "status"):
		reply := &sidecar.DaemonStorageReply{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageStatus, &sidecar.DaemonStorageStatusParams{Network: network}, false, reply); err != nil {
			return err
		}
		if reply.Refusal != nil {
			return urStorageRefusalError(reply.Refusal)
		}
		for _, line := range slices.Concat(urStorageStatusLines(reply.Storage), urStorageNotOpenLines(reply.NotOpen), urStorageKeptOfflineLines(reply.KeptOffline), urStorageStatusMoveLines(ctx, cli, network)) {
			cli.printf("%s\n", line)
		}
		return nil
	case urOptionBool(options, "cap"):
		return runUrStorageCap(ctx, cli, network, urOptionString(options, "<size>"))
	case urOptionBool(options, "cache"):
		return runUrStorageCache(ctx, cli, network, urOptionString(options, "<size>"))
	case urOptionBool(options, "offline"):
		return runUrStorageOffline(ctx, cli, network, urOptionString(options, "<repo>"), urOptionBool(options, "on"))
	case urOptionBool(options, "conflicts"):
		return runUrStorageConflicts(ctx, cli, network, options)
	case urOptionBool(options, "export"):
		return runUrStorageExport(ctx, cli, network, urOptionString(options, "<dir>"))
	case urOptionBool(options, "restore"):
		return runUrStorageRestore(ctx, cli, options)
	case urOptionBool(options, "import"):
		return runUrStorageImport(ctx, cli, network, urOptionString(options, "<dir>"))
	case urOptionBool(options, "kept"):
		return runUrStorageKept(ctx, cli, urOptionString(options, "<id>"))
	default:
		return runUrStorageMigrate(ctx, cli, network, urOptionString(options, "--resolve"), urOptionString(options, "<choice>"))
	}
}

// ur storage cap: the person's yes on /dev/tty, then the confirmed call.
func runUrStorageCap(ctx context.Context, cli *urCli, network string, size string) error {
	params := &sidecar.DaemonStorageCapParams{Network: network, Cap: "none"}
	question := "Lift this store's cap, so it grows until its disk is full?"
	if !strings.EqualFold(strings.TrimSpace(size), "none") {
		byteCount, err := urParseStorageSize(size)
		if err != nil {
			return err
		}
		params.Cap, params.ByteCount = "bytes", byteCount
		question = fmt.Sprintf("Cap this store at %s? Once it is reached the network's writes that add data are refused on every device until space is freed or the cap is lifted.", urStorageSizeText(byteCount))
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageCap, params, true, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	if params.Cap == "none" {
		cli.printf("cap lifted\n")
	} else {
		cli.printf("capped at %s\n", urStorageSizeText(params.ByteCount))
	}
	return nil
}

// ur storage cache: at once, since a cache evicts only clean content.
func runUrStorageCache(ctx context.Context, cli *urCli, network string, size string) error {
	params := &sidecar.DaemonStorageCacheParams{Network: network}
	switch strings.ToLower(strings.TrimSpace(size)) {
	case "none":
		params.Cache = "none"
	case "default":
		params.Cache = "default"
	default:
		byteCount, err := urParseStorageSize(size)
		if err != nil {
			return err
		}
		params.Cache, params.ByteCount = "bytes", byteCount
	}
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageCache, params, false, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	switch params.Cache {
	case "none":
		cli.printf("cache unbounded\n")
	case "default":
		cli.printf("cache at this device's default\n")
	default:
		cli.printf("cache capped at %s\n", urStorageSizeText(params.ByteCount))
	}
	return nil
}

// ur storage offline: at once, since it fetches nothing and only holds back what the cache's cap would take.
func runUrStorageOffline(ctx context.Context, cli *urCli, network string, repo string, keep bool) error {
	repoId, err := sidecar.EvsGitRepoOf("id:" + strings.TrimPrefix(repo, "id:"))
	if err != nil {
		return err
	}
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageKeepOffline, &sidecar.DaemonStorageKeepOfflineParams{Network: network, RepoId: repoId, Keep: keep}, false, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	if keep {
		cli.printf("%s stays on this device: the files of it that you have opened here, and those you open from now on, open offline too\n", repoId)
	} else {
		cli.printf("%s is no longer kept offline: the cache lets its files go as it needs the room\n", repoId)
	}
	return nil
}

// The repositories kept offline, a line each.
func urStorageKeptOfflineLines(repoIds []sidecar.Id) []string {
	lines := []string{}
	for _, repoId := range repoIds {
		lines = append(lines, "offline:    keeps what was opened of "+repoId.String())
	}
	return lines
}

// A refusal as ur's error.
func urStorageRefusalError(refusal *sidecar.DaemonStorageRefusal) error {
	if refusal.Message == "" {
		return errors.New(refusal.Code)
	}
	return fmt.Errorf("%s: %s", refusal.Code, refusal.Message)
}

// The units a size takes, lower case.
var urStorageSizeUnits = map[string]int64{
	"":    1,
	"b":   1,
	"kib": 1 << 10,
	"mib": 1 << 20,
	"gib": 1 << 30,
	"tib": 1 << 40,
	"kb":  1_000,
	"mb":  1_000_000,
	"gb":  1_000_000_000,
	"tb":  1_000_000_000_000,
}

// A size (see the file's comment) as a positive byte count.
func urParseStorageSize(size string) (int64, error) {
	text := strings.TrimSpace(size)
	digits := 0
	for digits < len(text) && '0' <= text[digits] && text[digits] <= '9' {
		digits += 1
	}
	if digits == 0 {
		return 0, fmt.Errorf("a size is a whole number with an optional unit (B, KiB to TiB, KB to TB): %q", size)
	}
	count, err := strconv.ParseInt(text[:digits], 10, 64)
	unit, ok := urStorageSizeUnits[strings.ToLower(strings.TrimSpace(text[digits:]))]
	if err != nil || !ok {
		return 0, fmt.Errorf("a size is a whole number with an optional unit (B, KiB to TiB, KB to TB): %q", size)
	}
	if count <= 0 {
		return 0, fmt.Errorf("a size is positive: %q; none lifts it", size)
	}
	if math.MaxInt64/unit < count {
		return 0, fmt.Errorf("%q is too large", size)
	}
	return count * unit, nil
}

// The storage that a plan includes, in the decimal GB it is sold in.
func urStorageGbText(byteCount int64) string {
	return strconv.FormatFloat(math.Round(float64(byteCount)/1e8)/10, 'f', -1, 64) + " GB"
}

// A byte count as a person reads it, in the largest binary unit it reaches.
func urStorageSizeText(byteCount int64) string {
	units := []struct {
		name  string
		bytes int64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}}
	for _, unit := range units {
		if unit.bytes <= byteCount {
			value := float64(byteCount) / float64(unit.bytes)
			if byteCount%unit.bytes == 0 {
				return fmt.Sprintf("%d %s", byteCount/unit.bytes, unit.name)
			}
			return fmt.Sprintf("%.1f %s", value, unit.name)
		}
	}
	return fmt.Sprintf("%d B", byteCount)
}

// The holder as a sentence names it.
func urStorageHolderText(state *sidecar.DaemonStorageState) string {
	name := state.Holder
	if name == "" && state.HolderId != nil {
		name = state.HolderId.String()
	}
	switch {
	case state.HolderThis && name != "":
		return "this device (" + name + ")"
	case state.HolderThis:
		return "this device"
	case name != "":
		return name
	default:
		return "a device not known yet"
	}
}

// The owner's words for where a Community network's data lives (§18.5's fixed "where"; DESIGN-UI.md's ST3; owner
// decision 816's answer 16), and the one line of a compute plan and of Team (ST3). No app puts a phone's storage into its
// backup yet, so nothing is said of one (owner decision 1122).
const (
	urStorageWhereCommunity = "Your data lives on your devices."
	urStorageWhereHosted    = "Compute plans and Team keep a hosted copy of your storage, encrypted so only your devices can read it."
)

// Where the data lives: the owner's sentence for the mode, then, on Community, which device holds the store, as the
// storage screen says it (ST3: "On this device" for an island, "On nas, your store indexer"). The first lines `ur
// storage status` prints.
func urStorageWhereLines(state *sidecar.DaemonStorageState) []string {
	switch state.Mode {
	case "hosted":
		return []string{urStorageWhereHosted}
	case "island":
		return []string{urStorageWhereCommunity, "On " + urStorageHolderText(state) + "."}
	case "network":
		return []string{urStorageWhereCommunity, "On " + urStorageHolderText(state) + ", your store indexer."}
	default:
		return []string{"Where your data lives is not known yet."}
	}
}

// What a person reads while this device changes over to the network's store and its reads and saves fail, "" else.
func urStorageMovingText(state *sidecar.DaemonStorageState) string {
	switch {
	case !state.Switching:
		return ""
	case state.SwitchingWaits:
		return "Your storage is still moving. It continues when " + urStorageHolderText(state) + " is online."
	case state.FinishingWrites:
		return "Your storage is moving. The last upload is being finished."
	}
	return "Your storage is moving. Try again in a moment."
}

// Why this computer's own store isn't open (DaemonStorageReply.NotOpen), one line, none while it is.
func urStorageNotOpenLines(code string) []string {
	why := ""
	switch code {
	case "":
		return nil
	case sidecar.DaemonStorageNotOpenUnsupported:
		why = "this system can't keep one"
	case sidecar.DaemonStorageNotOpenHeld:
		why = "another program on this computer has it open. Close that program, then restart ur"
	case sidecar.DaemonStorageNotOpenDiskFull:
		why = "the disk is full. Free some space, then restart ur"
	case sidecar.DaemonStorageNotOpenUnreachable:
		why = "the program that holds it stopped. Start that program again, or restart ur"
	default:
		why = "opening it failed. ur doctor checks this computer, and the daemon's log has the reason"
	}
	return []string{"not open:   the storage on this computer: " + why}
}

// What a person reads while this device goes on with a storage of its own beside its network's, "" else. An export is the
// copy that they can take of it.
func urStorageApartText(state *sidecar.DaemonStorageState) string {
	switch state.Apart {
	case sidecar.StorageApartKeeps:
		return "This device keeps its own storage. Its files can't move to your network's storage yet, so your other devices don't show them."
	case sidecar.StorageApartOutside:
		return "This device keeps its own storage. It can't join your network's storage yet, so your other devices don't show what you save here."
	}
	return ""
}

// The mode, or that it isn't known: api hasn't told the plan yet.
func urStorageModeText(state *sidecar.DaemonStorageState) string {
	if state.Mode == "" {
		return "not known yet"
	}
	return state.Mode
}

// What ur storage status prints.
func urStorageStatusLines(state *sidecar.DaemonStorageState) []string {
	if state == nil {
		return []string{"the daemon answered no storage state"}
	}
	lines := append(urStorageWhereLines(state), "mode:       "+urStorageModeText(state))
	if apart := urStorageApartText(state); apart != "" {
		lines = append(lines, "apart:      "+apart)
	}
	if state.Mode == "hosted" || state.Mode == "" {
		return lines
	}
	holder := urStorageHolderText(state)
	if state.HolderId != nil {
		holder += " " + state.HolderId.String()
	}
	if !state.HolderThis {
		if state.HolderReachable {
			holder += ", online"
		} else if !state.Switching || state.SwitchingWaits {
			holder += ", offline"
		}
	}
	lines = append(lines, "holder:     "+holder)
	if moving := urStorageMovingText(state); moving != "" {
		lines = append(lines, "moving:     "+moving)
	}
	store := fmt.Sprintf("store:      %s", urStorageSizeText(state.StoreBytes))
	if 0 < state.CapBytes {
		store += " of a " + urStorageSizeText(state.CapBytes) + " cap"
	} else {
		store += ", no cap"
	}
	if 0 < state.DiskBytes {
		store += fmt.Sprintf("; disk %s, %s free", urStorageSizeText(state.DiskBytes), urStorageSizeText(state.FreeBytes))
	}
	lines = append(lines, store)
	if state.Full {
		// the app's words for full (§18.5), then what they mean
		lines = append(lines, fmt.Sprintf("full:       Storage full on %s: writes that add data are refused until space is freed or the cap is lifted",
			urStorageHolderText(state)))
	}
	if !state.HolderThis {
		cache := fmt.Sprintf("cache:      %s", urStorageSizeText(state.CacheBytes))
		if 0 < state.CacheCapBytes {
			cache += " of " + urStorageSizeText(state.CacheCapBytes)
		} else {
			cache += ", unbounded"
		}
		lines = append(lines, cache)
	}
	if 0 < state.Queued {
		queued := fmt.Sprintf("queued:     %d changes waiting for %s", state.Queued, urStorageHolderText(state))
		switch sidecar.EvsQueueWaits(state.QueueWaits) {
		case sidecar.EvsQueueWaitsFull:
			queued += ", whose storage is full: they go on by themselves once there is room"
		case sidecar.EvsQueueWaitsLocked:
			queued += ": they go on once this device is unlocked"
		}
		lines = append(lines, queued)
	}
	if 0 < state.Conflicts {
		lines = append(lines, fmt.Sprintf("conflicts:  %d written here and not in the storage: ur storage conflicts shows each, why, and what you can do", state.Conflicts))
	}
	if state.Clearable {
		lines = append(lines, "note:       this browser may clear this island with its site data")
	}
	if state.GraceKind != "" && state.GraceEndMs != 0 {
		lines = append(lines, fmt.Sprintf("grace:      %s, the hosted copies deleted at %s", state.GraceKind,
			time.UnixMilli(state.GraceEndMs).UTC().Format(time.RFC3339)))
	}
	if 0 < state.Migrations || 0 < state.MigrationBytes {
		// the bar's state: what waits and how much (FS-141), never the queue
		migrations := fmt.Sprintf("migrations: %d", state.Migrations)
		if state.Migration != "" {
			migrations += ", the newest " + state.Migration
		}
		if 0 < state.MigrationBytes {
			migrations += fmt.Sprintf("; %s of local content waits to move", urStorageSizeText(state.MigrationBytes))
		}
		lines = append(lines, migrations)
	}
	return lines
}
