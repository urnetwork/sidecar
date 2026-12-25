// ur storage (§5.8's storage methods; D-CORE-22; owner decision 816; FS-128's, FS-131's and FS-141's CLI cases):
//
//	ur storage status          where the network's content lives, as this device sees it: the owner's sentence and
//	                           which device holds it, then the mode, its holder, the holder's disk figures, this
//	                           device's cache, the queue and the migrations waiting (storage.status); then, for a
//	                           hosted store on credits, what it holds, what is set aside for it and why, and while
//	                           the network is suspended the day its files are deleted (DESIGN-COMPUTE.md §48.11)
//	ur storage join [<device>] joins the network's store another device holds (cmd_storage_join.go)
//	ur storage cap <size>|none the held store's cap, which refuses the network's writes that add payload once
//	                           reached: asked y/N on /dev/tty, then sent confirmed (storage.cap, a Confirm method)
//	ur storage format2 on [--purge] [--drop]|off
//	                           whether the store this device holds takes storage format 2 (versioning off for a path,
//	                           the search index, saved logins, removing history), off until the person who holds it
//	                           turns it on; --purge and --drop have it delete for good what each names. The command says
//	                           the whole choice: on alone deletes nothing. Asked y/N on /dev/tty, then sent confirmed
//	                           (storage.format2, a Confirm method)
//	ur storage cache <size>|none|default
//	                           this device's cache of a store another device holds, at once (storage.cache)
//	ur storage export|import|migrate
//	                           the store's export, an export's check and the migration wizard (cmd_storage_migrate.go)
//	ur storage left            what stays here for a store that left this device, and its export (cmd_storage_left.go)
//
// A size is a whole number of bytes with an optional unit: B, KiB, MiB, GiB, TiB (powers of 1,024) or KB, MB, GB, TB
// (powers of 1,000), case aside, with or without a space before the unit.

package main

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
			"  ur storage join [<device>] [--network=<name>]",
			"  ur storage cap <size> [--network=<name>]",
			"  ur storage format2 on [--purge] [--drop] [--network=<name>]",
			"  ur storage format2 off [--network=<name>]",
			"  ur storage cache <size> [--network=<name>]",
			"  ur storage export <dir> [--network=<name>]",
			"  ur storage import <dir> [--network=<name>]\n" +
				"  ur storage import --give-up [--network=<name>]",
			"  ur storage migrate [--resolve=<clash>] [<choice>] [--network=<name>]",
			"  ur storage left [<dir>] [--network=<name>]",
		}, "\n"),
		summary: "show where the network's content lives, join its store, cap or export the store this device holds or turn its format 2 on, set this device's cache, or move the store",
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
	// the migration, export and import methods beside them (storage-daemon-migrate)
	return slices.Concat(sidecar.DaemonStorageMethods(daemon), sidecar.DaemonStorageMigrateMethods(daemon), sidecar.DaemonStorageLeftMethods(daemon))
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
		for _, line := range urStorageStatusLines(reply.Storage) {
			cli.printf("%s\n", line)
		}
		if reply.Storage != nil && reply.Storage.Mode == "hosted" {
			return printUrStorageReserve(ctx, cli, network)
		}
		return nil
	case urOptionBool(options, "join"):
		return runUrStorageJoin(ctx, cli, network, urOptionString(options, "<device>"))
	case urOptionBool(options, "cap"):
		return runUrStorageCap(ctx, cli, network, urOptionString(options, "<size>"))
	case urOptionBool(options, "format2"):
		return runUrStorageFormat2(ctx, cli, &sidecar.DaemonStorageFormat2Params{
			Network: network, Format2: urStorageFormat2Word(urOptionBool(options, "on")),
			Purge: urOptionBool(options, "--purge"), Drop: urOptionBool(options, "--drop"),
		})
	case urOptionBool(options, "cache"):
		return runUrStorageCache(ctx, cli, network, urOptionString(options, "<size>"))
	case urOptionBool(options, "export"):
		return runUrStorageExport(ctx, cli, network, urOptionString(options, "<dir>"))
	case urOptionBool(options, "import"):
		if urOptionBool(options, "--give-up") {
			return runUrStorageGiveUp(ctx, cli, network)
		}
		return runUrStorageImport(ctx, cli, network, urOptionString(options, "<dir>"))
	case urOptionBool(options, "left"):
		return runUrStorageLeft(ctx, cli, network, urOptionString(options, "<dir>"))
	default:
		return runUrStorageMigrate(ctx, cli, network, urOptionString(options, "--resolve"), urOptionString(options, "<choice>"))
	}
}

// What a hosted store on credits holds and has set aside: the balance's reserve, none before the store's first hour, and
// the day a suspension deletes the files, as ur compute status names it. A balance that cannot be read says so and leaves
// the status, which is already printed, standing.
func printUrStorageReserve(ctx context.Context, cli *urCli, network string) error {
	balance := &sidecar.ComputeBalance{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: network}, false, balance); err != nil {
		cli.printf("What is set aside for it cannot be read now: %v\n", err)
		return nil
	}
	lines := urComputeStorageDeleteLines(balance)
	if balance.StorageReserve != nil {
		lines = append(sidecar.DefaultComputeStoragePrice().ReserveText(balance.StorageReserve), lines...)
	}
	for _, line := range lines {
		cli.printf("%s\n", line)
	}
	return nil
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

// storage.format2's word for on or off.
func urStorageFormat2Word(on bool) string {
	if on {
		return sidecar.DaemonStorageFormat2On
	}
	return sidecar.DaemonStorageFormat2Off
}

// What ur storage format2 asks before it sends the choice: what changes, and of each deletion that it is for good.
func urStorageFormat2Question(params *sidecar.DaemonStorageFormat2Params) string {
	if params.Format2 != sidecar.DaemonStorageFormat2On {
		return "Turn off storage format 2 for the store this device holds? What is written stays readable, what needs format 2 is refused from now on, and nothing more is deleted under it."
	}
	question := "Turn on storage format 2 for the store this device holds? A repo changes to it at the first write that needs it and never changes back, a device with an older ur then can't read that repo until it is updated, and it can move to URnetwork's hosted storage only once that takes format 2 for your network."
	if params.Purge {
		question += " Content replaced on a path whose versioning is off is deleted for good about a minute later."
	}
	if params.Drop {
		question += " History that is removed is deleted for good once its wait ends."
	}
	return question
}

// ur storage format2: the person's yes on /dev/tty, then the confirmed call.
func runUrStorageFormat2(ctx context.Context, cli *urCli, params *sidecar.DaemonStorageFormat2Params) error {
	confirmed, err := confirmOnTty(cli, urStorageFormat2Question(params))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonStorageReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodStorageFormat2, params, true, reply); err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageRefusalError(reply.Refusal)
	}
	if reply.Storage == nil {
		return errors.New("the daemon answered no storage state")
	}
	cli.printf("%s\n", urStorageFormat2Text(reply.Storage))
	return nil
}

// Which format a held store takes, and what it deletes under it.
func urStorageFormat2Text(state *sidecar.DaemonStorageState) string {
	switch {
	case !state.Format2:
		return "storage format 1"
	case state.Format2Purge && state.Format2Drop:
		return "storage format 2, deleting replaced content and removed history"
	case state.Format2Purge:
		return "storage format 2, deleting replaced content; removed history is kept"
	case state.Format2Drop:
		return "storage format 2, deleting removed history; replaced content is kept"
	default:
		return "storage format 2; replaced content and removed history are kept"
	}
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
	name := urSearchSafe(state.Holder)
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

// Whether another device that this one knows holds the network's store: only of that one can it be said whether it answers.
// Before this device has a network of its own, its state names an island and no holder.
func urStorageHeldElsewhere(state *sidecar.DaemonStorageState) bool {
	return state.Mode == "network" && state.HolderId != nil && !state.HolderThis
}

// Whether that device was asked and does not answer. Of one nobody asked yet, as while the daemon starts, nobody can say
// that it is offline.
func urStorageHolderAway(state *sidecar.DaemonStorageState) bool {
	return urStorageHeldElsewhere(state) && !state.HolderReachable && !state.HolderUnasked
}

// The owner's words for where a Community network's data lives (§18.5's fixed "where"; DESIGN-UI.md's ST3; owner
// decision 816's answer 16), and the one line of a hosted store, which names no plan: a compute plan or a Team keeps one,
// and so does a network for a while after either ended (ST3, ST14).
const (
	urStorageWhereCommunity = "Your data lives on your devices, and in your phone's encrypted backup with Apple or Google if backup is on."
	urStorageWhereHosted    = "Your network's storage is hosted by URnetwork, encrypted so only your devices can read it."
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

// The window after which a network's hosted copies are deleted, whatever store it writes to meanwhile (§20.7); none
// where none runs.
func urStorageGraceLines(state *sidecar.DaemonStorageState) []string {
	if state.GraceKind == "" || state.GraceEndMs == 0 {
		return nil
	}
	grace := state.GraceKind
	if state.GraceReason == sidecar.StorageGraceReasonPaymentFailed {
		grace += ", the payment didn't go through"
	}
	return []string{fmt.Sprintf("grace:      %s, the hosted copies deleted at %s", grace,
		time.UnixMilli(state.GraceEndMs).UTC().Format(time.RFC3339))}
}

// The bar's state: what waits to move and how much (FS-141), never the queue; none where nothing waits. On a hosted
// plan too: the store a device held before stays there, and in use, until the person moves it (D-EVS-80).
func urStorageMigrationLines(state *sidecar.DaemonStorageState) []string {
	if state.Migrations <= 0 && state.MigrationBytes <= 0 {
		return nil
	}
	migrations := fmt.Sprintf("migrations: %d", state.Migrations)
	if state.Migration != "" {
		migrations += ", the newest " + state.Migration
	}
	if 0 < state.MigrationBytes {
		migrations += fmt.Sprintf("; %s of local content waits to move", urStorageSizeText(state.MigrationBytes))
	}
	return []string{migrations}
}

// What ur storage status prints.
func urStorageStatusLines(state *sidecar.DaemonStorageState) []string {
	if state == nil {
		return []string{"the daemon answered no storage state"}
	}
	lines := append(urStorageWhereLines(state), "mode:       "+state.Mode)
	// what became of this device's own changes, whatever holds the network's store
	changes := []string{}
	if text := urStorageRefusedText(state); text != "" {
		changes = append(changes, "refused:    "+text)
	}
	if state.ImportExportMs != 0 {
		changes = append(changes, "older:      "+urStorageImportText(state))
	}
	if left := state.Left - state.ImportKept; 0 < left {
		changes = append(changes, fmt.Sprintf("left over:  %s made for storage this device used before, which the storage it uses now does not hold: ur storage left shows them", urStorageChangesText(left)))
	}
	if state.Mode == "hosted" {
		// no holder of the person's to wait for, but what this device still has to send is as much on it alone
		if 0 < state.Queued {
			lines = append(lines, "queued:     "+urStorageWaitingText(state.Queued))
		}
		if text := urStorageNotOpenText(state); text != "" {
			// a store of before the plan serves until it has moved (D-EVS-80)
			lines = append(lines, "store:      the one on this device, in use until it has moved, is not open: "+text)
		}
		return append(append(append(lines, changes...), urStorageGraceLines(state)...), urStorageMigrationLines(state)...)
	}
	holder := urStorageHolderText(state)
	if state.HolderId != nil {
		holder += " " + state.HolderId.String()
	}
	if urStorageHeldElsewhere(state) {
		switch {
		case state.HolderReachable:
			holder += ", online"
		case urStorageHolderAway(state):
			holder += ", offline"
		default:
			holder += ", not asked yet"
		}
	}
	lines = append(lines, "holder:     "+holder)
	store := fmt.Sprintf("store:      %s", urStorageSizeText(state.StoreBytes))
	if 0 < state.CapBytes {
		store += " of a " + urStorageSizeText(state.CapBytes) + " cap"
	} else {
		store += ", no cap"
	}
	if 0 < state.DiskBytes {
		store += fmt.Sprintf("; disk %s, %s free", urStorageSizeText(state.DiskBytes), urStorageSizeText(state.FreeBytes))
	}
	if text := urStorageNotOpenText(state); text != "" {
		// the sizes are the open store's to tell
		store = "store:      not open: " + text
	}
	lines = append(lines, store)
	if state.Format2 {
		lines = append(lines, "format:     "+urStorageFormat2Text(state))
	}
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
		lines = append(lines, fmt.Sprintf("queued:     %s for %s", urStorageWaitingText(state.Queued), urStorageHolderText(state)))
	}
	lines = append(lines, changes...)
	if text := urStorageMovingText(state); text != "" {
		lines = append(lines, "coming:     "+text)
	}
	if state.Clearable {
		lines = append(lines, "note:       this browser may clear this island with its site data")
	}
	lines = append(append(lines, urStorageGraceLines(state)...), urStorageMigrationLines(state)...)
	if text := urStorageRestoredText(state.Restored); text != "" {
		lines = append(lines, fmt.Sprintf("import:     the store of the export of %s: %s", time.UnixMilli(state.RestoredMs).UTC().Format(time.DateOnly), text))
	}
	return lines
}

// "1 change waiting" or "N changes waiting", as the app's quiet sync status says it (§11.11).
func urStorageWaitingText(count int) string {
	return urStorageChangesText(count) + " waiting"
}

// "1 change" or "N changes".
func urStorageChangesText(count int) string {
	if count == 1 {
		return "1 change"
	}
	return fmt.Sprintf("%d changes", count)
}

// What became of the changes this device queued that ended refused, by the newest of them, and what the person can do:
// nobody waited for them any more, so no other place says it. "" for none.
func urStorageRefusedText(state *sidecar.DaemonStorageState) string {
	if state.Refused <= 0 {
		return ""
	}
	name, place, again := urSearchSafe(state.RefusedPath), " in ", "make the change again"
	if name == "" {
		name, place, again = "a message", " for ", "send it again"
	}
	if repo := urSearchSafe(state.RefusedRepo); repo != "" {
		name += place + repo
	}
	text := fmt.Sprintf("%s was not saved (%s), and this device does not try again: %s where it is still needed", name, urSearchSafe(state.RefusedCode), again)
	if state.RefusedCode == sidecar.EvsQueueCodeUncertain {
		text = name + " may have arrived or not, and this device does not send it again: ask there before you do"
	}
	if 1 < state.Refused {
		text = fmt.Sprintf("%s did not go through, the newest: %s", urStorageChangesText(state.Refused), text)
	}
	return text
}

// What a store that came back from an older export says of what this device had after it (evs_imported_aside.go).
func urStorageImportText(state *sidecar.DaemonStorageState) string {
	text := fmt.Sprintf("this storage came back from the export of %s, and what was made after it is not in it", time.UnixMilli(state.ImportExportMs).UTC().Format(time.DateOnly))
	if 0 < state.ImportKept {
		text += fmt.Sprintf("; this device keeps %s of it aside: ur storage left shows them", urStorageChangesText(state.ImportKept))
	}
	if 0 < state.ImportUnkept {
		text += fmt.Sprintf("; %s this device had read, it no longer holds", urStorageChangesText(state.ImportUnkept))
	}
	return text
}
