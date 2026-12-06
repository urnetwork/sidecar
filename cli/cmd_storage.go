// ur storage (§5.8's storage methods; D-CORE-22; owner decision 816; FS-128's, FS-131's and FS-141's CLI cases):
//
//	ur storage status          where the network's content lives, as this device sees it: the mode, its holder,
//	                           the holder's disk figures, this device's cache and the queue (storage.status)
//	ur storage cap <size>|none the held store's cap, which refuses the network's writes that add payload once
//	                           reached: asked y/N on /dev/tty, then sent confirmed (storage.cap, a Confirm method)
//	ur storage cache <size>|none|default
//	                           this device's cache of a store another device holds, at once (storage.cache)
//	ur storage export|import|migrate
//	                           not built until storage-daemon-migrate: each says so and sends nothing
//
// A size is a whole number of bytes with an optional unit: B, KiB, MiB, GiB, TiB (powers of 1,024) or KB, MB, GB, TB
// (powers of 1,000), case aside, with or without a space before the unit.

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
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
			"  ur storage export <dir> [--network=<name>]",
			"  ur storage import <dir> [--network=<name>]",
			"  ur storage migrate [--resolve=<clash>] [<choice>] [--network=<name>]",
		}, "\n"),
		summary: "show where the network's content lives, cap the store this device holds, or set this device's cache",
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
	return sidecar.DaemonStorageMethods(devices.devicesDaemon())
}

// What a command not built yet answers.
var errUrStorageNotBuilt = errors.New("not built yet: ur storage export, import and migrate come with the store migrations (storage-daemon-migrate)")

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
		return nil
	case urOptionBool(options, "cap"):
		return runUrStorageCap(ctx, cli, network, urOptionString(options, "<size>"))
	case urOptionBool(options, "cache"):
		return runUrStorageCache(ctx, cli, network, urOptionString(options, "<size>"))
	default:
		return errUrStorageNotBuilt
	}
}

// A string option, "" for none.
func urOptionString(options docopt.Opts, key string) string {
	value, _ := options.String(key)
	return value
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

// Where the data lives, the owner's sentence for the mode: the first line `ur storage status` prints.
func urStorageSentence(state *sidecar.DaemonStorageState) string {
	switch state.Mode {
	case "hosted":
		return "Your data lives in URnetwork's hosted store, sealed so only your devices can read it."
	case "network":
		return fmt.Sprintf("Your data lives on %s, the network's store, which your other devices reach while it is online.", urStorageHolderText(state))
	case "island":
		return fmt.Sprintf("Your data lives on %s, an island of its own: no server and no other device holds it.", urStorageHolderText(state))
	default:
		return "Where your data lives is not known yet."
	}
}

// What ur storage status prints.
func urStorageStatusLines(state *sidecar.DaemonStorageState) []string {
	if state == nil {
		return []string{"the daemon answered no storage state"}
	}
	lines := []string{urStorageSentence(state), "mode:       " + state.Mode}
	if state.Mode == "hosted" {
		return lines
	}
	holder := urStorageHolderText(state)
	if state.HolderId != nil {
		holder += " " + state.HolderId.String()
	}
	if !state.HolderThis {
		if state.HolderReachable {
			holder += ", online"
		} else {
			holder += ", offline"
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
	lines = append(lines, store)
	if state.Full {
		lines = append(lines, "full:       the store is at its cap or its disk's reserve: writes that add data are refused")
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
		lines = append(lines, fmt.Sprintf("queued:     %d changes waiting for %s", state.Queued, urStorageHolderText(state)))
	}
	if state.Clearable {
		lines = append(lines, "note:       this browser may clear this island with its site data")
	}
	if state.GraceKind != "" && state.GraceEndMs != 0 {
		lines = append(lines, fmt.Sprintf("grace:      %s, the hosted copies deleted at %s", state.GraceKind,
			time.UnixMilli(state.GraceEndMs).UTC().Format(time.RFC3339)))
	}
	if 0 < state.Migrations {
		lines = append(lines, fmt.Sprintf("migrations: %d, the newest %s", state.Migrations, state.Migration))
	}
	return lines
}
