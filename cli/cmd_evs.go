// ur evs (§11.12, §18.5): the command word several areas build. This file registers it and dispatches by its first
// word; each part lives in its own cmd_evs_<part>.go and adds its usage line and its case here. rekey is KEYS-M2-26's
// (cmd_evs_rekey.go), lock and unlock ACL-M10-01's (cmd_evs_lock.go); §11's own parts, ls, log, delete, restore,
// import, export, retry and status, are EVS1-M2-38's (cmd_evs_repo.go), reseed EVSB-M2-20's (evs_reseed.go, the name
// its plan entry gives it), versioning and ls -l EVS2-M10-16's (cmd_evs_versioning.go), rules and repair EVS1-M6-05's
// (cmd_evs_rules.go, cmd_evs_repair.go), lfs window EVS2-M10-28's (cmd_evs_lfs.go), index SEARCH-M10-15's
// (cmd_evs_index.go), erase and erasures §11.12's file and holders rows' (cmd_evs_erase.go), name §11.12's display
// names' (cmd_evs_name.go), and EVS2's add the rest.

package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/docopt/docopt-go"
)

func init() {
	registerUrCommand(&urCommand{
		name: "evs",
		usage: strings.Join([]string{
			"  ur evs rekey <repo_id> [--ref=<ref>]... [<path>...] [--network=<network>]",
			"  ur evs rekey <repo_id> --status [--network=<network>]",
			"  ur evs lock <repo_id> [--network=<network>]",
			"  ur evs unlock <repo_id> [--network=<network>]",
			"  ur evs ls <repo_id> [-l] [--ref=<ref>] [<path>] [--network=<network>]",
			"  ur evs versioning <repo_id> (on|off) [--ref=<ref>] <path>... [--network=<network>]",
			"  ur evs log <repo_id> [--ref=<ref>] <path> [--network=<network>]",
			"  ur evs erase <repo_id> <path> [--ref=<ref>] [--dry-run] [--network=<network>]",
			"  ur evs erasures <repo_id> [--json] [--network=<network>]",
			"  ur evs name [<repo_id>] [--network=<network>]",
			"  ur evs name <repo_id> (<name>|--clear) [--network=<network>]",
			"  ur evs delete <repo_id> [--network=<network>]",
			"  ur evs restore <repo_id> [--network=<network>]",
			"  ur evs import <repo_id> <dir> [<ref>] [--target=<ref>] [--cut=<oid>]... [--force] [--network=<network>]",
			"  ur evs import <repo_id> <dir> [<ref>] [--target=<ref>] --abandon [--network=<network>]",
			"  ur evs export <repo_id> <dir> [--ref=<ref>]... [--network=<network>]",
			"  ur evs retry <repo_id> [--ref=<ref>]... [--network=<network>]",
			"  ur evs status <repo_id> [--network=<network>]",
			"  ur evs reseed <repo_id> [--place] [--incident=<id>] [--sign] [--network=<network>]",
			"  ur evs reseed --network=<network> --incident=<id> [--sign]",
			"  ur evs rules <repo_id> show [--history] [--network=<network>]",
			"  ur evs rules <repo_id> limit <subject> <path>... [--network=<network>]",
			"  ur evs rules <repo_id> allow <subject> <path>... [--network=<network>]",
			"  ur evs rules <repo_id> free <subject> [--network=<network>]",
			"  ur evs rules <repo_id> others (on|off) [--network=<network>]",
			"  ur evs rules <repo_id> roles [--network=<network>]",
			"  ur evs rules <repo_id> set <file> [--as-written] [--network=<network>]",
			"  ur evs rules <repo_id> lift [--network=<network>]",
			"  ur evs rules <repo_id> reset <branch> [--network=<network>]",
			"  ur evs repair <repo_id> [<path>] [--network=<network>]",
			"  ur evs lfs <repo_id> window <days> [--network=<network>]",
			"  ur evs index <repo_id> (on|off) [--ref=<ref>]... [--network=<network>]",
			"  ur evs index <repo_id> window <days> [--ref=<ref>]... [--network=<network>]",
			"  ur evs index <repo_id> status [--ref=<ref>]... [--network=<network>]",
			"  ur evs index <repo_id> rebuild [--ref=<ref>] [--companion] [--network=<network>]",
		}, "\n"),
		summary: "a repo in evs: its files, history, life, imports and exports; rekey; each file's versioning, and its lock; a mount's open work; its re-seed after a site loss; who may change files in which of its folders, and the repairs of what somebody changed against that; its git-lfs prune window; its search index's settings, status and rebuild; one file erased for good, and the devices that may still hold a copy of what was erased; the name a person knows a repo by",
		run:     runUrEvs,
	})
}

// Runs the part of ur evs its first word names.
func runUrEvs(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	// first, since index's patterns share on, off, window and status with other parts
	case urOptionBool(options, "index"):
		return runUrEvsIndex(ctx, cli, options)
	case urOptionBool(options, "rekey"):
		return runUrEvsRekey(ctx, cli, options)
	case urOptionBool(options, "lock"):
		return runUrEvsLock(ctx, cli, options, true)
	case urOptionBool(options, "unlock"):
		return runUrEvsLock(ctx, cli, options, false)
	case urOptionBool(options, "versioning"):
		return runUrEvsVersioning(ctx, cli, options)
	case urOptionBool(options, "ls"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsLs)
	case urOptionBool(options, "log"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsLog)
	case urOptionBool(options, "erase"):
		return runUrEvsErase(ctx, cli, options)
	case urOptionBool(options, "erasures"):
		return runUrEvsErasures(ctx, cli, options)
	case urOptionBool(options, "name"):
		return runUrEvsName(ctx, cli, options)
	case urOptionBool(options, "delete"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsDelete)
	case urOptionBool(options, "restore"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsRestore)
	case urOptionBool(options, "import"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsImport)
	case urOptionBool(options, "export"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsExport)
	case urOptionBool(options, "retry"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsRetry)
	case urOptionBool(options, "status"):
		return runUrEvsRepo(ctx, cli, options, urMethodEvsStatus)
	case urOptionBool(options, "reseed"):
		return runUrEvsReseed(ctx, cli, options)
	case urOptionBool(options, "rules"):
		return runUrEvsRules(ctx, cli, options)
	case urOptionBool(options, "repair"):
		return runUrEvsRepair(ctx, cli, options)
	case urOptionBool(options, "lfs"):
		return runUrEvsLfs(ctx, cli, options)
	}
	return errors.New("ur evs takes rekey, lock, unlock, ls, versioning, log, erase, erasures, name, delete, restore, import, export, retry, status, reseed, rules, repair, lfs or index")
}
