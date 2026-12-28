// ur evs's §11 parts (§11.12, §18.5; EVS1-M2-38): a repo's files and life through the daemon's evs client, each a
// control method over the evs client of the network --network names, which every part takes (urEvsTarget):
//
//	ur evs ls <repo_id> [-l] [--ref=<ref>] [<path>]           a directory's children, verified; -l shows each file's
//	                                                          versioning setting, on, off or index (EVS2-M10-16)
//	ur evs log <repo_id> [--ref=<ref>] <path>                 a path's versions, newest first, one the prefix rules have
//	                                                          this device ignore marked so, and one a later repair
//	                                                          wrote over marked with that repair's version (QD-833)
//	ur evs delete <repo_id>                                   §8.8's RepoDelete filed, then DELETE, after a yes on the
//	                                                          terminal (§5.8), which first says what a member's
//	                                                          vault holds
//	ur evs restore <repo_id>                                  RepoRestore filed, then POST .../restore, after a yes
//	ur evs import <repo_id> <dir> [<ref>] [--target=<ref>] [--cut=<oid>]... [--force] [--abandon]
//	                                                          history by others into a ref (DESIGN-DETAILS 8.2.6):
//	                                                          --cut ends a push at a commit, --force lets the first
//	                                                          push leave an owned target's line, --abandon ends an
//	                                                          unfinished import, deleting its helper refs
//	ur evs export <repo_id> <dir> [--ref=<ref>]...            plain git rebuilt, with git's own oids: every branch and
//	                                                          tag, or the refs named; what is left out is said
//	ur evs retry <repo_id> [--ref=<ref>]                      an owned ref's held queue released (DESIGN-DETAILS 8.2.8)
//	ur evs status <repo_id>                                   the mount's open work: unfinished imports and leftover
//	                                                          helper refs, conflict branches, refs stopped at a refused
//	                                                          version (with the alarm's reason and signer) or waiting
//	                                                          on a source or on a prefix rule set (held or update),
//	                                                          pending outcomes, holds
//
// Delete and restore are Confirm methods, so nothing but a control call a person confirmed reaches them. Paths and ref
// names are the person's own and go only between ur and its daemon on this device.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods these parts call.
const (
	urMethodEvsLs      = "evs.ls"
	urMethodEvsLog     = "evs.log"
	urMethodEvsHolds   = "evs.holds"
	urMethodEvsDelete  = "evs.delete"
	urMethodEvsRestore = "evs.restore"
	urMethodEvsImport  = "evs.import"
	urMethodEvsExport  = "evs.export"
	urMethodEvsRetry   = "evs.retry"
	urMethodEvsStatus  = "evs.status"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsRepoMethods)
}

// The params every part takes: the repo, a ref's name, and the part's own.
type urEvsRepoParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string   `json:"network,omitempty"`
	RepoId  string   `json:"repo_id"`
	Ref     string   `json:"ref,omitempty"`
	Path    string   `json:"path,omitempty"`
	Dir     string   `json:"dir,omitempty"`
	Refs    []string `json:"refs,omitempty"`
	Target  string   `json:"target,omitempty"`
	Cuts    []string `json:"cuts,omitempty"`
	Force   bool     `json:"force,omitempty"`
	Abandon bool     `json:"abandon,omitempty"`
	// ls -l: each file's versioning setting beside its name
	Long bool `json:"long,omitempty"`
	// evs.holds: asked before a restore, not a deletion
	Restore bool `json:"restore,omitempty"`
}

// One row of a part's answer: what ur prints, a line each.
type urEvsRepoReply struct {
	Lines []string `json:"lines"`
}

// The repo the params name, on the client of the network they name.
func urEvsRepoOf(evs urEvsTarget, params *urEvsRepoParams) (*sidecar.EvsClient, *sidecar.EvsRepo, sidecar.Id, error) {
	repoId, err := sidecar.EvsGitRepoOf("id:" + params.RepoId)
	if err != nil {
		return nil, nil, sidecar.Id{}, errors.New("no repo id")
	}
	client, err := evs.evsClientOf(params.Network)
	if err != nil {
		return nil, nil, sidecar.Id{}, err
	}
	return client, client.Repo(repoId), repoId, nil
}

// The ref name a part names, nil for main.
func urEvsRefName(ref string) []byte {
	if ref == "" {
		return nil
	}
	return []byte(ref)
}

// The parts' methods over target, when it hosts a Sidecar.
func urEvsRepoMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	evs, ok := target.(urEvsTarget)
	if !ok {
		return nil
	}
	method := func(name string, confirm bool, run func(ctx context.Context, params *urEvsRepoParams) ([]string, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name:    name,
			Confirm: confirm,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEvsRepoParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				lines, err := run(ctx, params)
				if err != nil {
					return nil, err
				}
				return &urEvsRepoReply{Lines: lines}, nil
			},
		}
	}
	// one whose work is as long as the repo's history
	long := func(method *sidecar.DaemonMethod) *sidecar.DaemonMethod {
		method.Long = true
		return method
	}
	return []*sidecar.DaemonMethod{
		method(urMethodEvsLs, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, _, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			listing, err := repo.List(ctx, &sidecar.EvsReadArgs{RefName: urEvsRefName(params.Ref), Path: params.Path, Settings: params.Long})
			if err != nil {
				return nil, err
			}
			return urEvsListingLines(listing, params.Long), nil
		}),
		method(urMethodEvsLog, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, _, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			history, err := repo.History(ctx, &sidecar.EvsReadArgs{RefName: urEvsRefName(params.Ref), Path: params.Path})
			if err != nil {
				return nil, err
			}
			// a merged ref's boundary is marked above the first version taken from the source store (§11.13.1)
			return repo.EvsHistoryMarkMoved(history, urEvsLogLines(history)), nil
		}),
		method(urMethodEvsHolds, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, _, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			kind, err := repo.Kind()
			if err != nil {
				return nil, err
			}
			return urEvsHoldsLines(kind, params.Restore), nil
		}),
		method(urMethodEvsDelete, true, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, repoId, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			statements, err := urConfirmedStatements(ctx, target, params.Network)
			if err != nil {
				return nil, err
			}
			if err := repo.FiledBy(statements).Delete(ctx, false); err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("repo %s is deleted; ur evs restore %s brings it back while evs keeps it", repoId, repoId)}, nil
		}),
		method(urMethodEvsRestore, true, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, repoId, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			statements, err := urConfirmedStatements(ctx, target, params.Network)
			if err != nil {
				return nil, err
			}
			if err := repo.FiledBy(statements).Restore(ctx); err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("repo %s is restored", repoId)}, nil
		}),
		long(method(urMethodEvsImport, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, _, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			args := &sidecar.EvsImportArgs{Dir: params.Dir, Ref: params.Ref, Target: urEvsRefName(params.Target), Force: params.Force, Abandon: params.Abandon}
			for _, cut := range params.Cuts {
				decoded, err := hex.DecodeString(cut)
				if err != nil || len(decoded) != len(sidecar.EvsGitOid{}) {
					return nil, fmt.Errorf("a cut is a commit's 40 hex digits")
				}
				args.Cuts = append(args.Cuts, sidecar.EvsGitOid(decoded))
			}
			result, err := repo.Import(ctx, args)
			if err != nil {
				return nil, err
			}
			if params.Abandon {
				return []string{fmt.Sprintf("import %s abandoned: its helper refs are deleted and its target stays where it is", result.ImportId)}, nil
			}
			return urEvsImportLines(params.Dir, result), nil
		})),
		long(method(urMethodEvsExport, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			_, repo, _, err := urEvsRepoOf(evs, params)
			if err != nil {
				return nil, err
			}
			if err := urEvsAbsoluteDir(params.Dir); err != nil {
				return nil, err
			}
			args := &sidecar.EvsExportArgs{Dir: params.Dir}
			for _, ref := range params.Refs {
				args.RefNames = append(args.RefNames, []byte(ref))
			}
			result, err := repo.Export(ctx, args)
			if err != nil {
				return nil, err
			}
			return urEvsExportLines(result), nil
		})),
		method(urMethodEvsRetry, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			mount, err := urEvsMountOf(evs, params)
			if err != nil {
				return nil, err
			}
			released, err := mount.Receiver().Retry(ctx, urEvsRefName(params.Ref))
			if err != nil {
				return nil, err
			}
			lines := []string{}
			for _, name := range released {
				lines = append(lines, "released "+string(name)+": its queue pushes again")
			}
			if len(lines) == 0 {
				lines = append(lines, "no queue is held")
			}
			return lines, nil
		}),
		method(urMethodEvsStatus, false, func(ctx context.Context, params *urEvsRepoParams) ([]string, error) {
			mount, err := urEvsMountOf(evs, params)
			if err != nil {
				return nil, err
			}
			return urEvsMountStatus(ctx, evs, params.Network, mount)
		}),
	}
}

// The mounted repo the params name.
func urEvsMountOf(evs urEvsTarget, params *urEvsRepoParams) (*sidecar.EvsLocalRepo, error) {
	client, _, repoId, err := urEvsRepoOf(evs, params)
	if err != nil {
		return nil, err
	}
	mounts, err := client.Mounts()
	if err != nil {
		return nil, err
	}
	mount, ok := mounts.Get(repoId)
	if !ok {
		return nil, fmt.Errorf("repo %s is not mounted here", repoId)
	}
	return mount, nil
}

// The mount's open work, a line each (DESIGN-DETAILS 8.2.6, 8.2.7, 8.2.8, 8.5).
func urEvsMountStatus(ctx context.Context, evs urEvsTarget, network string, mount *sidecar.EvsLocalRepo) ([]string, error) {
	client, err := evs.evsClientOf(network)
	if err != nil {
		return nil, err
	}
	mounts, err := client.Mounts()
	if err != nil {
		return nil, err
	}
	lines := []string{}
	imports, err := mounts.ImportStatus(ctx, mount.RepoId)
	if err != nil {
		return nil, err
	}
	for _, unfinished := range imports.Unfinished {
		reached := "nothing yet"
		if unfinished.Reached != nil {
			reached = unfinished.Reached.String()
		}
		lines = append(lines, fmt.Sprintf("unfinished import %s into %s, at %s", unfinished.ImportId, unfinished.Target, reached))
		for _, helper := range unfinished.Helpers {
			lines = append(lines, "  helper ref "+string(helper))
		}
	}
	for _, leftover := range imports.Leftover {
		lines = append(lines, "leftover helper ref "+string(leftover)+": no import names it, git push --delete removes it")
	}
	branches, err := mount.Sync().ConflictBranches(ctx)
	if err != nil {
		return nil, err
	}
	for _, branch := range branches {
		lines = append(lines, "conflict branch "+string(branch))
	}
	refs, err := mount.Sync().GitRefs()
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		name := string(ref.Name)
		if name == "" {
			name = ref.RefId.String()
		}
		switch {
		case ref.StuckAt != 0:
			// with the alarm's reason and the signer, which a ref refused at its first version, holding no tip and no
			// local ref, is listed by (DESIGN-DETAILS 8.2.7's failure, QD-801)
			why := ""
			if ref.StuckReason != "" {
				why = fmt.Sprintf(" (%s", ref.StuckReason)
				if ref.StuckSigner != nil {
					why += fmt.Sprintf(", signer %s", ref.StuckSigner)
				}
				why += ")"
			}
			lines = append(lines, fmt.Sprintf("ref %s refused at version %d%s: it takes only a deletion", name, ref.StuckAt, why))
		case ref.WaitingSource != nil:
			lines = append(lines, fmt.Sprintf("ref %s waiting_source %s at version %d", name, ref.WaitingSource, ref.WaitingVersion))
		case ref.WaitingRules == sidecar.EvsGitRuleWaitHeld:
			lines = append(lines, fmt.Sprintf("ref %s held at version %d: the prefix rule set at the next push's pin is pending here", name, ref.Version))
		case ref.WaitingRules == sidecar.EvsGitRuleWaitUpdate:
			lines = append(lines, fmt.Sprintf("ref %s update at version %d: the prefix rule set at the next push's pin is a later release's", name, ref.Version))
		case ref.SettleStopped:
			lines = append(lines, fmt.Sprintf("ref %s stops settling: its conflict branches are at the bound", name))
		}
	}
	journals, err := mount.Receiver().JournalStatus()
	if err != nil {
		return nil, err
	}
	for _, journal := range journals {
		switch {
		case 0 < len(journal.HoldLfsOids):
			lines = append(lines, fmt.Sprintf("ref %s held: git-lfs objects missing; run git lfs push --object-id <remote> %s, then ur evs retry", journal.RefName, strings.Join(journal.HoldLfsOids, " ")))
		case journal.HoldCode != "":
			lines = append(lines, fmt.Sprintf("ref %s held: %s; ur evs retry releases it", journal.RefName, journal.HoldCode))
		case journal.Pending:
			lines = append(lines, fmt.Sprintf("ref %s: remote outcome pending", journal.RefName))
		case 0 < journal.Queued:
			lines = append(lines, fmt.Sprintf("ref %s: %d update(s) queued", journal.RefName, journal.Queued))
		}
	}
	if len(lines) == 0 {
		lines = append(lines, "nothing open")
	}
	return lines, nil
}

// A path's History as ur evs log prints it, a line a version, newest first: its number, ref version, signer, time and
// state, then `ignored: prefix rule` where this device ignores it (DESIGN-DETAILS 16.2.5's History row) and `written
// over by version <n>` where a later repair's sealed written_over names it (DESIGN-DETAILS 16.2.7; QD-833).
func urEvsLogLines(history *sidecar.EvsHistory) []string {
	lines := []string{}
	for _, version := range history.Versions {
		what := version.State
		switch {
		case version.Removed:
			what = "removed"
		case version.State == sidecar.EvsVersionStateDropPending:
			what = "drop pending until " + version.DropNotBefore.UTC().Format("2006-01-02 15:04:05Z")
		}
		line := fmt.Sprintf("version %d at ref version %d by sidecar %s, %s, %s", version.Version,
			version.CommitVersion, version.SignerSidecarId, version.Time.UTC().Format("2006-01-02 15:04:05Z"), what)
		if version.Ignored {
			line += ", ignored: prefix rule"
		}
		if version.WrittenOverBy != 0 {
			line += fmt.Sprintf(", written over by version %d", version.WrittenOverBy)
		}
		lines = append(lines, line)
	}
	return lines
}

// What ur says of an import of dir that ended: its pushes and its tip, the helper refs it went through, and what it left
// in dir, which a person who puts dir away afterwards would lose.
func urEvsImportLines(dir string, result *sidecar.EvsImportResult) []string {
	lines := []string{fmt.Sprintf("import %s: %d push(es), the target at %s", result.ImportId, len(result.PushIds), result.Tip)}
	for _, helper := range result.Helpers {
		lines = append(lines, "  went through helper ref "+string(helper)+", deleted at its end")
	}
	if result.LfsLeft {
		lines = append(lines, fmt.Sprintf("not imported: the git-lfs store of %s holds files the imported tip does not need, such as those of older commits; keep it if you want them", dir))
	}
	return lines
}

// What ur says of an export: each ref written with its tip, and below it what of its history is not as the repo has it;
// then each ref that was not written, so nobody takes a part of a repo for the whole.
func urEvsExportLines(result *sidecar.EvsExportResult) []string {
	lines := []string{}
	for _, ref := range result.Refs {
		lines = append(lines, fmt.Sprintf("%s at %s, %d version(s)", ref.GitRef, ref.Tip, ref.Versions))
		if 0 < ref.Rewritten {
			lines = append(lines, fmt.Sprintf("  %d commit(s) have a new id: a file in them was erased, and git notes --ref=ur names the old id of each", ref.Rewritten))
		}
		for _, refusal := range ref.Refused {
			lines = append(lines, fmt.Sprintf("  version %d refused: %s", refusal.Version, refusal.Reason))
		}
		for _, ignored := range ref.Ignored {
			lines = append(lines, fmt.Sprintf("  version %d not written whole: %s", ignored.Version, ignored.Reason))
		}
		if 0 < ref.UnknownModeCount {
			lines = append(lines, fmt.Sprintf("  %d deleted version(s) exported as plain files: whether they were executable isn't known", ref.UnknownModeCount))
		}
		if ref.LoginsLeftOut {
			lines = append(lines, urEvsExportLoginsLine(ref.Logins))
		}
	}
	for _, left := range result.LeftOut {
		lines = append(lines, fmt.Sprintf("not exported: %s, %s", left.GitRef, left.Reason))
	}
	return lines
}

// Refuses a folder named by a relative path: the daemon has another working directory than the person who named it.
func urEvsAbsoluteDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("name the folder by an absolute path")
	}
	return nil
}

// A listing's path as ur prints it.
func listingPath(path string) string {
	if path == "" {
		return "/"
	}
	return path
}

// Runs one of the parts: its params from the options, a yes on the terminal for delete and restore, and each line of
// its answer printed.
func runUrEvsRepo(ctx context.Context, cli *urCli, options docopt.Opts, part string) error {
	params := &urEvsRepoParams{Network: urOptionString(options, "--network"), RepoId: urOptionString(options, "<repo_id>")}
	if _, err := sidecar.EvsGitRepoOf("id:" + params.RepoId); err != nil {
		return fmt.Errorf("%q is no repo id", params.RepoId)
	}
	// docopt gives an option a list wherever one of the command's patterns repeats it
	strings := func(key string) []string {
		switch value := options[key].(type) {
		case string:
			return []string{value}
		case []string:
			return value
		}
		return nil
	}
	first := func(key string) string {
		if values := strings(key); 0 < len(values) {
			return values[0]
		}
		return ""
	}
	params.Refs = strings("--ref")
	params.Ref = first("--ref")
	params.Path = first("<path>")
	if dir := first("<dir>"); dir != "" {
		// against ur's own working directory, since the daemon has another
		absolute, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		params.Dir = absolute
	}
	params.Target = first("--target")
	params.Cuts = strings("--cut")
	params.Long = urOptionBool(options, "-l")
	params.Force = urOptionBool(options, "--force")
	params.Abandon = urOptionBool(options, "--abandon")
	if part == urMethodEvsImport {
		params.Ref = first("<ref>")
	}
	confirmed := false
	switch part {
	case urMethodEvsDelete, urMethodEvsRestore:
		question := fmt.Sprintf("delete repo %s for every member?", params.RepoId)
		if part == urMethodEvsRestore {
			question = fmt.Sprintf("restore repo %s?", params.RepoId)
		}
		holds := &urEvsRepoReply{}
		if err := cli.callDaemon(ctx, urMethodEvsHolds, &urEvsRepoParams{Network: params.Network, RepoId: params.RepoId, Restore: part == urMethodEvsRestore}, false, holds); err != nil {
			return err
		}
		yes, err := confirmOnTty(cli, urEvsQuestion(holds.Lines, question))
		if err != nil {
			return err
		}
		if !yes {
			cli.printf("nothing changed\n")
			return nil
		}
		confirmed = true
	}
	reply := &urEvsRepoReply{}
	var err error
	switch part {
	case urMethodEvsImport, urMethodEvsExport:
		err = cli.awaitDaemon(ctx, part, params, confirmed, reply)
	default:
		err = cli.callDaemon(ctx, part, params, confirmed, reply)
	}
	if err != nil {
		return err
	}
	for _, line := range reply.Lines {
		cli.printf("%s\n", line)
	}
	return nil
}

// What a person is told before they delete or restore a repo of kind, nothing for one whose name says it. A member's
// vault is replaced at once by an empty one (record_vault_member.go), and the older of two is the one in use.
func urEvsHoldsLines(kind protocol.RepoKind, restore bool) []string {
	switch {
	case kind != protocol.RepoKind_REPO_KIND_VAULT:
		return nil
	case restore:
		return []string{
			"This is a vault. Once it is back, it is the one in use on every device of its owner's.",
			"What was saved since it was deleted is in the newer vault. It is kept there, and not shown while this one is in use.",
		}
	}
	return []string{
		"This is a member's vault. It holds their chats and sessions, approvals, programs and schedules, notes and settings.",
		"Deleting it takes all of that away on every device of theirs. They go on with a new, empty vault.",
	}
}

// The question under the lines that say what the repo holds.
func urEvsQuestion(lines []string, question string) string {
	return strings.Join(append(slices.Clone(lines), question), "\n")
}

// An export's line for the saved logins a mailbox's version left out, count of them standing.
func urEvsExportLoginsLine(count int) string {
	switch count {
	case 0:
		return "Saved logins aren't in this export."
	case 1:
		return "Saved logins aren't in this export (1 left out)."
	}
	return fmt.Sprintf("Saved logins aren't in this export (%d left out).", count)
}
