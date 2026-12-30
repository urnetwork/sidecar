//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// One entry point for a terminal, an attached harness and the native tool.
// Authority, taint and marks come from the selected caller at invocation.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Arguments are argv, including -- and repeated flags, never shell code.
type RgArgs struct {
	Args []string `json:"args"`
	// The words are GNU grep's: its options, its patterns and its output (DESIGN-COMPUTE §32.4).
	Grep bool `json:"grep,omitempty"`
	// A model or a person at a terminal reads the answer, so that a search that finds nothing says what is near. No word of
	// the caller's sets it.
	Near bool `json:"-"`
}

// The output includes any omission notices and the command's trusted status.
type RgResult struct {
	Text string `json:"text"`
	// What rg prints on its standard error, for a terminal (RgAccess.Apart); elsewhere it is in Text.
	Errors    string `json:"errors,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Stop      string `json:"stop,omitempty"`
	Untrusted bool   `json:"untrusted,omitempty"`
	// The lines of Text that are ours.
	own []string
}

// The answer for a model: each line that begins as ours do and isn't is quoted (harness_own_lines.go). A terminal, a pipe and
// a program have the text as it is.
func (self *RgResult) ForModel() *RgResult {
	shown := *self
	shown.Text, shown.Errors = harnessQuoteLinesBut(self.Text, self.own), harnessQuoteLinesBut(self.Errors, self.own)
	return &shown
}

// A caller outside the local harness may supply only paths of /evs and addresses.
func (self *RgAccess) Search(ctx context.Context, in *RgArgs) (*RgResult, error) {
	if self == nil || in == nil {
		return nil, errHarnessDesignNotAllowed
	}
	read := *evsReadContextOf(ctx)
	read.Purpose = RecordReadPurposeSearch
	if read.RunId == nil {
		read.NoSession = true
	}
	ctx = WithEvsReadContext(ctx, &read)
	tool := &harnessRgTool{settings: DefaultHarnessSettings(), search: defaultHarnessRgSettings(), access: self, apart: self.Apart, near: in.Near}
	return tool.searchArgs(ctx, in)
}

// Preserve the engine's exit status, trust and output for every caller.
func (self *harnessRgTool) searchArgs(ctx context.Context, in *RgArgs) (*RgResult, error) {
	input, err := json.Marshal(&RgArgs{Args: in.Args})
	if err != nil {
		return nil, err
	}
	search := self.searchInput
	if in.Grep {
		search = func(ctx context.Context, input []byte) (*HarnessToolResult, error) {
			return self.grep(ctx, input, defaultRgGnuSettings())
		}
	}
	result, err := self.settled(ctx, func() (*HarnessToolResult, error) { return search(ctx, input) })
	if err != nil {
		return nil, err
	}
	if result, err = self.projectResult(ctx, result); err != nil {
		return nil, err
	}
	out := &RgResult{}
	if err := json.Unmarshal(result.Details, out); err != nil {
		return nil, err
	}
	status := harnessRgStatusText(out.ExitCode)
	settled := struct {
		Quiet bool `json:"quiet"`
	}{}
	if err := json.Unmarshal(result.Details, &settled); err != nil {
		return nil, err
	}
	if settled.Quiet && out.ExitCode == 0 {
		status = harnessRgQuietMatch
	}
	out.Text = strings.TrimSuffix(result.Text, status)
	if found, ok := strings.CutSuffix(result.Text, result.near); ok {
		out.Text = strings.TrimSuffix(found, status) + result.near
	}
	out.Errors, out.own = result.diagnostics, append(result.own, result.near)
	out.Untrusted = result.Trust == HarnessToolUntrusted
	return out, nil
}

// Reuse the read tool's target classification and current policy. One of the daemon's own credentials refuses the
// result. A text that only reads as a token is shown by the live check's marker, and refuses where the check left it.
func rgNetworkAccess(ctx context.Context, network harnessDesignNetwork, clock Clock) (*RgAccess, error) {
	credentials, err := network.CredentialMatcher()
	if err != nil {
		return nil, err
	}
	tokens, err := network.SecretMatcher()
	if err != nil {
		return nil, err
	}
	access := &RgAccess{Now: clock.Now(), Secret: credentials, Shown: tokens, Places: harnessPlacesOf(ctx, network, clock.Now())}
	kinds := map[Id]protocol.RepoKind{}
	for _, id := range network.RepoIds() {
		kind := network.RepoKind(id)
		if (kind == protocol.RepoKind_REPO_KIND_GENERAL || kind == protocol.RepoKind_REPO_KIND_VAULT) && harnessDesignAllow(network, clock.Now(), harnessDesignRepoAccess(id, protocol.AclAction_ACL_ACTION_READ)) == nil {
			kinds[id] = kind
		}
	}
	identity := network.Identity()
	for id, remote := range network.EvsRepoRemotes(kinds) {
		if _, ok := kinds[id]; !ok {
			continue
		}
		reader, err := harnessReadRepoOf(ctx, network, id)
		if err != nil {
			continue
		}
		access.Repos = append(access.Repos, &RgRepo{RepoId: id, Remote: remote, IdUrl: EvsRepoIdUrl(identity, id), Private: kinds[id] == protocol.RepoKind_REPO_KIND_VAULT, Reader: reader, Allow: func(ref, name string) bool {
			operation := harnessRepoRead
			if name == "" {
				operation = harnessRepoName
			}
			target := harnessEvsTarget(ctx, network, id, operation, name)
			if ref != "" {
				target.Ref = ref
			}
			return harnessGuard([]harnessGuardTarget{target}) == nil && harnessDesignAllow(network, clock.Now(), harnessDesignRepoAccess(id, protocol.AclAction_ACL_ACTION_READ)) == nil
		}})
	}
	return access, nil
}

// Bind receipts and taint to the active run. An external call already
// carries the selected reader and its peer's mark and taint functions.
func (self *harnessRgTool) boundAccess(ctx context.Context) (context.Context, *RgAccess, error) {
	access := self.access
	if access == nil {
		call, network, err := harnessDesignCall(ctx, self.harness)
		if err != nil {
			return ctx, nil, err
		}
		access, err = rgNetworkAccess(ctx, network, self.harness.clock)
		if err != nil {
			return ctx, nil, err
		}
		if host := self.harness.appHost(); host != nil {
			access.Mobile = host.Mobile()
		}
		access.Taint = func(ctx context.Context) error { return call.Run().Taint(ctx, RunTaintUntrustedData) }
		access.Mark = call.mark
		run := call.Run().Id()
		ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeSearch, RunId: &run})
	}
	return ctx, access, nil
}

// Resolve every operand before opening a ref. A second argument cannot
// make a refused first argument operate on a different authority.
func (self *harnessRgTool) evs(ctx context.Context, options rgWalkOptions, args *rgArgs, compiled *rgCompiledPatterns, output *harnessRgOutput) (*HarnessToolResult, error) {
	ctx, access, err := self.boundAccess(ctx)
	if err != nil {
		return nil, err
	}
	output.checked = access.Secret != nil || access.Shown != nil
	budget, err := access.readBudget(args)
	if err != nil {
		return nil, err
	}
	// room for the notice of the files a spent budget leaves unsearched
	output.remaining = max(0, output.remaining-harnessRgUnsearchedByteCount)
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, err
	}
	query, err := rgIndexQuery(normalizer, compiled)
	if err != nil {
		return nil, err
	}
	if args.readsEveryFile() {
		query.Groups = nil
	}
	var plan rgWalkPlan
	defer func() { plan.close() }()
	workspace, err := self.bindRoots(ctx, &plan, access, options, args, query, output)
	if err != nil {
		return nil, err
	}
	if args.Mode != rgArgsModeFiles && args.MaxCount != nil && *args.MaxCount == 0 {
		return output.result(self.settings.OutputByteCount)
	}
	if workspace != nil && args.sortsFiles() {
		output.diagnostic(true, "rg: --sortr and --sort by a time order the files of /evs. Search the workspace in a call of its own.\n")
		return output.result(self.settings.OutputByteCount)
	}
	tool := *self
	tool.search.readByteCount, tool.nearAccess = budget, access
	out, err := tool.walk(ctx, plan, workspace, options, args, compiled, output)
	if err != nil {
		return nil, err
	}
	if err := plan.usable(ctx); err != nil {
		return nil, err
	}
	if err := self.withheld(ctx, access, out.Text+out.diagnostics+out.near, output); err != nil {
		return nil, err
	}
	return out, nil
}

// Refuses a result over refs that holds a credential as it was read, or that still reads as one the way the caller will
// show it. output holds the lines that text shows in parts or in another form.
func (self *harnessRgTool) withheld(ctx context.Context, access *RgAccess, text string, output *harnessRgOutput) error {
	if access.Secret != nil && (access.Secret([]byte(text)) || access.Secret(output.read)) {
		return errHarnessDesignSecret
	}
	if access.Shown == nil {
		return nil
	}
	shown, err := self.redact(ctx, []byte(text))
	if err != nil {
		return err
	}
	if access.Shown(shown) || access.Shown(output.shownLines()) {
		return errHarnessDesignSecret
	}
	return nil
}

// A search over refs that spends its read budget counts what it leaves: the walk goes on, reading no more file, and
// asks the index which of the files left it rules out, since those are searched.
type rgUnsearchedFiles struct {
	// The budget is spent.
	counting bool
	// Files the walk offered, and those of them neither read nor ruled out.
	fileCount       int
	unsearchedCount int
}

// The notice of §32.4: how many files the budget left, and how to ask for less or read more.
func (self *rgUnsearchedFiles) notice(budget int64) string {
	return "[sidecar] rg stopped at its " + rgByteCountText(budget) + " read limit on this device: " +
		rgCountText(self.unsearchedCount) + " of " + rgCountText(self.fileCount) +
		" files not searched. Narrow the paths, -g or -t, use a longer literal, or raise --ur-max-read.\n"
}

// The most bytes the notice takes, whatever its three numbers.
const harnessRgUnsearchedByteCount = 256

// A whole number of the largest binary unit a byte count divides by, as --ur-max-read takes one.
func rgByteCountText(byteCount int64) string {
	units := []string{"B", "KiB", "MiB", "GiB"}
	unit := 0
	for unit+1 < len(units) && 0 < byteCount && byteCount%1024 == 0 {
		byteCount /= 1024
		unit += 1
	}
	return rgCountText(int(byteCount)) + " " + units[unit]
}

// A count with a comma between its thousands.
func rgCountText(count int) string {
	digits := strconv.Itoa(count)
	for index := len(digits) - 3; 0 < index; index -= 3 {
		digits = digits[:index] + "," + digits[index:]
	}
	return digits
}

// How long ago, in the largest whole unit, as a person says it.
func rgAgoText(age time.Duration) string {
	for _, unit := range []struct {
		name   string
		length time.Duration
	}{{name: "day", length: 24 * time.Hour}, {name: "hour", length: time.Hour}, {name: "minute", length: time.Minute}} {
		if unit.length <= age {
			count := int(age / unit.length)
			if count == 1 {
				return "1 " + unit.name + " ago"
			}
			return rgCountText(count) + " " + unit.name + "s ago"
		}
	}
	return "less than a minute ago"
}

// Coverage and withheld counts are trusted notices outside any writer's text.
func (self *harnessRgOutput) refNotices(plan rgWalkPlan) {
	withheld := 0
	for _, root := range plan.roots {
		if dir, ok := root.(*rgEvsDirectory); ok {
			withheld += dir.ref.withheld
			if dir.ref.offline {
				self.say(false, "[sidecar] searched "+dir.ref.shown+" "+dir.ref.coverage+": this device can't reach its store.\n")
			} else if dir.ref.coverage != "" {
				self.say(false, "[sidecar] "+dir.ref.shown+" "+dir.ref.coverage+"\n")
			}
		}
	}
	if withheld > 0 {
		self.say(false, fmt.Sprintf("[sidecar] %d files from untrusted writers matched and are withheld; --ur-untrusted=include shows them, after tainting this run.\n", withheld))
	}
}

// Resolve all operands together and pin each distinct ref before walking.
// Both command syntaxes must use the same authority and read boundary.
func (self *harnessRgTool) bindRoots(ctx context.Context, plan *rgWalkPlan, access *RgAccess, options rgWalkOptions, args *rgArgs, query *SearchQuery, output *harnessRgOutput) (*harnessWorkspace, error) {
	roots := map[string]int{}
	var workspace *harnessWorkspace
	paths, err := access.expand(args.Paths)
	if err != nil {
		return nil, err
	}
	for _, raw := range paths {
		if !isEvsPlaceText(raw) {
			if self.access != nil {
				return nil, errHarnessDesignNotAllowed
			}
			operand := rgWalkWorkspaceOperand(raw)
			if operand.err != nil {
				return nil, operand.err
			}
			if workspace == nil {
				workspace, err = harnessCallWorkspace(ctx)
				if err != nil {
					return nil, err
				}
				held := workspace
				root, err := rgSparseRoot(ctx, self.sparseHost(ctx, held), self.search.sparse, func() (*SearchQuery, error) { return query, nil },
					func(ctx context.Context) (rgWalkDirectory, error) {
						return rgWalkWorkspaceRoot(ctx, held, options, self.search.walk, true)
					})
				if err != nil {
					return nil, err
				}
				roots[""] = len(plan.roots)
				plan.roots = append(plan.roots, root)
			}
			operand.source = roots[""]
			plan.operands = append(plan.operands, operand)
			continue
		}
		ref, operand, err := access.operand(raw)
		if err != nil {
			return nil, err
		}
		source, ok := roots[operand.displayRoot]
		if !ok {
			source = len(plan.roots)
			roots[operand.displayRoot] = source
			plan.roots = append(plan.roots, &rgEvsDirectory{ref: ref, dir: "."})
		}
		operand.source = source
		plan.operands = append(plan.operands, operand)
	}
	if len(plan.roots) == 0 {
		return nil, errors.New("rg needs a path of /evs")
	}
	if args.IncludeUntrusted {
		if access.Taint == nil {
			return nil, errHarnessDesignNotAllowed
		}
		if err := access.Taint(ctx); err != nil {
			return nil, err
		}
		output.fence = access.Fence
		output.remaining -= len(harnessUntrustedFence("evs", "")) + 1
		if output.remaining <= 0 {
			return nil, errHarnessDesignTooLarge
		}
	}
	for _, root := range plan.roots {
		if directory, ok := root.(*rgEvsDirectory); ok {
			if err := directory.ref.open(ctx, args, query); err != nil {
				return nil, err
			}
		}
	}
	return workspace, nil
}
