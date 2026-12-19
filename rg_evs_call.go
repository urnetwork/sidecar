//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// One entry point for a terminal, an attached harness and the native tool.
// Authority, taint and marks come from the selected caller at invocation.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Arguments are argv, including -- and repeated flags, never shell code.
type RgArgs struct {
	Args []string `json:"args"`
}

// The output includes any omission notices and the command's trusted status.
type RgResult struct {
	Text      string `json:"text"`
	ExitCode  int    `json:"exit_code"`
	Stop      string `json:"stop,omitempty"`
	Untrusted bool   `json:"untrusted,omitempty"`
}

// A caller outside the local harness may supply only ur:// paths.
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
	tool := &harnessRgTool{settings: DefaultHarnessSettings(), search: defaultHarnessRgSettings(), access: self}
	return tool.searchArgs(ctx, in)
}

// Preserve the engine's exit status, trust and output for every caller.
func (self *harnessRgTool) searchArgs(ctx context.Context, in *RgArgs) (*RgResult, error) {
	input, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	result, err := self.Execute(ctx, "", input, nil)
	if err != nil {
		return nil, err
	}
	out := &RgResult{}
	if err := json.Unmarshal(result.Details, out); err != nil {
		return nil, err
	}
	out.Text = strings.TrimSuffix(result.Text, harnessRgStatusText(out.ExitCode))
	out.Untrusted = result.Trust == HarnessToolUntrusted
	return out, nil
}

// Reuse the read tool's target classification and current policy.
func rgNetworkAccess(ctx context.Context, network harnessDesignNetwork, clock Clock) (*RgAccess, error) {
	matcher, err := network.SecretMatcher()
	if err != nil {
		return nil, err
	}
	access := &RgAccess{Now: clock.Now(), Secret: matcher}
	kinds := map[Id]protocol.RepoKind{}
	for _, id := range network.RepoIds() {
		kind := network.RepoKind(id)
		if (kind == protocol.RepoKind_REPO_KIND_GENERAL || kind == protocol.RepoKind_REPO_KIND_VAULT) && harnessDesignAllow(network, clock.Now(), harnessDesignRepoAccess(id, protocol.AclAction_ACL_ACTION_READ)) == nil {
			kinds[id] = kind
		}
	}
	for id, remote := range network.EvsRepoRemotes(kinds) {
		if _, ok := kinds[id]; !ok {
			continue
		}
		reader, err := harnessEvsRepoOf(network, id)
		if err != nil {
			continue
		}
		access.Repos = append(access.Repos, &RgRepo{Remote: remote, Private: kinds[id] == protocol.RepoKind_REPO_KIND_VAULT, Reader: reader, Allow: func(ref, name string) bool {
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
		access.Taint = func(ctx context.Context) error { return call.Run().Taint(ctx, RunTaintUntrustedData) }
		access.Mark = call.Run().Mark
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
	budget, err := rgEvsReadBudget(args)
	if err != nil {
		return nil, err
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, err
	}
	query, err := rgIndexQuery(normalizer, compiled)
	if err != nil {
		return nil, err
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
	tool := *self
	tool.search.readByteCount = budget
	out, err := tool.walk(ctx, plan, workspace, options, args, compiled, output)
	if err != nil {
		return nil, err
	}
	if err := plan.usable(ctx); err != nil {
		return nil, err
	}
	if access.Secret != nil && access.Secret([]byte(out.Text)) {
		return nil, errHarnessDesignSecret
	}
	return out, nil
}

// Coverage and withheld counts are trusted notices outside any writer's text.
func (self *harnessRgOutput) refNotices(plan rgWalkPlan) {
	withheld := 0
	for _, root := range plan.roots {
		if dir, ok := root.(*rgEvsDirectory); ok {
			withheld += dir.ref.withheld
			if dir.ref.coverage != "" {
				self.diagnostic(false, "[sidecar] ", dir.ref.repo.Remote.Url, " ", dir.ref.coverage, "\n")
			}
		}
	}
	if withheld > 0 {
		self.diagnostic(false, fmt.Sprintf("[sidecar] %d files from untrusted writers matched and are withheld. --ur-untrusted=include shows them after tainting this run.\n", withheld))
	}
}

// Resolve all operands together and pin each distinct ref before walking.
// Both command syntaxes must use the same authority and read boundary.
func (self *harnessRgTool) bindRoots(ctx context.Context, plan *rgWalkPlan, access *RgAccess, options rgWalkOptions, args *rgArgs, query *SearchQuery, output *harnessRgOutput) (*harnessWorkspace, error) {
	var err error
	roots := map[string]int{}
	var workspace *harnessWorkspace
	for _, raw := range args.Paths {
		if !strings.HasPrefix(raw, "ur://") {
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
				root, err := rgWalkWorkspaceRoot(ctx, workspace, options, self.search.walk, true)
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
		return nil, errors.New("rg needs a ur:// path")
	}
	if args.IncludeUntrusted {
		if access.Taint == nil {
			return nil, errHarnessDesignNotAllowed
		}
		if err := access.Taint(ctx); err != nil {
			return nil, err
		}
		output.fence = access.Fence
		output.remaining -= len(HarnessUntrustedText("evs", "")) + 1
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
