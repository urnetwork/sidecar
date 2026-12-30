//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// External harnesses search the caller's readable refs. Each match passes
// the same repo and path checks as a direct read.
package mcp

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Enumerate authorized remotes before resolving the requested directory.
func addFileFind(catalog *McpCatalog) {
	AddTool(catalog, &McpToolSpec[sidecar.FileFindArgs]{
		Name: "evs_find", Tier: McpTierRead, Description: "Find files by pattern or descriptive query. Use a ur:// path to narrow the search.",
		Targets: func(*McpCall, *sidecar.FileFindArgs) ([]McpTarget, error) { return nil, nil },
		Access:  func(*McpCall, *sidecar.FileFindArgs) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *sidecar.FileFindArgs, result *McpResult) (*sidecar.FileFindResult, error) {
		network, ok := call.Network.(McpEvsNetwork)
		if !ok {
			return nil, errMcpEvsUnavailable
		}
		result.SetSource("evs:find")
		include := in.Untrusted == "include"
		if include {
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
		} else {
			result.Member()
		}
		allowed := func(id sidecar.Id, name string) bool {
			operation := McpRepoRead
			if name == "" {
				operation = McpRepoName
			}
			if !McpGuardAdmits(mcpEvsTarget(call, id, operation, name)) {
				return false
			}
			if name != "" {
				// the grant is of the whole repo, so it is asked once a reading and not once a name
				return true
			}
			check, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, mcpEvsAccess(id, protocol.AclAction_ACL_ACTION_READ)[0].Resource, mcpCallNow(call))
			return installed && check.Allowed
		}
		kinds := map[sidecar.Id]protocol.RepoKind{}
		for _, id := range network.RepoIds() {
			if network.RepoKind(id) == protocol.RepoKind_REPO_KIND_GENERAL && allowed(id, "") {
				kinds[id] = protocol.RepoKind_REPO_KIND_GENERAL
			}
		}
		repos := []*sidecar.FileFindRepo{}
		for id, remote := range network.EvsRepoRemotes(kinds) {
			reader, ok := network.EvsRepo(id).(interface {
				FileNames(context.Context, []byte, bool) (*sidecar.FileNames, error)
			})
			if !ok || kinds[id] != protocol.RepoKind_REPO_KIND_GENERAL {
				continue
			}
			repos = append(repos, &sidecar.FileFindRepo{Remote: remote, IdUrl: sidecar.EvsRepoIdUrl(network.Identity(), id), Names: reader.FileNames, Allow: func(name string) bool { return allowed(id, name) }})
		}
		find := sidecar.FindRepoFiles
		if holder, ok := call.Network.(interface {
			FindRepoFiles(context.Context, sidecar.FileFindArgs, []*sidecar.FileFindRepo, time.Time, bool) (*sidecar.FileFindResult, error)
		}); ok {
			find = holder.FindRepoFiles
		}
		in.Mail = sidecar.FileFindMailNone
		if mcpMailSwitchCheck(ctx, call) == nil {
			in.Mail = sidecar.FileFindMailRun
		}
		out, err := find(ctx, *in, repos, mcpCallNow(call), include)
		if err != nil {
			return nil, err
		}
		if out.Private {
			if err := call.Mark(ctx, "private"); err != nil {
				return nil, err
			}
		}
		if runs, err := call.Network.Runs(); err == nil {
			// a session that joined no run has no coverage to count it in
			_ = runs.CountFind(ctx, call.RunId, out)
		}
		if include {
			for _, file := range out.Files {
				file.Path = result.Fence(file.Path)
				if file.Why != "" {
					file.Why = result.Fence(file.Why)
				}
				if file.Mail != nil {
					mail := *file.Mail
					mail.From, mail.Words = result.Fence(mail.From), result.Fence(mail.Words)
					file.Mail = &mail
				}
			}
		}
		return out, nil
	})
}
