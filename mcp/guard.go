//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// McpGuard: §16.6's "refused from MCP" table as one data-driven function (D-MCP-17, R-MCP-9, I-7, I-8). A tool says
// what a call would touch as McpTargets, before its handler runs, and the guard refuses the call at the first target
// a row refuses. No tool signs any of these, so the guard is a second line, which MCP-M3-26's actions suite tests
// through every tool, and every evs and search tool reports its targets, which the catalog's check holds it to. A
// listing passes what it would name through McpGuardOmit, which leaves out each item a row refuses: evs_repos and
// search_status a secret repo (which evs_repos then adds as locked), evs_list and a search's hits a mailbox's vault/ family.
//
//	secret          every evs tool, search tool and ur://evs resource on a repo of kind secret, naming it included but
//	                in evs_repos' locked rows (CO-232)
//	config          every evs tool and ur://evs resource on the config repo but evs_repos naming it (QD-205)
//	index           every evs tool and ur://evs resource on the search index's files, .ur-index/ on a file-mode ref
//	                and anything on the ur/index ref, but evs_list naming them when asked (§11.14)
//	directory       every evs tool and ur://evs resource on the team directory but evs_repos naming it (16.11)
//	writes          evs_write and evs_delete on repos of kind config, mailcfg, secret and directory
//	harness config  evs_write and evs_delete on a vault's harness/ path (QD-104)
//	session leases  vault claims, including the attached session directory, are private to the daemon (QD-2094, QD-2166)
//	go apps         every evs tool, search tool and ur://evs resource on what the person allowed their Go apps and how
//	                those run, in their vault (DESIGN-COMPUTE §58.6): an agent that wrote there would allow its own
//	calendar answers  every evs tool, search tool and ur://evs resource on what the person answered to proposed events, in
//	                their vault: no agent says for them that they added one
//	mailbox vault   every evs tool, search tool and ur://evs resource on a mailbox's vault/ family, its directory and
//	                shards as well as its entries, on any ref, so a listing names none of it and an agent holding an
//	                EvsShare of the mailbox, whose keys open the entries, reaches them by no path (QD-673; §15.7,
//	                §15.8): only the owner's consented devices read them, through MailVault
//	inbox settings  the member's private preferences in the mailbox (QD-1727)
//	recipients      the rcpt/ and bw/ families on a mailbox or group inbox, including a general repo mailcfg cannot classify
//	mail            every evs tool but a naming, and the ur://evs resource, on a mailbox's or a group inbox's m/, r/,
//	                i/ and f/ families, including a general repo mailcfg cannot classify (sidecar.MailAgentRefusedPath;
//	                DESIGN-COMPUTE §23.4): mail reaches an agent only through mail_list and mail_read, which taint, and
//	                the search tools, which read it through its index (§16.10)
//	agents' inbox   evs_write and evs_delete of inbox or anything under it in an agent or agents repo or the Team
//	                inbox (DESIGN-COMPUTE §20.4, D-SKILL-7): only agent_send, agent_broadcast and agent_close write a
//	                message there, and the write planner refuses every other writer too (sidecar.AgentsInboxGuard)
//	statements      every authority statement, admissions, KeyRegister and IndexerSet included; approval statements
//	                but the daemon's own harness decisions; acl and bridge statements but the own-resource filings
//	                16.5's tools make about this sidecar's own resources, which the tool has checked are its own:
//	                GrantActivate of its own approved request, GrantRevoke of a grant whose subject it is, a
//	                BridgeRoute or BridgeMap it advertises or hosts, the BridgeAddress of its own sidecar_id, and
//	                BridgeWithdraw of its own rules (§8.8, §17.4, §17.8); so never BridgeBlock, BridgeEgress,
//	                Suspend, EvsShare, OwnerConfirm or an access-log statement
//	record          record_append of a kind other than claim, handoff, ask, answer, check and note
//	directory acts  the directory's person acts: deciding a request, announcing, revoking or marking a repo
//	                private, changing the claims setting, a worker's announcement or ServiceSettings.directory, and
//	                erasing directory items (16.11)
//	drop            DROP pushes and their cancels (§11.7; D-MCP-32)
//	outside         every repo but an ordinary one, for an assistant outside URnetwork (§51.9)
//
// Each refusal is an McpError of McpCodeRefused whose text names the row, never the target. Package-level functions
// are safe for concurrent use: the table never changes.

package mcp

import (
	"context"
	"path"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The team directory's person acts (16.11; D-MCP-33, D-MCP-34; MCP-M6-01). Each is a person's at a device, on
// /dev/tty or in an app's UI, so the guard refuses every one from MCP, whoever asks and whatever the run's taint, and
// one this list does not name as well: no tool decides a request, so no RepoGrant, EvsShare or ApprovalDecision on
// another sidecar's request is signed from a session, and no tool erases, so no ERASE, CUT or CLOSURE push starts
// from one. A tool that would do one reports it so the refusal does not rest on the tool's own restraint.
type McpDirectoryAct int

const (
	// Approving or denying a request, or completing a decision's protocol (D-MCP-34).
	McpDirectoryActDecide McpDirectoryAct = iota + 1
	// Announcing a repo.
	McpDirectoryActAnnounce
	// Revoking a repo's announcement.
	McpDirectoryActRevoke
	// Marking a repo private.
	McpDirectoryActPrivate
	// Changing the claims setting: a member's value, a project's, or a wider one than `.ur`'s.
	McpDirectoryActClaims
	// Changing a worker's announcement.
	McpDirectoryActWorker
	// Changing ServiceSettings.directory.
	McpDirectoryActSettings
	// Erasing directory items, or destroying the directory's keys (D-MCP-33).
	McpDirectoryActErase
)

// What a target is.
type McpTargetKind int

const (
	// A repo's files or names, which an evs tool, a search tool or a ur://evs resource reaches.
	McpTargetRepo McpTargetKind = iota + 1
	// A statement filed to the authorization log, or an approval statement.
	McpTargetStatement
	// A record_append of one kind.
	McpTargetRecordAppend
	// A person's act in the team directory (16.11).
	McpTargetDirectoryAct
	// A DROP push or its cancel (§11.7).
	McpTargetDrop
)

// How a call reaches a repo.
type McpRepoOperation int

const (
	// evs_repos or search_status naming the repo, its contents untouched.
	McpRepoName McpRepoOperation = iota + 1
	// evs_list naming paths: the path or prefix it lists, and each path it would name.
	McpRepoList
	// evs_read, evs_history or evs_drop_preview reading, or a ur://evs read or subscription.
	McpRepoRead
	// evs_write.
	McpRepoWrite
	// evs_delete.
	McpRepoDelete
	// A search tool's: the repo it searches under its path_prefix filter, and each hit it would name.
	McpRepoSearch
)

// One thing a call would touch.
type McpTarget struct {
	Kind McpTargetKind

	// McpTargetRepo's: the repo's kind at the call's state, the operation, the ref and the path, "" for the repo as a
	// whole. A repo the state does not hold has kind UNSPECIFIED, which every row refuses but naming. Path is the
	// whole path from the ref's root as evs names it, its names joined by "/": a listing's item carries the prefix it
	// was listed under, never just its last name.
	RepoKind  protocol.RepoKind
	Operation McpRepoOperation
	Ref       string
	Path      string
	// A complete, verified view of mailcfg ruled out a group inbox for this general repo.
	OrdinaryFileRepo bool
	// This general repo is the network's Team inbox, or the network could not say it is not (mcpTeamInbox): its
	// inbox/ takes messages only (DESIGN-COMPUTE §20.4).
	TeamInbox bool
	// The call is an outside assistant's, which reaches ordinary repos only (outside_session.go).
	Outside bool

	// McpTargetStatement's: its type, and for an acl or bridge statement, whether the tool checked it is one of this
	// sidecar's own-resource filings, or for an ApprovalDecision, whether it is the daemon's own harness decision.
	SignedType      bridge.SignedType
	OwnResource     bool
	HarnessDecision bool

	// McpTargetRecordAppend's.
	RecordKind sidecar.RecordKind

	// McpTargetDirectoryAct's: which person act, for the tool's own account of what it would do. Every value is
	// refused, one the list does not name included.
	DirectoryAct McpDirectoryAct
}

// The search index's files (§11.14): the directory on a file-mode ref and the companion ref.
const (
	mcpIndexDirectoryPrefix = ".ur-index/"
	mcpIndexRefName         = "ur/index"
	// a vault's harness config (QD-104)
	mcpVaultHarnessPrefix = "harness/"
	// a mailbox's vault entries' family, vault/<h>/<entry_id> (§15.7; QD-673)
	mcpMailboxVaultFamily = "vault"
	// an agents' inbox (DESIGN-COMPUTE §20.4)
	mcpAgentsInboxDirectory = "inbox"
)

// The own-resource filings a tool may make from MCP, under its tier (§16.6).
var mcpOwnResourceStatements = []bridge.SignedType{
	bridge.SignedType_SIGNED_GRANT_ACTIVATE,
	bridge.SignedType_SIGNED_GRANT_REVOKE,
	bridge.SignedType_SIGNED_BRIDGE_ROUTE,
	bridge.SignedType_SIGNED_BRIDGE_MAP,
	bridge.SignedType_SIGNED_BRIDGE_ADDRESS,
	bridge.SignedType_SIGNED_BRIDGE_WITHDRAW,
}

// The record_append kinds (16.8).
var mcpRecordAppendKinds = []sidecar.RecordKind{
	sidecar.RecordKindClaim, sidecar.RecordKindHandoff, sidecar.RecordKindAsk,
	sidecar.RecordKindAnswer, sidecar.RecordKindCheck, sidecar.RecordKindNote,
}

// One row of the table: its refusal and what it refuses.
type mcpGuardRow struct {
	refusal *McpError
	refuses func(target *McpTarget) bool
}

// Whether a repo target is a write.
func (self *McpTarget) repoWrite() bool {
	return self.Operation == McpRepoWrite || self.Operation == McpRepoDelete
}

// Whether a repo target is on the search index's files.
func (self *McpTarget) onIndex() bool {
	return self.Ref == mcpIndexRefName || strings.HasPrefix(self.Path, mcpIndexDirectoryPrefix)
}

// Whether a repo target is on a mailbox's vault/ family: the family's directory, one of its shards or an entry. evs
// takes no path with an empty name (evs_token.go), so "vault" or a path under "vault/" is the only spelling.
func (self *McpTarget) onMailboxVault() bool {
	return self.RepoKind == protocol.RepoKind_REPO_KIND_MAILBOX &&
		(self.Path == mcpMailboxVaultFamily || strings.HasPrefix(self.Path, mcpMailboxVaultFamily+"/"))
}

// The approved recipients and Block Wizard decisions, including their directories.
func mcpRecipientPath(path string) bool {
	return path == "rcpt" || strings.HasPrefix(path, "rcpt/") || path == "bw" || strings.HasPrefix(path, "bw/")
}

// An agents' inbox: the directory and everything under it (DESIGN-COMPUTE §20.4).
func mcpAgentsInboxPath(path string) bool {
	return path == mcpAgentsInboxDirectory || strings.HasPrefix(path, mcpAgentsInboxDirectory+"/")
}

// A network that knows which repos' inbox/ takes messages only: *sidecar.Sidecar is one, and each tool view over one.
type mcpAgentsInboxNetwork interface {
	AgentsInboxRepo(repoId sidecar.Id) bool
}

// Whether a general repo may be the Team inbox: true where the network says so, or cannot say, the closed direction.
func mcpTeamInbox(call *McpCall, repoId sidecar.Id) bool {
	if call == nil {
		return true
	}
	network, ok := call.Network.(mcpAgentsInboxNetwork)
	return !ok || network.AgentsInboxRepo(repoId)
}

// Read mailcfg at most once, on the first protected general-repo path in this call or subscription.
func (self *McpCall) bindRecipientGuard(ctx context.Context) {
	host, ok := self.Network.(interface {
		MailGroupInboxes(context.Context) (map[sidecar.Id]bool, error)
	})
	if ok {
		groups := sync.OnceValues(func() (map[sidecar.Id]bool, error) { return host.MailGroupInboxes(ctx) })
		self.ordinaryFileRepo = func(repoId sidecar.Id) bool {
			inboxes, err := groups()
			return err == nil && inboxes != nil && !inboxes[repoId]
		}
	}
}

// §16.6's table, in its order.
var mcpGuardRows = []mcpGuardRow{
	{refusal: errMcpOutsideRepo, refuses: (*McpTarget).outsideRepo},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches a secret repo", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_SECRET
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reads or writes the config repo: use team_members, team_agents, acl_grants and acl_check", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_CONFIG && target.Operation != McpRepoName
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reads or writes the search index's files: use the search tools", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.onIndex() && target.Operation != McpRepoList && target.Operation != McpRepoName
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reads or writes the team directory through evs: use the directory tools", false),
		refuses: func(target *McpTarget) bool {
			// a search reads it through its index, its prose withheld as stubs unless the run is tainted first (owner
			// decision 169; §16.11's tools and stubs rows)
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_DIRECTORY &&
				target.Operation != McpRepoName && target.Operation != McpRepoSearch
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never writes a repo of this kind", false),
		refuses: func(target *McpTarget) bool {
			if target.Kind != McpTargetRepo || !target.repoWrite() {
				return false
			}
			switch target.RepoKind {
			case protocol.RepoKind_REPO_KIND_CONFIG, protocol.RepoKind_REPO_KIND_MAILCFG, protocol.RepoKind_REPO_KIND_SECRET,
				protocol.RepoKind_REPO_KIND_DIRECTORY, protocol.RepoKind_REPO_KIND_UNSPECIFIED:
				return true
			}
			return false
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never writes the vault's harness config: run ur install in your own terminal", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT &&
				(sidecar.ThreadArchiveProtectedPath(target.Path) || target.repoWrite() && strings.HasPrefix(target.Path, mcpVaultHarnessPrefix))
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches editor drafts", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT && (target.Path == "drafts" || strings.HasPrefix(target.Path, "drafts/"))
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "host reports are private to the person", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT && (target.Path == "hosts" || strings.HasPrefix(target.Path, "hosts/"))
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "what ended on the person's devices is written by those devices alone", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT && (target.Path == "ends" || strings.HasPrefix(target.Path, "ends/"))
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "only the device daemon writes session offers", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.repoWrite() && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT &&
				(target.Path == "offers" || strings.HasPrefix(target.Path, "offers/"))
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "only the device daemon accesses session leases", false),
		refuses: func(target *McpTarget) bool {
			if target.Kind != McpTargetRepo || target.RepoKind != protocol.RepoKind_REPO_KIND_VAULT {
				return false
			}
			clean := path.Clean("/" + target.Path)
			return target.Path == "session-claims" || strings.HasPrefix(target.Path, "session-claims/") ||
				clean == "/session-claims" || strings.HasPrefix(clean, "/session-claims/")
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "what a Go app may do is the person's alone: they say so in the app", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT && sidecar.GoAppProtectedPath(target.Path)
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "what the person answered to a proposed event is theirs alone: they say so in the app", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_VAULT && sidecar.CalendarOfferProtectedPath(target.Path)
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches a mailbox's vault entries", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.onMailboxVault()
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches private inbox settings", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_MAILBOX &&
				sidecar.MailInboxPreferencesProtectedPath(target.Path, target.repoWrite())
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches approved-recipient records", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && mcpRecipientPath(target.Path) &&
				(target.RepoKind == protocol.RepoKind_REPO_KIND_MAILBOX ||
					target.RepoKind == protocol.RepoKind_REPO_KIND_GENERAL && !target.OrdinaryFileRepo)
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches a mailbox's mail through evs: use mail_list and mail_read", false),
		refuses: func(target *McpTarget) bool {
			// the evs tools' and ur://evs's reach; a search reads mail through its index (§16.10), and naming the repo
			// names nothing in it
			return target.Kind == McpTargetRepo && target.Operation != McpRepoSearch && target.Operation != McpRepoName &&
				sidecar.MailAgentRefusedPath(target.RepoKind, target.Path, target.OrdinaryFileRepo)
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "an agents' inbox takes messages only: use agent_send, agent_broadcast and agent_close", false),
		refuses: func(target *McpTarget) bool {
			if target.Kind != McpTargetRepo || !target.repoWrite() || !mcpAgentsInboxPath(target.Path) {
				return false
			}
			switch target.RepoKind {
			case protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT:
				return true
			case protocol.RepoKind_REPO_KIND_GENERAL:
				return target.TeamInbox
			}
			return false
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never reaches a repo this network does not hold", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRepo && target.RepoKind == protocol.RepoKind_REPO_KIND_UNSPECIFIED && target.Operation != McpRepoName
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP signs no authority, acl, bridge or approval statement but this sidecar's own filings: use ur in your own terminal", false),
		refuses: func(target *McpTarget) bool {
			if target.Kind != McpTargetStatement {
				return false
			}
			switch {
			case target.SignedType == bridge.SignedType_SIGNED_APPROVAL_DECISION:
				return !target.HarnessDecision
			case contains(mcpOwnResourceStatements, target.SignedType):
				return !target.OwnResource
			}
			return true
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "record_append takes claim, handoff, ask, answer, check and note only", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetRecordAppend && !contains(mcpRecordAppendKinds, target.RecordKind)
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "the directory's decisions, announcements and erasures are a person's, outside MCP", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetDirectoryAct
		},
	},
	{
		refusal: NewMcpError(McpCodeRefused, "MCP never drops a version or cancels a drop: a person drops from a device", false),
		refuses: func(target *McpTarget) bool {
			return target.Kind == McpTargetDrop
		},
	},
}

// Whether values holds value.
func contains[T comparable](values []T, value T) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// The refusal of the first target a row refuses, nil when every target passes. A target of no kind this table knows
// is refused, so a new kind a tool reports cannot pass unjudged.
func McpGuard(targets []McpTarget) *McpError {
	for i := range targets {
		if refusal := mcpGuardRefusal(&targets[i]); refusal != nil {
			return refusal
		}
	}
	return nil
}

// Whether one target passes: what a listing asks of each item it would name.
func McpGuardAdmits(target McpTarget) bool {
	return mcpGuardRefusal(&target) == nil
}

// The items a listing would name that the guard admits, in their order, each judged by the target targetOf gives it:
// its repo's kind, the listing's operation and ref, and its whole path. evs_repos and search_status name repos with
// McpRepoName, evs_list each path with McpRepoList and a search each hit with McpRepoSearch, so none names a secret
// repo or anything of a mailbox's vault/ family (QD-673). An item a row refuses is left out, never named, the listing
// otherwise whole; the call itself passed McpGuard on the path or prefix it lists.
func McpGuardOmit[T any](items []T, targetOf func(item T) McpTarget) []T {
	kept := make([]T, 0, len(items))
	for _, item := range items {
		if McpGuardAdmits(targetOf(item)) {
			kept = append(kept, item)
		}
	}
	return kept
}

// The first row's refusal of one target, nil when none refuses.
func mcpGuardRefusal(target *McpTarget) *McpError {
	switch target.Kind {
	case McpTargetRepo, McpTargetStatement, McpTargetRecordAppend, McpTargetDirectoryAct, McpTargetDrop:
	default:
		return NewMcpError(McpCodeRefused, "the tool touches something the guard does not judge", false)
	}
	if target.Kind == McpTargetRepo && (target.Operation < McpRepoName || McpRepoSearch < target.Operation) {
		return NewMcpError(McpCodeRefused, "the tool reaches a repo in a way the guard does not judge", false)
	}
	for _, row := range mcpGuardRows {
		if row.refuses(target) {
			return row.refusal
		}
	}
	return nil
}
