//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.5's evs tools (R-MCP-5, R-MCP-9, D-MCP-8, D-MCP-13, D-MCP-17, D-MCP-18, D-MCP-32, I-7, I-9, FS-30; MCP-M3-13,
// MCP-M10-01): evs_repos, evs_list, evs_history, evs_read and evs_drop_preview at R, evs_write and evs_delete at W,
// outward for a shared repo's agent-config files. ur://evs/{repo}/{+path} is resources_evs.go's.
//
//	guard      every call names what it reaches to McpGuard (§16.6's refused table, guard.go): never a secret repo,
//	           the config's contents, the team directory, the search index's files, approved-recipient records,
//	           a mailbox's vault/ family or a vault's harness/ config. A listing omits refused items and names the
//	           index's files only when asked (include_index)
//	allow      §8's local allow of read, or write, on the repo for this sidecar
//	reads      over EvsRepo, the read's purpose and run in its context, so an owner-bound repo's reader that is not
//	           its writer deposits its receipt and awaits evs's 200 before anything decrypts (EVS1-M3-01's gate,
//	           D-MCP-18); a first read that cannot deposit is refused, the gate's own refusal. A read takes a file
//	           only up to ResourceByteCount, never the whole file: one past it is refused by its sealed size before
//	           any of it is read, naming ur evs for the person's own terminal (owner decision 815)
//	trust      by the version's push's sealed provenance, which the read asks EvsRepo for (EvsReadArgs.Provenance,
//	           EvsFileInfo.Provenance; QD-042, QD-851; plan-MCP-format1-tainted-files): untrusted where a tainted run
//	           wrote it, a signed import brought it in, its agent's subkey signature was refused, or the read gives
//	           no provenance (evs serves no record of the push, or the push sealed none, one from before the field),
//	           and reading it taints the run before its bytes return, fenced (D-MCP-16); else own where this sidecar
//	           signed it, its words from an untainted run; else member, another sidecar's untainted version, which
//	           taints nothing. A push bound to no run, a person's own git push among them, carries no bit and reads
//	           by its signer (§16.17's residual)
//	writes     a push on either ref mode, this sidecar as committer (owner decision 81), sealing the call's run's
//	           tainted bit as the call read it (McpCall.Tainted) in the push's provenance, so the version reads back
//	           untrusted in any run where a tainted run wrote it; the session's agent rides as the commit's label,
//	           and its agent_id in the network (McpSession.AgentId) is sealed beside the bit, where the host signs
//	           provenance under that agent's subkey (owner decision 470; QD-981), an outward write's effect and action
//	           carrying the same id; a session with no agent seals none. A file-mode ref by path CAS on base_version,
//	           a conflict answering FAILED_PRECONDITION; a git-mode ref through the local tier's WriteAtTip, which rebuilds on a
//	           newer tip while the path is unchanged, at most EvsSettings' WriteAtTipTryCount tips (owner decision
//	           141), the tool calling it once and its tries running out answering a retryable failure; a daemon with
//	           no local tier answers EVS_GIT_REF. A call that names base_push_id beside base_version, the push_id that
//	           evs_read or evs_history gave with it, is held to that push's version alone, on either ref mode and in an
//	           outward write's effect: after an import the store may hold another device's version of the same number,
//	           which a call that names none is taken to have read
//	format 2   (MCP-M10-01) evs_write's versioning is on or off, the path's own when omitted, a new path's from its
//	           rules (EvsWriteOptions, which each plan follows on its own read of the path), never retried by
//	           rebasing; off is refused FAILED_PRECONDITION in a locked repo and on a
//	           git-mode ref (§11.7's refused row), and an outward write that names one carries it as field 37 at
//	           version 2. evs_list, evs_history and evs_read name each version's setting, on, off or index, and a
//	           replaced versionless version reads collected. After a site loss a version the history came back
//	           without its content reads lost, or provisional while the history still returns, and a read of either
//	           is refused FAILED_PRECONDITION, a provisional one's retryable. evs_history and evs_read mark a version
//	           a checked DROP lists drop_pending, with not_before, or dropped, with the drop's id and signer; a
//	           dropped version's read answers EVS_DROPPED, FAILED_PRECONDITION, its data naming the drop, and a
//	           pending one reads with a warning. evs_drop_preview runs §11.13's dry run for a sidecar §8 lets administer the repo, within
//	           evs_drop_previews_per_day, which evs counts, and never drops: no MCP path signs a DROP or its cancel
//	           (D-MCP-32; the guard's DROP row)
//	outward    a write or delete of Ingest.AgentConfigPaths in a shared repo goes through §5.4's gate with the evs
//	           effect (EvsWriteEffect, EVS1-M3-01), which pushes only while its Lookup finds nothing and looks again
//	           after a refusal, so a crash after the effect takes no second push; pending answers approval_pending
//	secrets    a shared repo's write whose content Redactor.Scan matches is refused (R-MCP-5); owner-bound vault
//	           writes keep their bytes, as the vault's own redaction is the record's
//	community  on Community (owner decision 816; §16.5's store and offline rows; D-MCP-36, D-MCP-37) the tools work
//	           against the network's current store as this device sees it: evs_repos names it in a read-only store
//	           {mode, holder, holder_id, holder_provider, holder_this, reachable, queued, full, grace} from the Sidecar's
//	           storage status, and no tool acts on storage. Reads never wait for an absent holder
//	           (EvsReadArgs.NoWait): a version this device's cache holds reads with offline {holder, since} in the
//	           envelope, from the read's own EvsFileInfo.Offline, and one it lacks answers UNAVAILABLE, retryable,
//	           EVS_HOLDER_OFFLINE naming the holder in its data, at once. evs_read of a path's newest version shows
//	           this device's queued change of it (ReadQueued) with state queued and its queue_id, version 0, its
//	           content untrusted while queued, with the limited-use mark preserved. evs_write and evs_delete
//	           write through EvsRepo.Write, which queues while the holder is away or behind a change already waiting,
//	           answering status queued with queue_id and the queue's count and no version; base_queue_id, beside a
//	           base_version of 0, writes behind a queued change of the path, and a base_version of a path with a change
//	           waiting is the conflict FAILED_PRECONDITION answers. A change waits as long as what holds it up can pass,
//	           which evs_repos' store says with waiting_for where the holder answers. One that ends unsaved, refused for
//	           good or in conflict, no longer waits: its content is kept for the person (owner decision 1458), the
//	           store's unsaved counts it, a write on it says so, and it raises evs_conflict, which the daemon's events
//	           carry and ur://evs's subscriptions of the path hear (resources_evs.go). An outward write
//	           names a version the holder has, never a queued change: its effect is refused EVS_HOLDER_OFFLINE before
//	           its Reserve while the holder is away (§16.6's step 3), and one whose push the queue took after its
//	           Reserve answers queued, the use uncertain until delivered (EvsWriteEffect). The installed catalog
//	           retains the legacy content-length approximation. See mcpEvsReadResponses for the compatible form.
//
// marks      a version whose push carries DESIGN-COMPUTE §25.10's limited_use bit (EvsPushProvenance.MarksLimitedUse)
//            is read only into a session whose harness process holds a run handle at the gateway, its run marked
//            first, write-ahead (McpResult.MarkLimitedUse), any other session getting service_model; a marked run's
//            writes seal the bit in their push (EvsWritePathsArgs.LimitedUse, EvsWriteEffect.LimitedUse), and a
//            git-mode ref, whose commit through the local tier does not carry it yet, takes none of them
//            (CONN-M13-07)
//
// evs_read's hit, a file's search hit in place of repo, path and version, resolves through the session's cursors and
// then reads as those named would (tools_hit.go).

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One repo's calls the evs tools make: *sidecar.EvsRepo, or a test's.
type McpEvsRepo interface {
	List(ctx context.Context, args *sidecar.EvsReadArgs) (*sidecar.EvsListing, error)
	History(ctx context.Context, args *sidecar.EvsReadArgs) (*sidecar.EvsHistory, error)
	ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error)
	// ReadHead with this device's queued change of the path over the holder's newest (the header's community row).
	ReadQueued(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error)
	WritePaths(ctx context.Context, args *sidecar.EvsWritePathsArgs) (*sidecar.EvsWritePathsResult, error)
	// One path's write, which on Community the write queue may hold (EvsWriteResult.Queued).
	Write(ctx context.Context, args *sidecar.EvsWriteArgs) (*sidecar.EvsWriteResult, error)
	WriteAtTip(ctx context.Context, args *sidecar.EvsWriteAtTipArgs) (*sidecar.EvsWriteAtTipResult, error)
	Subscribe(ctx context.Context, args *sidecar.EvsSubscribeArgs) (*sidecar.EvsSubscription, error)
}

var _ McpEvsRepo = (*sidecar.EvsRepo)(nil)

// One network as the evs tools read it: its repos and their client.
type McpEvsNetwork interface {
	McpToolNetwork
	// The repos the installed state holds, sorted.
	RepoIds() []sidecar.Id
	// Each listed repo's url and held main ref mode, for kinds holding only the rows evs_repos names and the sidecar may
	// read (sidecar.Sidecar.EvsRepoRemotes); a repo whose remote cannot be told now is absent or carries what can.
	EvsRepoRemotes(kinds map[sidecar.Id]protocol.RepoKind) map[sidecar.Id]sidecar.EvsRepoRemote
	// One repo's calls, nil while the daemon holds no evs client for the network.
	EvsRepo(repoId sidecar.Id) McpEvsRepo
	// The effect of an outward write or delete in repoId: EvsWriteEffect over its EvsRepo, nil with no client.
	EvsWriteEffect(repoId sidecar.Id, effect *sidecar.EvsWriteEffect) sidecar.SidecarEffect
}

// The evs view of hosted, its repos from engine's installed state and its calls through client.
func McpEvsNetworkOf(hosted *sidecar.Sidecar, engine *sidecar.AclEngine, client *sidecar.EvsClient) McpEvsNetwork {
	return &mcpSidecarNetwork{Sidecar: hosted, engine: engine, evs: client}
}

// The installed state's repos.
func (self *mcpSidecarNetwork) RepoIds() []sidecar.Id {
	engine, _ := self.policy()
	if engine == nil {
		return nil
	}
	state := engine.State()
	if state == nil {
		return nil
	}
	return state.RepoIds()
}

// The daemon's currently attached EVS client, or the one supplied by the embedding host.
func (self *mcpSidecarNetwork) evsClient() *sidecar.EvsClient {
	if self.follow {
		return self.Sidecar.EvsClient()
	}
	return self.evs
}

// The client's repo.
func (self *mcpSidecarNetwork) EvsRepo(repoId sidecar.Id) McpEvsRepo {
	client := self.evsClient()
	if client == nil {
		return nil
	}
	repo := client.Repo(repoId)
	if held := self.Sidecar.HeldAgentRepo(repo); held != nil {
		return held
	}
	return repo
}

// The evs effect over the client's repo.
func (self *mcpSidecarNetwork) EvsWriteEffect(repoId sidecar.Id, effect *sidecar.EvsWriteEffect) sidecar.SidecarEffect {
	client := self.evsClient()
	if client == nil {
		return nil
	}
	effect.Repo = client.Repo(repoId)
	if self.Sidecar != nil {
		// §16.6's step 3 on Community: refused before its Reserve while the store's holder is away
		effect.Holder = self.Sidecar.StoreHolderAway
	}
	return effect
}

// What evs_repos' store reads of a network (§16.5's store row; D-MCP-37): *sidecar.Sidecar's storage status, which
// says where the network's store lives and nothing a tool could change. A network that is none names no store.
type McpStorageNetwork interface {
	StorageStatus() *sidecar.SidecarStorageState
}

var _ McpStorageNetwork = (*sidecar.Sidecar)(nil)

// The call's network's storage status, nil where it reports none.
func mcpStorageStatus(call *McpCall) *sidecar.SidecarStorageState {
	network, ok := call.Network.(McpStorageNetwork)
	if !ok {
		return nil
	}
	return network.StorageStatus()
}

// Whether the bytes a call moved through its network's store count as metered_bytes (the header's community row): not
// where this device holds the Community store itself, since no byte left it.
func mcpEvsStoreMetered(call *McpCall) bool {
	state := mcpStorageStatus(call)
	return state == nil || state.Mode == string(sidecar.StorageModeHosted) || !state.HolderThis
}

// The ref every tool reads and writes: §16.2's tools write main.
const mcpEvsMainRef = "main"

// The search index's directory on a file-mode ref (§11.14), whose names evs_list gives only when asked.
const mcpEvsIndexName = ".ur-index"

// The evs tools' refusals, each constant.
var (
	errMcpEvsUnavailable = NewMcpError(McpCodeUnavailable, "this daemon holds no evs client for the network yet: run ur status in your own terminal", true)
	errMcpEvsRepo        = NewMcpError(McpCodeInvalidArguments, "repo is a repo's id", false)
	errMcpEvsPath        = NewMcpError(McpCodeInvalidArguments, "path takes a file's path in the repository, as 2026/payments.csv: evs_list shows what there is", false)
	errMcpEvsHeld        = NewMcpError(McpCodeRefused, sidecar.ErrHarnessVersionHeld.Error(), false)
	errMcpEvsHoldUnknown = NewMcpError(McpCodeUnavailable, "this enclave cannot check now which files its sponsor has released to it, so it reads none: send the same call again later", true)
	errMcpEvsErased      = NewMcpError(McpCodeFailedPrecondition, "this version was erased", false)
	errMcpEvsAbsent      = NewMcpError(McpCodeFailedPrecondition, "nothing stands at that path", false)
	errMcpEvsNoVersion   = NewMcpError(McpCodeFailedPrecondition, "nothing stands at that path in that version: evs_history lists its versions", false)
	errMcpEvsFile        = NewMcpError(McpCodeInvalidArguments, "a file stands at that path: evs_read reads it", false)
	errMcpEvsFolder      = NewMcpError(McpCodeInvalidArguments, "a folder stands at that path: evs_list lists it", false)
	errMcpEvsNoFolder    = NewMcpError(McpCodeInvalidArguments, sidecar.ErrEvsDeleteFolder.Error(), false)
	errMcpEvsConflict    = NewMcpError(McpCodeFailedPrecondition, "the path moved past base_version: read it again and write on its version", false)
	errMcpEvsBaseKept    = NewMcpError(McpCodeFailedPrecondition, "the queued change you wrote on wasn't saved: the store refused it or has a newer version. It no longer waits: its content is kept on this device, and the person decides about it in Storage. Read the path again and write on its version", false)
	errMcpEvsQueueFull   = NewMcpError(McpCodeUnavailable, "nothing was written: the store's holder is away, and this device has no more room for changes that wait for it. The person can make room in Storage", true)
	errMcpEvsGitRef      = NewMcpError(McpCodeFailedPrecondition, "EVS_GIT_REF: the repo's ref is git-mode, and this daemon has no local tier to commit through", false)
	errMcpEvsVersioning  = NewMcpError(McpCodeFailedPrecondition, "versioning off is refused here: in a locked repo or on a git-mode ref every version is kept", false)
	errMcpEvsLost        = NewMcpError(McpCodeFailedPrecondition, "this version's content was lost with the server that held it: read another version of the path, or write the file again", false)
	errMcpEvsProvisional = NewMcpError(McpCodeFailedPrecondition, "this version's content has not come back yet: the project's history is still returning to the server", true)
	errMcpEvsCollected   = NewMcpError(McpCodeFailedPrecondition, "this version was replaced and is versionless, so evs keeps none of its content: read the path's newest version", false)
	errMcpEvsDropped     = NewMcpError(McpCodeFailedPrecondition, "EVS_DROPPED: this version's history was dropped, so nothing of it is read", false)
	errMcpEvsNoRoom      = NewMcpError(McpCodeFailedPrecondition, "EVS_QUOTA_LIMIT: the store has no room for this write, so nothing of it was kept: a person may make room there, or raise its cap", false)
	errMcpEvsDropPath    = NewMcpError(McpCodeInvalidArguments, "a drop takes a file's old versions: this path is a folder, has no old version, or is one of the store's own files", false)
	errMcpEvsDropLineage = NewMcpError(McpCodeFailedPrecondition, "the path's history cannot be previewed as one drop: evs cannot follow its lineage, or it is past one drop's bounds", false)
	errMcpEvsDropFailed  = NewMcpError(McpCodeUnavailable, "evs could not finish the dry run, as while its clock is not known to be right: preview the path again later", true)
	errMcpEvsDropScope   = NewMcpError(McpCodeRefused, "evs takes a drop's dry run only from the repo's admins", false)
	errMcpEvsDropBudget  = NewMcpError(McpCodeRefused, "the repo's dry runs for today are spent: a person may preview it with ur history drop later", false)
	errMcpEvsSecret      = NewMcpError(McpCodeRefused, "the content holds what reads as a secret, which a shared repo never takes: write it to your vault, or leave it out", false)
	errMcpEvsUnchecked   = NewMcpError(McpCodeFailedPrecondition, "your person's redaction list cannot be read now, so nothing is written to a shared repo: tell them, and write it to your vault meanwhile", false)
	errMcpEvsTooLarge    = NewMcpError(McpCodeFailed, "the file is past what a read through MCP holds: read it with ur evs in your own terminal", false)
	errMcpEvsOutward     = NewMcpError(McpCodeRefused, "this write is outward and could not go through the gate: a person may approve it with ur approve", false)
	errMcpEvsUncertain   = NewMcpError(McpCodeFailed, "the write's outcome is not known yet: send the same call again", true)
	errMcpEvsReceipt     = NewMcpError(McpCodeRefused, "this repo's owner reads a receipt of every read first, and this daemon cannot deposit one: run ur status in your own terminal", true)
	errMcpEvsTipMoved    = NewMcpError(McpCodeFailed, "the repo's tip moved on each of this daemon's tries while the path stood still: send the same call again", true)
	errMcpEvsStale       = NewMcpError(McpCodeFailed, "the repo's head moved past this read on each of this daemon's tries, as its other calls read it: send the same call again", true)
	errMcpEvsGitRefused  = NewMcpError(McpCodeFailed, "the repo's ref refused the commit: run ur evs in your own terminal to see why", false)
	errMcpEvsUnchanged   = NewMcpError(McpCodeFailedPrecondition, "the write changes nothing: the path holds that content already, or a removal names a path the ref lacks", false)
	errMcpEvsInvalid     = NewMcpError(McpCodeInvalidArguments, "the repo takes no such write: content past its file bound, or a name or label it cannot carry", false)
	errMcpEvsLimitedUse  = NewMcpError(McpCodeFailedPrecondition, "this run carries a connected service's limited_use mark, which a commit through the local tier does not carry yet: write the file to a file-mode ref", false)
	errMcpEvsQueueBase   = NewMcpError(McpCodeInvalidArguments, "base_queue_id is a queued change's queue_id, with base_version 0", false)
	errMcpEvsPushBase    = NewMcpError(McpCodeInvalidArguments, "base_push_id is the push_id that evs_read or evs_history gave with base_version", false)
	errMcpEvsQueuedBase  = NewMcpError(McpCodeFailedPrecondition, "an agent-config file's write is outward and is made on a version its store holds, never on a queued change: write it again once the queued change has landed", false)
)

// A path a call names: names joined by /, none empty, "" the root alone where root is allowed.
func mcpEvsPath(path string, root bool) (string, error) {
	if path == "" {
		if root {
			return "", nil
		}
		return "", errMcpEvsPath
	}
	if !utf8.ValidString(path) {
		return "", errMcpEvsPath
	}
	for _, name := range strings.Split(path, "/") {
		if name == "" {
			return "", errMcpEvsPath
		}
	}
	return path, nil
}

// A repo kind's name: general, record, config, directory, team_record, mailcfg, vault, mailbox or secret.
func mcpRepoKindName(kind protocol.RepoKind) string {
	return strings.TrimPrefix(strings.ToLower(kind.String()), "repo_kind_")
}

// Whether a repo is shared: one its owner's devices alone do not read, so not vault, mailbox or secret.
func mcpEvsShared(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET:
		return false
	}
	return true
}

// The evs network of a call and one repo's calls, refused where the daemon holds no evs client.
func mcpEvsRepoOf(call *McpCall, repoId sidecar.Id) (McpEvsNetwork, McpEvsRepo, error) {
	network, ok := call.Network.(McpEvsNetwork)
	if !ok {
		return nil, nil, errMcpEvsUnavailable
	}
	repo := network.EvsRepo(repoId)
	if repo == nil {
		return nil, nil, errMcpEvsUnavailable
	}
	return network, repo, nil
}

// The guard's target of a call reaching repoId's path by operation.
func mcpEvsTarget(call *McpCall, repoId sidecar.Id, operation McpRepoOperation, path string) McpTarget {
	kind := protocol.RepoKind_REPO_KIND_UNSPECIFIED
	if network, ok := mcpToolNetworkOf(call); ok {
		kind = network.RepoKind(repoId)
	}
	target := McpTarget{Kind: McpTargetRepo, RepoKind: kind, Operation: operation, Ref: mcpEvsMainRef, Path: path}
	if kind == protocol.RepoKind_REPO_KIND_GENERAL && (mcpRecipientPath(path) || sidecar.MailAgentGroupPath(path)) && call.ordinaryFileRepo != nil {
		target.OrdinaryFileRepo = call.ordinaryFileRepo(repoId)
	}
	if kind == protocol.RepoKind_REPO_KIND_GENERAL && mcpAgentsInboxPath(path) {
		target.TeamInbox = mcpTeamInbox(call, repoId)
	}
	target.ofCall(call, repoId)
	return target
}

// §8's grant a call needs on repoId.
func mcpEvsAccess(repoId sidecar.Id, action protocol.AclAction) []McpAccess {
	return []McpAccess{{Action: action, Resource: sidecar.AclResource{Kind: sidecar.AclResourceRepo, RepoId: repoId}}}
}

// An evs error as a tool answers it, by constant text, never a path (I-13).
func mcpEvsError(err error) error {
	if offline, ok := sidecar.EvsHolderOfflineOf(err); ok {
		// on Community, what the store's holder alone answers while it is away (the header's community row)
		return mcpHolderOfflineError(offline)
	}
	if isFile, isDirectory := sidecar.EvsOtherKind(err); isFile {
		return errMcpEvsFile
	} else if isDirectory {
		return errMcpEvsFolder
	}
	var conflict *sidecar.EvsPathConflictError
	switch {
	case errors.Is(err, sidecar.ErrEvsDeleteFolder):
		return errMcpEvsNoFolder
	case errors.Is(err, sidecar.ErrHarnessVersionHeld):
		return errMcpEvsHeld
	case errors.Is(err, sidecar.ErrHarnessHoldUnavailable):
		return errMcpEvsHoldUnknown
	case errors.Is(err, sidecar.ErrEvsQueueFull):
		return errMcpEvsQueueFull
	case errors.Is(err, sidecar.ErrEvsQueueBaseKept):
		return errMcpEvsBaseKept
	case errors.As(err, &conflict), errors.Is(err, sidecar.ErrEvsPathMoved):
		return errMcpEvsConflict
	case errors.Is(err, sidecar.ErrEvsGitRef):
		return errMcpEvsGitRef
	case errors.Is(err, sidecar.ErrEvsErased):
		return errMcpEvsErased
	case errors.Is(err, sidecar.ErrEvsDropped):
		return errMcpEvsDropped
	case errors.Is(err, sidecar.ErrEvsCollected):
		return errMcpEvsCollected
	case errors.Is(err, sidecar.ErrEvsContentLost):
		return errMcpEvsLost
	case errors.Is(err, sidecar.ErrEvsContentProvisional):
		return errMcpEvsProvisional
	case errors.Is(err, sidecar.ErrEvsPathAbsent):
		return errMcpEvsAbsent
	case errors.Is(err, sidecar.ErrEvsFormatUnsupported):
		return errMcpEvsVersioning
	case errors.Is(err, sidecar.ErrEvsReceiptGate):
		return errMcpEvsReceipt
	case errors.Is(err, sidecar.ErrEvsGitTipMoved):
		// WriteAtTip's tries ran out on a tip that kept moving while the path stood at its base: the call may go again
		return errMcpEvsTipMoved
	case errors.Is(err, sidecar.ErrEvsReadStale):
		// the reads again ran out on a head another call of this client raised the pin past each time, which nothing
		// placed on the pinned history: no alarm was raised, and the call may go again
		return errMcpEvsStale
	case errors.Is(err, sidecar.ErrEvsGitOutcomePending):
		return errMcpEvsUncertain
	case errors.Is(err, sidecar.ErrEvsGitWriteRefused):
		return errMcpEvsGitRefused
	case errors.Is(err, sidecar.ErrEvsGitWriteUnchanged):
		return errMcpEvsUnchanged
	case errors.Is(err, sidecar.ErrEvsPrefixRule), errors.Is(err, sidecar.ErrAclPrefixRule):
		return mcpEvsPrefixRuleError(err)
	case errors.Is(err, sidecar.ErrEvsWriteInvalid):
		return errMcpEvsInvalid
	}
	if evsError, ok := sidecar.EvsErrorOf(err); ok && evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT {
		// a held store at its cap or its disk's reserve, or the hosted one at the plan's limit (D-EVS-75)
		return errMcpEvsNoRoom
	}
	return err
}

// CanonicalAction's version that carries field 37, format 2's versioning (§16.8).
const mcpCanonicalActionVersionVersioning = 2

// What a pending drop's version reads with (§16.5): the drop is named beside it.
const mcpEvsDropPendingWarning = "a drop lists this version: from not_before its history is dropped, and it reads no more"

// The state evs_read gives this device's queued change of a path (the header's community row).
const mcpEvsQueuedState = "queued"

// A version's setting as the tools name it: on (0), off (1) or index (2), §11.7's.
func mcpEvsVersioningName(versioning uint32) string {
	switch protocol.EvsVersioning(versioning) {
	case protocol.EvsVersioning_EVS_VERSIONING_KEPT:
		return sidecar.EvsVersioningOn
	case protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS:
		return sidecar.EvsVersioningOff
	}
	return "index"
}

// EVS_DROPPED naming drop, its id, signer and window's end in the answer's data, ids only (I-13): the message stays
// constant.
func mcpEvsDroppedError(drop *sidecar.EvsDropState) *McpError {
	refusal := *errMcpEvsDropped
	refusal.Drop = &McpErrorDrop{
		DropId: drop.DropId.String(), SignerId: drop.SignerSidecarId.String(), NotBefore: sidecar.ToolTimeText(drop.NotBefore), notBefore: drop.NotBefore,
	}
	return &refusal
}

// EVS_PREFIX_RULE as a tool answers it (DESIGN-DETAILS 16.2.7, 16.2.5, 8.2.8; QD-801): the code and its detail, one of
// refused, pending, update, depth, unavailable, base, tag and merge, in constant text. The path the rules hold is the
// caller's own and is in no answer (I-13).
func mcpEvsPrefixRuleError(err error) error {
	detail := ""
	var evsErr *sidecar.EvsPrefixRuleError
	var aclErr *sidecar.AclPrefixRuleError
	switch {
	case errors.As(err, &evsErr):
		detail = string(evsErr.Detail)
	case errors.As(err, &aclErr):
		detail = aclErr.Detail.String()
	}
	if answer, ok := errMcpEvsPrefixRules[detail]; ok {
		return answer
	}
	return errMcpEvsPrefixRule
}

// EVS_PREFIX_RULE's answers by detail. A set this device has not synced yet may be readable at the next call.
var (
	errMcpEvsPrefixRule  = NewMcpError(McpCodeRefused, "EVS_PREFIX_RULE: the repo's prefix rules hold this path", false)
	errMcpEvsPrefixRules = map[string]*McpError{
		"refused":     NewMcpError(McpCodeRefused, "EVS_PREFIX_RULE (refused): the repo's prefix rules do not give this device the path", false),
		"pending":     NewMcpError(McpCodeUnavailable, "EVS_PREFIX_RULE (pending): a rule set of the repo is not readable on this device yet", true),
		"update":      NewMcpError(McpCodeFailedPrecondition, "EVS_PREFIX_RULE (update): a rule set of the repo needs a later release", false),
		"depth":       NewMcpError(McpCodeFailedPrecondition, "EVS_PREFIX_RULE (depth): too many ignored versions lie over the path", false),
		"unavailable": NewMcpError(McpCodeFailedPrecondition, "EVS_PREFIX_RULE (unavailable): the version the rules allow is gone from evs and this device holds no copy", false),
		"base":        NewMcpError(McpCodeRefused, "EVS_PREFIX_RULE (base): a new shared branch holds a file outside this device's prefixes", false),
		"tag":         NewMcpError(McpCodeRefused, "EVS_PREFIX_RULE (tag): a tag reaches a file outside this device's prefixes", false),
		"merge":       NewMcpError(McpCodeRefused, "EVS_PREFIX_RULE (merge): the merge brings files into this shared branch that this device may not change there: push it as a new branch or to a branch of your own, or merge this branch into main", false),
	}
)

// evs_repos lists nothing but the network, and takes a word of a repository's name too (sidecar.ToolArgumentsUndeclared).
type mcpEvsReposIn struct {
	Query string `json:"query,omitempty"`
}

// One repo this sidecar may read.
type mcpEvsRepoOut struct {
	// Its name as this person knows it, id:<id> where it has none of its own.
	Repo string `json:"repo"`
	// Its folder in the network; absent for one that is locked.
	Path  string `json:"path,omitempty"`
	Id    string `json:"id"`
	Kind  string `json:"kind"`
	Write bool   `json:"write"`
	// A secret repo, named and never opened.
	Locked bool `json:"locked,omitempty"`
	// The ur:// remote git-remote-ur takes; absent for the config repo and while the network's name cannot be read.
	Url string `json:"url,omitempty"`
	// git or file, main's mode as a verified head gave it; absent where it cannot be told now.
	RefMode string `json:"ref_mode,omitempty"`
}

// evs_repos' data.
type mcpEvsReposOut struct {
	Repos []*mcpEvsRepoOut `json:"repos"`
	// What a query picked of them.
	Note string `json:"note,omitempty"`
	// Where the network's store lives, read-only (D-MCP-37); absent where the network reports none.
	Store *mcpEvsStoreOut `json:"store,omitempty"`
}

// evs_repos' store (§16.5's store row; owner decision 816; D-MCP-37), from the Sidecar's storage status: what an
// agent needs to understand an offline answer or a queued write, and nothing it could act on.
type mcpEvsStoreOut struct {
	// hosted, network or island
	Mode string `json:"mode"`
	// The holder's config device name, an indexer enclave's, its sidecar_id and an enclave's provider; absent when
	// hosted, as is holder_this, true where this device holds the store.
	Holder         string `json:"holder,omitempty"`
	HolderId       string `json:"holder_id,omitempty"`
	HolderProvider string `json:"holder_provider,omitempty"`
	HolderThis     bool   `json:"holder_this,omitempty"`
	// The store answers: hosted, this device's own, or a holder that answered its last dial.
	Reachable bool `json:"reachable"`
	// This device's pushes waiting in the write queue for the holder.
	Queued int `json:"queued"`
	// Why they wait although the holder answers: storage_full, or locked, this device; absent for none.
	WaitingFor string `json:"waiting_for,omitempty"`
	// Changes of this device that the holder didn't take. They no longer wait: the person decides about each.
	Unsaved int `json:"unsaved,omitempty"`
	// The holder at its cap or its disk's reserve, refusing pushes that add payload.
	Full bool `json:"full"`
	// A downgrade's or a lapse's grace, the hosted store read-only meanwhile; absent for none.
	Grace *mcpEvsGraceOut `json:"grace,omitempty"`
}

// A grace: chosen (a chosen downgrade) or lapse, and when the hosted copies are deleted.
type mcpEvsGraceOut struct {
	Kind    string `json:"kind"`
	EndTime string `json:"end_time"`
}

// The store a status names, as evs_repos shows it.
func mcpEvsStoreOf(state *sidecar.SidecarStorageState, zone *sidecar.TimeZone) *mcpEvsStoreOut {
	store := &mcpEvsStoreOut{
		Mode: state.Mode, Queued: state.Queued, WaitingFor: string(state.QueueWaits), Unsaved: state.Conflicts, Full: state.Full,
	}
	hosted := state.Mode == string(sidecar.StorageModeHosted)
	if !hosted {
		store.Holder, store.HolderThis = state.Holder, state.HolderThis
		if state.HolderId != nil {
			store.HolderId = state.HolderId.String()
		}
		if state.HolderEnclave {
			store.HolderProvider = state.HolderProvider
		}
	}
	store.Reachable = hosted || state.HolderThis || state.HolderReachable
	if state.GraceKind != "" {
		// never its reason: the network's billing is its Owner's and Billing admins', no agent's (§20.7)
		store.Grace = &mcpEvsGraceOut{Kind: state.GraceKind, EndTime: zone.TimeText(state.GraceEnd)}
	}
	return store
}

// A repo and path, as evs_list, evs_history and evs_delete's arguments start.
type mcpEvsListIn struct {
	Repo string `json:"repo,omitempty"`
	// A directory, "" for the root.
	Path string `json:"path,omitempty"`
	// Names the search index's files too (§11.14).
	IncludeIndex bool `json:"include_index,omitempty"`
}

// One child of a directory.
type mcpEvsEntryOut struct {
	Held bool   `json:"held,omitempty"`
	Name string `json:"name"`
	// file, directory, symlink or gitlink; in /evs, repo or locked repo
	Kind string `json:"kind"`
	// A file's setting, on, off or index (§11.7); empty for a directory.
	Versioning string `json:"versioning,omitempty"`
}

// evs_list's data.
type mcpEvsListOut struct {
	// Absent for /evs, whose entries are the repositories.
	Repo string `json:"repo,omitempty"`
	Path string `json:"path"`
	// The repository's newest version, which is none of a file's.
	RepoVersion uint64            `json:"repo_version,omitempty"`
	Entries     []*mcpEvsEntryOut `json:"entries"`
}

// evs_history's arguments.
type mcpEvsHistoryIn struct {
	Repo string `json:"repo,omitempty"`
	Path string `json:"path"`
}

// One version of a path.
type mcpEvsVersionOut struct {
	Version       uint64 `json:"version"`
	CommitVersion uint64 `json:"commit_version"`
	PushId        string `json:"push_id"`
	SignerId      string `json:"signer_id"`
	Time          string `json:"time"`
	Removed       bool   `json:"removed,omitempty"`
	// on, off or index (§11.7): the version's setting
	Versioning string `json:"versioning"`
	// kept; collected, a replaced versionless version's whose content evs no longer serves; drop_pending, listed by a
	// DROP whose window has not ended; dropped (§11.9); lost, its content gone with the store that held it; or
	// provisional, its content not back yet while the history returns to that store
	State string `json:"state"`
	// A listed version's drop, its signer and its window's end; empty for any other version.
	DropId       string `json:"drop_id,omitempty"`
	DropSignerId string `json:"drop_signer_id,omitempty"`
	NotBefore    string `json:"not_before,omitempty"`
}

// evs_history's data.
type mcpEvsHistoryOut struct {
	Held        bool                `json:"held,omitempty"`
	Repo        string              `json:"repo"`
	Path        string              `json:"path"`
	RepoVersion uint64              `json:"repo_version"`
	Versions    []*mcpEvsVersionOut `json:"versions"`
}

// evs_read's arguments: repo and path, or a search hit standing for them.
type mcpEvsReadIn struct {
	Repo string `json:"repo,omitempty"`
	Path string `json:"path,omitempty"`
	// An older version of the path, 0 the newest.
	Version uint64 `json:"version,omitempty"`
	// A file's search hit, its hit_id, in place of repo, path and version: the version this session's search named,
	// while its cursor lives (§16.10's open row).
	Hit string `json:"hit,omitempty"`
}

// evs_read's data, and ur://evs's.
type mcpEvsReadOut struct {
	Held          bool   `json:"held,omitempty"`
	Repo          string `json:"repo"`
	Path          string `json:"path"`
	Version       uint64 `json:"version"`
	CommitVersion uint64 `json:"commit_version"`
	// the push that made the version, which a write on it names as base_push_id; empty for a queued change
	PushId   string `json:"push_id,omitempty"`
	SignerId string `json:"signer_id"`
	Time     string `json:"time,omitempty"`
	Size     uint64 `json:"size"`
	// utf-8, or base64 for bytes that are not
	Encoding string `json:"encoding"`
	// between the untrusted markers where the version reads untrusted
	Content string `json:"content"`
	// on, off or index (§11.7)
	Versioning string `json:"versioning"`
	// kept, drop_pending for a version a DROP lists whose window has not ended, which reads with a warning, or on
	// Community queued: this device's change of the path waiting in the write queue, which a later write names as
	// base_queue_id, version 0 since the holder has not given it one
	State        string `json:"state"`
	DropId       string `json:"drop_id,omitempty"`
	DropSignerId string `json:"drop_signer_id,omitempty"`
	NotBefore    string `json:"not_before,omitempty"`
	QueueId      string `json:"queue_id,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// evs_write's arguments.
type mcpEvsWriteIn struct {
	Repo    string `json:"repo,omitempty"`
	Path    string `json:"path"`
	Content string `json:"content"`
	// The path's version the content was made on, 0 for a path that does not stand.
	BaseVersion uint64 `json:"base_version"`
	// The push that made base_version, as evs_read or evs_history gave it: omitted, the number alone holds the write.
	BasePushId string `json:"base_push_id,omitempty" jsonschema:"the push_id read with base_version, which tells that version from another device's of the same number"`
	// On Community, the queue_id of this device's queued change of the path the content was made on, as evs_read or
	// evs_write named it, base_version 0: the write waits behind it (§16.5's offline row; D-MCP-36).
	BaseQueueId string `json:"base_queue_id,omitempty"`
	// A git-mode ref's commit message.
	Message string `json:"message,omitempty"`
	// on or off; omitted, the path's own.
	Versioning string `json:"versioning,omitempty"`
}

// evs_delete's arguments.
type mcpEvsDeleteIn struct {
	Repo        string `json:"repo,omitempty"`
	Path        string `json:"path"`
	BaseVersion uint64 `json:"base_version"`
	// Both as evs_write's.
	BasePushId  string `json:"base_push_id,omitempty" jsonschema:"the push_id read with base_version, which tells that version from another device's of the same number"`
	BaseQueueId string `json:"base_queue_id,omitempty"`
}

// The queued change a write names as its base, nil for none: its queue_id, bare or as `queued:<id>`, with base_version
// 0, since the two name one base.
func mcpEvsQueueBase(text string, base uint64) (*sidecar.Id, error) {
	if text == "" {
		return nil, nil
	}
	queueId, ok := sidecar.ParseEvsQueuedBase(text)
	if !ok {
		parsed, err := sidecar.ParseId(text)
		if err != nil {
			return nil, errMcpEvsQueueBase
		}
		queueId = parsed
	}
	if queueId == (sidecar.Id{}) || base != 0 {
		return nil, errMcpEvsQueueBase
	}
	return &queueId, nil
}

// The push a write names as the maker of its base version, nil for none: a push_id beside a base_version that stands.
func mcpEvsPushBase(text string, base uint64) (*sidecar.Id, error) {
	if text == "" {
		return nil, nil
	}
	pushId, err := sidecar.ParseId(text)
	if err != nil || pushId == (sidecar.Id{}) || base == 0 {
		return nil, errMcpEvsPushBase
	}
	return &pushId, nil
}

// What evs_drop_preview reaches of a repo: *sidecar.EvsRepo's dry run, or a test's. Only the dry run: no MCP path
// signs a drop or its cancel (D-MCP-32).
type mcpEvsDropPreviewRepo interface {
	DropHistoryPreview(ctx context.Context, args *sidecar.EvsDropPreviewArgs) (*sidecar.EvsDropPreview, error)
}

var _ mcpEvsDropPreviewRepo = (*sidecar.EvsRepo)(nil)

// evs_drop_preview's arguments.
type mcpEvsDropPreviewIn struct {
	Repo string `json:"repo,omitempty"`
	Path string `json:"path"`
	// The paths the file had before too, as git pushes moved it.
	Follow bool `json:"follow,omitempty"`
}

// evs_drop_preview's data: §11.13's dry run of a drop of the path's history now.
type mcpEvsDropPreviewOut struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
	// The dry run's id, which a person's drop names; empty where the lists did not match.
	PreviewId string `json:"preview_id,omitempty"`
	// The versions a drop now would list, and the bytes evs's resolve reported.
	Versions    uint64 `json:"versions"`
	FreesBytes  uint64 `json:"frees_bytes"`
	SharedBytes uint64 `json:"shared_bytes"`
	InlineBytes uint64 `json:"inline_bytes"`
	// Bytes too young to free yet.
	Young uint64 `json:"young"`
	// Whether evs resolved the versions this device listed; false names nothing else, and asks for a fresh look at
	// evs_history first.
	ListMatch bool `json:"list_match"`
	// What a drop now would leave, a sentence each, as a person reads it before they agree.
	Stays []string `json:"stays,omitempty"`
	// Each path whose old versions a drop now would take.
	Paths []*mcpEvsDropPreviewPath `json:"paths,omitempty"`
}

// One path of a dry run.
type mcpEvsDropPreviewPath struct {
	Path string `json:"path"`
	// For an earlier path of the file, the path it had after this one.
	LaterPath string `json:"later_path,omitempty"`
	Versions  uint64 `json:"versions"`
}

// A dry run's error as evs_drop_preview answers it, by constant text.
func mcpEvsDropPreviewError(err error) error {
	switch {
	case errors.Is(err, sidecar.ErrEvsDropPath):
		return errMcpEvsDropPath
	case errors.Is(err, sidecar.ErrEvsDropUnlinked), errors.Is(err, sidecar.ErrEvsDropTooLarge):
		return errMcpEvsDropLineage
	case errors.Is(err, sidecar.ErrEvsDropPreviewFailed):
		return errMcpEvsDropFailed
	}
	if evsError, ok := sidecar.EvsErrorOf(err); ok {
		switch evsError.Code {
		case protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE:
			return errMcpEvsDropScope
		case protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT,
			protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT:
			// past evs_drop_previews_per_day (§20.4), which evs counts
			return errMcpEvsDropBudget
		}
	}
	return mcpEvsError(err)
}

// evs_write's and evs_delete's data.
type mcpEvsWriteOut struct {
	// written; approval_pending with approval_id; or on Community queued, with queue_id and the queue's count of
	// changes waiting, no version, since the holder gives it at delivery
	Status     string `json:"status"`
	Repo       string `json:"repo"`
	Path       string `json:"path"`
	Version    uint64 `json:"version,omitempty"`
	PushId     string `json:"push_id,omitempty"`
	ApprovalId string `json:"approval_id,omitempty"`
	QueueId    string `json:"queue_id,omitempty"`
	QueueCount int    `json:"queue_count,omitempty"`
}

// What a write or a deletion of place answered, naming what it wrote.
func mcpEvsWritten(call *McpCall, place *sidecar.EvsPlace) func(out *mcpEvsWriteOut, err error) (*mcpEvsWriteOut, error) {
	return func(out *mcpEvsWriteOut, err error) (*mcpEvsWriteOut, error) {
		if err != nil || out == nil {
			return out, err
		}
		places := call.evsPlaces()
		out.Repo, out.Path = places.Repo(place.RepoId), places.File(*place)
		return out, nil
	}
}

// The answer of a write the write queue holds.
func mcpEvsQueuedOut(queued *sidecar.EvsQueued) *mcpEvsWriteOut {
	return &mcpEvsWriteOut{Status: "queued", QueueId: queued.QueueId.String(), QueueCount: queued.Count}
}

// An entry kind's name.
func mcpEvsEntryKindName(kind protocol.EvsEntryKind) string {
	return strings.TrimPrefix(strings.ToLower(kind.String()), "evs_entry_")
}

// How a version reads by its signer and its push's sealed provenance (the header's trust row). Queued changes,
// unknown provenance, tainted runs, imports and refused agent signatures read untrusted. Other versions read own
// for this sidecar's version and member for another's.
func mcpEvsTrust(info *sidecar.EvsFileInfo, ownSidecarId sidecar.Id) McpTrust {
	provenance := info.Provenance
	switch {
	case info.ContainerRead:
		return McpTrustUntrusted
	case info.Queued != nil || provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused:
		return McpTrustUntrusted
	case info.SignerSidecarId == ownSidecarId:
		return McpTrustOwn
	}
	return McpTrustMember
}

// A profile shared by the EVS tool and resource. The default registration stays legacy unless an explicitly
// configured server and the session agree on both the measurement and nullable schema. The MCP protocol date
// alone says nothing about support. An absent report on a compatible read means incomplete evidence.
type mcpEvsReadResponses struct {
	// A profile can supply a reader for another backend. It must return the
	// sealed observation with the file from the same invocation.
	observe func(context.Context, McpEvsRepo, *sidecar.EvsReadArgs, io.Writer, bool) (*sidecar.EvsFileInfo, mcpEvsReadReport, error)
}

// Keep McpEvsRepo unchanged. The concrete observer is available only on
// storage builds. A wrapper's own read must never be bypassed by a promoted
// observation method.
type mcpEvsStorageReader interface {
	ReadWithStorageObservation(context.Context, *sidecar.EvsReadArgs, io.Writer, bool) (*sidecar.EvsFileInfo, *int64, error)
}

func mcpEvsObserveStorage(ctx context.Context, reader mcpEvsStorageReader, args *sidecar.EvsReadArgs, out io.Writer, queued bool) (*sidecar.EvsFileInfo, mcpEvsReadReport, error) {
	info, count, err := reader.ReadWithStorageObservation(ctx, args, out, queued)
	var report mcpEvsReadReport
	if err == nil && info != nil && count != nil && *count >= 0 {
		report = mcpEvsReadReport{complete: true, relayed: uint64(*count)}
	}
	return info, report, err
}

func (self *mcpEvsReadResponses) fetch(ctx context.Context, repo McpEvsRepo, args *sidecar.EvsReadArgs, out io.Writer, queued bool) (*sidecar.EvsFileInfo, mcpEvsReadReport, error) {
	if self != nil {
		if self.observe != nil {
			return self.observe(ctx, repo, args, out, queued)
		}
		if _, direct := repo.(*sidecar.EvsRepo); direct {
			if reader, ok := repo.(mcpEvsStorageReader); ok {
				return mcpEvsObserveStorage(ctx, reader, args, out, queued)
			}
		}
	}
	read := repo.ReadHead
	if queued {
		read = repo.ReadQueued
	}
	info, err := read(ctx, args, out)
	return info, mcpEvsReadReport{}, err
}

// Complete requires verified delivery for every attributable request and response, including retries and key
// lookups. Mixed hosted and Community attempts are incomplete. The zero value is unknown.
type mcpEvsReadReport struct {
	complete   bool
	hostedOnly bool
	relayed    uint64
}

func (self *mcpEvsReadReport) relayBytes() *int64 {
	if !self.complete || self.hostedOnly || self.relayed > math.MaxInt64 {
		return nil
	}
	count := int64(self.relayed)
	return &count
}

// Preserve hosted reporting only when the read was wholly hosted. Never infer the route or a known zero
// from current storage status, a queued version, a cache hit or the legacy counter.
func (self *mcpEvsReadResponses) meter(ctx context.Context, call *McpCall, info *sidecar.EvsFileInfo, size int64, report mcpEvsReadReport, result *McpResult) {
	if self == nil {
		if info.Offline == nil && info.Queued == nil && mcpEvsStoreMetered(call) {
			McpMeter(ctx, size)
		}
		return
	}
	if report.complete && report.hostedOnly && report.relayed == 0 && info.Offline == nil && info.Queued == nil {
		McpMeter(ctx, size)
		return
	}
	result.stateLock.Lock()
	defer result.stateLock.Unlock()
	result.evsRead = &report
}

// A read of one path's version into the result: its bytes held to the settings' bound, its trust by its push's
// provenance (mcpEvsTrust), and for an untrusted version the run tainted first and its content fenced then. The
// resource of the path is named for an over-limit result.
func (self *mcpEvsReadResponses) read(ctx context.Context, call *McpCall, repo McpEvsRepo, ref *sidecar.SearchHitRef, hit string, result *McpResult) (*mcpEvsReadOut, error) {
	if self == nil {
		self, _ = ctx.Value(mcpEvsReadProfileKey{}).(*mcpEvsReadResponses)
	}
	repoId, path := ref.RepoId, ref.Path
	network, ok := mcpToolNetworkOf(call)
	if !ok {
		return nil, errMcpNoToolNetwork
	}
	identity := network.Identity()
	if identity == nil {
		return nil, errMcpUnenrolled
	}
	result.SetSource("evs:" + repoId.String())
	runId := call.RunId
	ctx = sidecar.WithEvsReadContext(ctx, &sidecar.EvsReadContext{Purpose: sidecar.RecordReadPurposeRead, RunId: &runId})
	// read only up to the limit, never the whole file (owner decision 815): a file past it is refused by its sealed
	// size before any of it is read, and the buffer takes no byte past it besides
	limit := call.Session.server.settings.Mcp.ResourceByteCount
	content := &mcpLimitedBuffer{limit: limit}
	// on Community never waiting for an absent holder: the cache's version, or EVS_HOLDER_OFFLINE at once
	args := &sidecar.EvsReadArgs{Path: path, Version: ref.Version, Provenance: true, MaxByteCount: limit, NoWait: true}
	if ref.RefName != "" {
		args.RefName = []byte(ref.RefName)
	}
	// Main's newest version shows this device's queued change first. A named
	// ref reads its head. Keep the observation local until the hit checks pass.
	info, report, err := self.fetch(ctx, repo, args, content, ref.RefName == "")
	if err != nil {
		if content.over || errors.Is(err, sidecar.ErrEvsReadTooLarge) {
			return nil, errMcpEvsTooLarge
		}
		var dropped *sidecar.EvsDroppedError
		if errors.As(err, &dropped) {
			// EVS_DROPPED, naming the drop by its id and signer in the answer's data (§16.5)
			return nil, mcpEvsDroppedError(&dropped.Drop)
		}
		switch {
		case hit != "":
			return nil, mcpEvsError(err)
		case ref.Version != 0 && errors.Is(err, sidecar.ErrEvsPathAbsent):
			return nil, errMcpEvsNoVersion
		}
		return nil, mcpEvsAbsentError(ctx, call, repo, &sidecar.EvsPlace{RepoId: repoId, Ref: ref.RefName, Path: path}, err)
	}
	if hit != "" {
		current, err := mcpHitOfKind(call, hit, sidecar.IndexDocFile)
		if err != nil {
			return nil, err
		}
		if *current != *ref {
			return nil, errMcpHitUnknown
		}
	}
	uri := McpEvsUri(repoId, path) + "?network=" + call.NetworkId.String() + "&version=" + strconv.FormatUint(info.Version, 10)
	if ref.RefName != "" && hit != "" {
		if info.RefId != ref.RefId || info.Version != ref.Version {
			return nil, errMcpHitUnknown
		}
		uri += "&hit=" + url.QueryEscape(hit)
	}
	if info.Queued != nil {
		// a queued change has no version to pin: the path's own resource reads it while it waits
		uri = McpEvsUri(repoId, path)
	}
	if ref.RefName == "" || hit != "" {
		// a resource's address names no branch
		result.SetResource(uri)
	}
	// the cache's copy names its holder (§16.5's offline row)
	result.SetOffline(info.Offline)
	self.meter(ctx, call, info, int64(content.buffer.Len()), report, result)
	places := call.evsPlaces()
	out := &mcpEvsReadOut{Held: info.Held,
		Repo:          places.Repo(repoId),
		Path:          places.File(sidecar.EvsPlace{RepoId: repoId, Ref: ref.RefName, Path: path}),
		Version:       info.Version,
		CommitVersion: info.CommitVersion,
		SignerId:      info.SignerSidecarId.String(),
		Time:          call.timeZone().TimeText(info.Time),
		Size:          info.Size,
		Encoding:      "utf-8",
		Versioning:    mcpEvsVersioningName(info.Versioning),
		State:         "kept",
	}
	if info.PushId != (sidecar.Id{}) {
		out.PushId = info.PushId.String()
	}
	if drop := info.Drop; drop != nil {
		// a pending drop's version reads, with its drop named and a warning (§16.5's format-2 text)
		out.State = sidecar.EvsVersionStateDropPending
		out.DropId, out.DropSignerId = drop.DropId.String(), drop.SignerSidecarId.String()
		out.NotBefore = call.timeZone().TimeText(drop.NotBefore)
		out.Warning = mcpEvsDropPendingWarning
	}
	if queued := info.Queued; queued != nil {
		// This device's own change has no version, signer or time from the holder. It reads untrusted even if it
		// carries a limited-use mark from the queue.
		out.State, out.QueueId = mcpEvsQueuedState, queued.QueueId.String()
		out.SignerId, out.Time = identity.SidecarId.String(), ""
	}
	text := content.buffer.String()
	if !utf8.ValidString(text) {
		out.Encoding = "base64"
		text = base64.StdEncoding.EncodeToString(content.buffer.Bytes())
		result.Encoded(content.buffer.Bytes())
	}
	if info.Provenance.MarksLimitedUse() {
		// a version a marked run wrote: the run takes the mark, write-ahead, before these bytes leave the daemon, and only a
		// session whose model calls the router checks gets them (DESIGN-COMPUTE §25.10)
		if err := result.MarkLimitedUse(ctx); err != nil {
			return nil, err
		}
	}
	switch mcpEvsTrust(info, identity.SidecarId) {
	case McpTrustOwn:
	case McpTrustMember:
		result.Member()
	default:
		// taint before data: the run file is fsynced before these bytes leave the daemon (D-MCP-16)
		if err := result.Untrusted(ctx); err != nil {
			return nil, err
		}
		text = result.Fence(text)
	}
	out.Content = text
	return out, nil
}

// A buffer that keeps at most limit bytes and fails the write past them, keeping nothing of it, so the read writing to
// it stops there.
type mcpLimitedBuffer struct {
	buffer bytes.Buffer
	limit  int64
	over   bool
}

func (self *mcpLimitedBuffer) Write(p []byte) (int, error) {
	if self.over || self.limit-int64(self.buffer.Len()) < int64(len(p)) {
		self.over = true
		return 0, errMcpEvsTooLarge
	}
	return self.buffer.Write(p)
}

// What evs_write's versioning off reads of a network (§11.7's refused row): whether the installed state holds a repo
// locked. A network that cannot say refuses off.
type mcpEvsVersioningNetwork interface {
	EvsRepoLocked(repoId sidecar.Id) bool
}

// Whether the installed state holds repoId locked (§8.8's RepoVersioning lock); true while no state is installed.
func (self *mcpSidecarNetwork) EvsRepoLocked(repoId sidecar.Id) bool {
	engine, _ := self.policy()
	if engine == nil {
		return true
	}
	state := engine.State()
	if state == nil {
		return true
	}
	return state.RepoLocked(repoId)
}

// Refuses versioning off where the repo's lock refuses it, or where the network cannot say (§16.5's evs_write row).
func mcpEvsVersioningOffAllowed(network McpEvsNetwork, repoId sidecar.Id) error {
	versioning, ok := network.(mcpEvsVersioningNetwork)
	if !ok || versioning.EvsRepoLocked(repoId) {
		return errMcpEvsVersioning
	}
	return nil
}

// One write or removal of path on base, held to the push basePushId names as its maker unless nil, or on Community on
// the queued change baseQueued names, the W path or, for a shared repo's agent-config file, the outward one, its
// version's setting versioning: "" the path's own, a new path's from its rules, or "on" or "off".
func mcpEvsWrite(ctx context.Context, call *McpCall, repoId sidecar.Id, path string, base uint64, basePushId *sidecar.Id, baseQueued *sidecar.Id, content []byte, remove bool, message string, versioning string, result *McpResult) (*mcpEvsWriteOut, error) {
	network, repo, err := mcpEvsRepoOf(call, repoId)
	if err != nil {
		return nil, err
	}
	if versioning == sidecar.EvsVersioningOff {
		if err := mcpEvsVersioningOffAllowed(network, repoId); err != nil {
			return nil, err
		}
	}
	result.SetSource("evs:" + repoId.String())
	agentLabel := ""
	if agent := call.Session.Agent(); agent != nil {
		agentLabel = agent.Label
	}
	// the session's agent's id here, which the push's provenance seals (owner decision 470); nil for no agent
	agentId := mcpCallAgentId(call)
	// the run's taint as this call finds it, before anything is written: what the push's provenance seals, so a
	// tainted run's words read back untrusted in every run (QD-042). An unbound session's placeholder reads tainted
	tainted := call.Tainted()
	// and its limited_use mark (DESIGN-COMPUTE §25.10), sealed beside the bit; an unbound session's reads marked
	limitedUse := call.LimitedUse()
	shared := mcpEvsShared(network.RepoKind(repoId))
	if shared && !remove {
		// a git ref's message reaches everyone the files do
		for _, text := range [][]byte{content, []byte(message)} {
			matches, err := network.ScanSharedWrite(text)
			if err != nil {
				return nil, errMcpEvsUnchecked
			}
			if 0 < len(matches) {
				return nil, errMcpEvsSecret
			}
		}
	}
	if remove {
		if err := sidecar.EvsRemovesFile(ctx, repo, path); err != nil {
			return nil, mcpEvsError(err)
		}
	}
	if shared && McpAgentConfigPath(call.Session.server.settings.Ingest, path) {
		if baseQueued != nil {
			// the outward action names a version its store holds (CanonicalAction.base_version), never a queued change
			return nil, errMcpEvsQueuedBase
		}
		return mcpEvsWriteOutward(ctx, call, network, repoId, path, base, basePushId, content, remove, message, versioning, agentLabel, agentId, tainted, limitedUse)
	}
	// through Write, which on Community the write queue holds while the holder is away or behind a change waiting
	// (the header's community row); the plan takes the version's setting from this one on its own read of the path
	// (§11.7's choose row)
	write := &sidecar.EvsWriteArgs{Path: path, Remove: remove, AgentId: agentId, Tainted: tainted, LimitedUse: limitedUse}
	if baseQueued != nil {
		write.IfQueued = baseQueued
	} else {
		write.IfBaseVersion, write.IfPushId = &base, basePushId
	}
	var source sidecar.BlobSource
	if !remove {
		source = bytes.NewReader(content)
		write.Content, write.Size, write.Versioning = bytes.NewReader(content), int64(len(content)), versioning
	}
	written, err := repo.Write(ctx, write)
	if err == nil {
		if written.Queued != nil {
			// nothing has reached the holder yet: delivery's push is metered as it goes
			return mcpEvsQueuedOut(written.Queued), nil
		}
		if mcpEvsStoreMetered(call) {
			McpMeter(ctx, int64(len(content)))
		}
		return &mcpEvsWriteOut{Status: "written", Version: written.PathVersion, PushId: written.PushId.String()}, nil
	}
	if !errors.Is(err, sidecar.ErrEvsGitRef) {
		return nil, mcpEvsError(err)
	}
	if baseQueued != nil {
		// a git-mode ref's update queues in the local tier, never behind a file change's queue_id
		return nil, errMcpEvsConflict
	}
	if versioning == sidecar.EvsVersioningOff {
		// git-mode refs refuse versioning off (§11.7's refused row)
		return nil, errMcpEvsVersioning
	}
	if limitedUse {
		// a commit through the local tier carries no limited_use bit yet: nothing is written there (CONN-M13-07)
		return nil, errMcpEvsLimitedUse
	}
	// a git-mode ref: a commit through the local tier on the current tip, while the path is unchanged, its content the
	// same reader the file-mode write took, nil for a removal
	committed, err := repo.WriteAtTip(ctx, &sidecar.EvsWriteAtTipArgs{
		Path: path, BaseVersion: base, BasePushId: basePushId, Content: source, Remove: remove, Message: message,
		AgentLabel: agentLabel, AgentId: agentId, Tainted: tainted,
	})
	if err != nil {
		return nil, mcpEvsError(err)
	}
	if mcpEvsStoreMetered(call) {
		McpMeter(ctx, int64(len(content)))
	}
	return &mcpEvsWriteOut{Status: "written", Version: committed.PathVersion, PushId: committed.PushId.String()}, nil
}

// An agent-config write or delete as an outward action (§16.5): its action, bound to the call's run and agent, and the
// evs effect, sealing the same agent id, through §5.4's gate. A write that names its versioning carries it as field 37
// at version 2, 0 on and 1 off, so an approver that does not know format 2 refuses it (§16.8); one that names none
// keeps the path's own setting and stays at version 1.
func mcpEvsWriteOutward(ctx context.Context, call *McpCall, network McpEvsNetwork, repoId sidecar.Id, path string, base uint64,
	basePushId *sidecar.Id, content []byte, remove bool, message string, versioning string, agentLabel string, agentId *sidecar.Id, tainted bool,
	limitedUse bool) (*mcpEvsWriteOut, error) {
	authorizer, ok := call.Network.(mcpAuthorizer)
	if !ok {
		return nil, errMcpEvsOutward
	}
	kind := sidecar.SidecarActionAgentConfigWrite
	action := &protocol.CanonicalAction{RepoId: repoId.Bytes(), Path: path, BaseVersion: base}
	if remove {
		kind = sidecar.SidecarActionAgentConfigDelete
	} else {
		sum := sha256.Sum256(content)
		action.ContentSha256 = sum[:]
		switch versioning {
		case sidecar.EvsVersioningOn:
			action.Version, action.Versioning = mcpCanonicalActionVersionVersioning, uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		case sidecar.EvsVersioningOff:
			action.Version, action.Versioning = mcpCanonicalActionVersionVersioning, uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
		}
	}
	action.Kind = uint32(kind)
	stored, err := sidecar.NewCanonicalAction(action)
	if err != nil {
		return nil, errMcpEvsOutward
	}
	runId := call.RunId
	sidecarAction, err := sidecar.NewSidecarAction(stored, sidecar.SidecarRiskNormal, sidecar.SidecarRiskNormal, &runId, agentId)
	if err != nil {
		return nil, errMcpEvsOutward
	}
	effect := &sidecar.EvsWriteEffect{
		Path: path, BaseVersion: base, BasePushId: basePushId, Remove: remove, Message: message, AgentLabel: agentLabel,
		AgentId: agentId, Tainted: tainted, LimitedUse: limitedUse, Versioning: versioning,
	}
	if !remove {
		// the call's own bytes, which the gate's effect reads within Authorize
		effect.Content = bytes.NewReader(content)
	}
	sidecarAction.Effect = network.EvsWriteEffect(repoId, effect)
	if sidecarAction.Effect == nil {
		return nil, errMcpEvsUnavailable
	}
	if err := authorizer.Authorize(ctx, sidecarAction, nil); err != nil {
		var pending *sidecar.ApprovalPendingError
		if errors.As(err, &pending) {
			return &mcpEvsWriteOut{Status: "approval_pending", ApprovalId: pending.ApprovalId.String()}, nil
		}
		if offline, ok := sidecar.EvsHolderOfflineOf(err); ok {
			// §16.6's step 3 on Community: no use reserved while the holder is away, and the same call spends it once
			// the holder answers
			return nil, mcpHolderOfflineError(offline)
		}
		return nil, errMcpEvsOutward
	}
	outcome := sidecarAction.Outcome
	call.noteUse(outcome)
	switch {
	case outcome == nil:
		return nil, errMcpEvsUncertain
	case outcome.State == sidecar.ApprovalOutcomeDone:
		pushId, pathVersion, err := sidecar.ParseEvsEffectRef(outcome.EffectRef)
		if err != nil {
			return &mcpEvsWriteOut{Status: "written"}, nil
		}
		if mcpEvsStoreMetered(call) {
			McpMeter(ctx, int64(len(content)))
		}
		return &mcpEvsWriteOut{Status: "written", Version: pathVersion, PushId: pushId.String()}, nil
	case outcome.State == sidecar.ApprovalOutcomeNotDone:
		if offline, ok := sidecar.EvsHolderOfflineOf(outcome.Err); ok {
			// a standing grant's run, which sends nothing while the holder is away
			return nil, mcpHolderOfflineError(offline)
		}
		return nil, errMcpEvsConflict
	}
	if queued, ok := sidecar.EvsEffectQueuedOf(outcome.Err); ok {
		// the holder lost after the Reserve: the push waits in the write queue, the use uncertain until delivered, and
		// the same call answers its outcome then
		return mcpEvsQueuedOut(&queued.Queued), nil
	}
	return nil, errMcpEvsUncertain
}

func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		addEvsTools(catalog)
	})
}

// Registers the evs tools on the installed legacy catalog.
func addEvsTools(catalog *McpCatalog) {
	addFileFind(catalog)
	(*mcpEvsReadResponses)(nil).addTools(catalog)
	catalog.stateLock.Lock()
	defer catalog.stateLock.Unlock()
	catalog.evsRead = catalog.tools["evs_read"].tool
}

func (self *mcpEvsReadResponses) addTools(catalog *McpCatalog) {
	AddTool(catalog, &McpToolSpec[mcpEvsReposIn]{
		Name: "evs_repos",
		Tier: McpTierRead,
		Description: "Lists the repos this sidecar may read in the network, by name, id and kind, and whether it may write each. A repo that holds a password or a key is listed as locked, and no tool opens it. " +
			"Each other repo but the config repo carries url, the ur:// remote git clones and pushes, and ref_mode, git or file, as main's verified head gives it: clone a git repo, read a file repo with evs_read. Either is absent where it cannot be told now. " +
			"store says where the network's store lives, read-only: its mode, its holder and whether it is reachable, the changes waiting for it, and whether it is full.",
		// the listing names repos, each judged by the guard as it is named
		Targets: func(call *McpCall, in *mcpEvsReposIn) ([]McpTarget, error) { return nil, nil },
		Access:  func(call *McpCall, in *mcpEvsReposIn) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *mcpEvsReposIn, result *McpResult) (*mcpEvsReposOut, error) {
		network, ok := call.Network.(McpEvsNetwork)
		if !ok {
			return nil, errMcpEvsUnavailable
		}
		result.SetSource("evs:repos")
		repos, err := mcpEvsRepoRows(call, network)
		if err != nil {
			return nil, err
		}
		out := &mcpEvsReposOut{}
		out.Repos, out.Note = sidecar.PickRepos(repos, in.Query, func(row *mcpEvsRepoOut) (string, string) { return row.Id, row.Repo })
		if state := mcpStorageStatus(call); state != nil {
			out.Store = mcpEvsStoreOf(state, call.timeZone())
		}
		return out, nil
	})

	AddTool(catalog, &McpToolSpec[mcpEvsListIn]{
		Name:        "evs_list",
		Tier:        McpTierRead,
		Description: "Lists a directory of a repo at its newest version: each child's name and kind. The search index's files are named only when asked.",
		Targets: func(call *McpCall, in *mcpEvsListIn) ([]McpTarget, error) {
			place, err := mcpEvsPlace(call, in.Repo, in.Path, true)
			if err != nil || place.RepoId == (sidecar.Id{}) {
				// /evs names repos, each judged by the guard as it is named
				return nil, err
			}
			return []McpTarget{mcpEvsPlaceTarget(call, place, McpRepoList)}, nil
		},
		Access: func(call *McpCall, in *mcpEvsListIn) ([]McpAccess, error) {
			place, err := mcpEvsPlace(call, in.Repo, in.Path, true)
			if err != nil || place.RepoId == (sidecar.Id{}) {
				return nil, err
			}
			return mcpEvsAccess(place.RepoId, protocol.AclAction_ACL_ACTION_READ), nil
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsListIn, result *McpResult) (*mcpEvsListOut, error) {
		place, err := mcpEvsPlace(call, in.Repo, in.Path, true)
		if err != nil {
			return nil, err
		}
		repoId := place.RepoId
		if repoId == (sidecar.Id{}) {
			return mcpEvsRootList(call, result)
		}
		_, repo, err := mcpEvsRepoOf(call, repoId)
		if err != nil {
			return nil, err
		}
		result.Member()
		result.SetSource("evs:" + repoId.String())
		// each file's setting read too (§16.5's format-2 text), and the index's root only when asked
		listed := mcpEvsReadArgs(place)
		listed.Settings, listed.IndexFiles = true, in.IncludeIndex
		listing, err := repo.List(ctx, listed)
		if err != nil {
			return nil, mcpEvsAbsentError(ctx, call, repo, place, err)
		}
		entries := McpGuardOmit(listing.Entries, func(entry *sidecar.EvsListEntry) McpTarget {
			child := *place
			child.Path = mcpEvsJoin(place.Path, string(entry.Name))
			return mcpEvsPlaceTarget(call, &child, McpRepoList)
		})
		places := call.evsPlaces()
		out := &mcpEvsListOut{Repo: places.Repo(repoId), Path: places.File(*place), RepoVersion: listing.HeadVersion, Entries: []*mcpEvsEntryOut{}}
		for _, entry := range entries {
			full := mcpEvsJoin(place.Path, string(entry.Name))
			if !in.IncludeIndex && (full == mcpEvsIndexName || strings.HasPrefix(full, mcpEvsIndexName+"/")) {
				continue
			}
			shown := &mcpEvsEntryOut{Held: entry.Held, Name: string(entry.Name), Kind: mcpEvsEntryKindName(entry.Kind)}
			if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
				shown.Versioning = mcpEvsVersioningName(entry.Versioning)
			}
			out.Entries = append(out.Entries, shown)
		}
		return out, nil
	})

	AddTool(catalog, &McpToolSpec[mcpEvsHistoryIn]{
		Name:        "evs_history",
		Tier:        McpTierRead,
		Description: "Lists a path's versions, newest first: each version's number, its push, its signer, its time and whether it removed the path.",
		Targets: func(call *McpCall, in *mcpEvsHistoryIn) ([]McpTarget, error) {
			place, err := mcpEvsPlace(call, in.Repo, in.Path, false)
			if err != nil {
				return nil, err
			}
			return []McpTarget{mcpEvsPlaceTarget(call, place, McpRepoRead)}, nil
		},
		Access: func(call *McpCall, in *mcpEvsHistoryIn) ([]McpAccess, error) {
			place, err := mcpEvsPlace(call, in.Repo, in.Path, false)
			if err != nil {
				return nil, err
			}
			return mcpEvsAccess(place.RepoId, protocol.AclAction_ACL_ACTION_READ), nil
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsHistoryIn, result *McpResult) (*mcpEvsHistoryOut, error) {
		zone := call.timeZone()
		place, err := mcpEvsPlace(call, in.Repo, in.Path, false)
		if err != nil {
			return nil, err
		}
		repoId := place.RepoId
		_, repo, err := mcpEvsRepoOf(call, repoId)
		if err != nil {
			return nil, err
		}
		result.Member()
		result.SetSource("evs:" + repoId.String())
		history, err := repo.History(ctx, mcpEvsReadArgs(place))
		if err != nil {
			return nil, mcpEvsAbsentError(ctx, call, repo, place, err)
		}
		places := call.evsPlaces()
		out := &mcpEvsHistoryOut{Held: history.Held, Repo: places.Repo(repoId), Path: places.File(*place), RepoVersion: history.HeadVersion,
			Versions: []*mcpEvsVersionOut{}}
		for _, version := range history.Versions {
			state := version.State
			if state == "" {
				state = "kept"
			}
			shown := &mcpEvsVersionOut{
				Version:       version.Version,
				CommitVersion: version.CommitVersion,
				PushId:        version.PushId.String(),
				SignerId:      version.SignerSidecarId.String(),
				Time:          zone.TimeText(version.Time),
				Removed:       version.Removed,
				Versioning:    mcpEvsVersioningName(version.Versioning),
				State:         state,
			}
			if version.DropId != (sidecar.Id{}) {
				// a listed version names its drop, its signer and its window's end (§16.5)
				shown.DropId, shown.DropSignerId = version.DropId.String(), version.DropSignerId.String()
				shown.NotBefore = zone.TimeText(version.DropNotBefore)
			}
			out.Versions = append(out.Versions, shown)
		}
		return out, nil
	})

	addMcpTool(catalog, self != nil, &McpToolSpec[mcpEvsReadIn]{
		Name:        "evs_read",
		Tier:        McpTierRead,
		Description: "Reads a file of a repo, its newest version or an older one, or the file a search hit names by its hit id; content a tainted run wrote, or an import brought in from outside, comes back marked untrusted, and reading it taints the run.",
		Targets: func(call *McpCall, in *mcpEvsReadIn) ([]McpTarget, error) {
			ref, err := mcpEvsReadOf(call, in)
			if err != nil {
				return nil, err
			}
			return []McpTarget{mcpEvsReadTarget(call, ref)}, nil
		},
		Access: func(call *McpCall, in *mcpEvsReadIn) ([]McpAccess, error) {
			ref, err := mcpEvsReadOf(call, in)
			if err != nil {
				return nil, err
			}
			return mcpEvsAccess(ref.RepoId, protocol.AclAction_ACL_ACTION_READ), nil
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsReadIn, result *McpResult) (*mcpEvsReadOut, error) {
		// a hit resolves again here: one whose cursor ended since the guard ran opens nothing
		ref, err := mcpEvsReadOf(call, in)
		if err != nil {
			return nil, err
		}
		_, repo, err := mcpEvsRepoOf(call, ref.RepoId)
		if err != nil {
			return nil, err
		}
		return self.read(ctx, call, repo, ref, in.Hit, result)
	})

	AddTool(catalog, &McpToolSpec[mcpEvsDropPreviewIn]{
		Name: "evs_drop_preview",
		Tier: McpTierRead,
		Description: "Asks evs for a dry run of dropping a path's old history: how many versions a drop would list and the bytes it would free. " +
			"With follow it takes in the paths the file had before. It never drops: only a person drops history, at a device. It takes a repo admin's grant and counts against the repo's daily dry runs.",
		// a dry run reads the path's history, so the guard's read rows hold: never a secret repo, the config's
		// contents, the team directory, a mailbox's vault/ or rcpt/ families or the index's files
		Targets: func(call *McpCall, in *mcpEvsDropPreviewIn) ([]McpTarget, error) {
			place, err := mcpEvsWritePlace(call, in.Repo, in.Path, true)
			if err != nil {
				return nil, err
			}
			return []McpTarget{mcpEvsPlaceTarget(call, place, McpRepoRead)}, nil
		},
		// an admin-scoped sidecar's alone (§16.5), as evs's preview route takes an admin's alone (§11.20)
		Access: func(call *McpCall, in *mcpEvsDropPreviewIn) ([]McpAccess, error) {
			place, err := mcpEvsWritePlace(call, in.Repo, in.Path, true)
			if err != nil {
				return nil, err
			}
			return mcpEvsAccess(place.RepoId, protocol.AclAction_ACL_ACTION_ADMIN), nil
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsDropPreviewIn, result *McpResult) (*mcpEvsDropPreviewOut, error) {
		place, err := mcpEvsWritePlace(call, in.Repo, in.Path, true)
		if err != nil {
			return nil, err
		}
		repoId, places := place.RepoId, call.evsPlaces()
		_, repo, err := mcpEvsRepoOf(call, repoId)
		if err != nil {
			return nil, err
		}
		previewer, ok := repo.(mcpEvsDropPreviewRepo)
		if !ok {
			return nil, errMcpEvsUnavailable
		}
		result.SetSource("evs:" + repoId.String())
		preview, err := previewer.DropHistoryPreview(ctx, &sidecar.EvsDropPreviewArgs{Paths: []string{place.Path}, Follow: in.Follow})
		if errors.Is(err, sidecar.ErrEvsDropListMismatch) {
			// the history moved under the walk: evs resolved another count, and nothing else is reported
			return &mcpEvsDropPreviewOut{Repo: places.Repo(repoId), Path: places.File(*place)}, nil
		}
		if err != nil {
			return nil, mcpEvsDropPreviewError(err)
		}
		// a path that was found is judged as the one that was named
		found := []McpTarget{}
		paths := []*mcpEvsDropPreviewPath{}
		for _, lineage := range preview.Lineages {
			dropped := &mcpEvsDropPreviewPath{Path: places.Path(repoId, lineage.Path), Versions: uint64(lineage.DropPath.GetCount())}
			if lineage.LaterPath != "" {
				dropped.LaterPath = places.Path(repoId, lineage.LaterPath)
			}
			paths = append(paths, dropped)
			found = append(found, mcpEvsTarget(call, repoId, McpRepoRead, lineage.Path))
		}
		for _, left := range preview.LeftOut {
			if left.Path != "" {
				found = append(found, mcpEvsTarget(call, repoId, McpRepoRead, left.Path))
			}
		}
		if refusal := McpGuard(found); refusal != nil {
			return nil, refusal
		}
		return &mcpEvsDropPreviewOut{
			Repo: places.Repo(repoId), Path: places.File(*place),
			PreviewId: sidecar.ToolIdTextOf(hex.EncodeToString(preview.PreviewId)), Versions: preview.VersionCount, FreesBytes: preview.FreedBytes,
			SharedBytes: preview.SharedBytes, InlineBytes: preview.InlineBytes, Young: preview.YoungBytes, ListMatch: true,
			Stays: preview.Stays(), Paths: paths,
		}, nil
	})

	writeTargets := func(call *McpCall, repoText string, pathText string, operation McpRepoOperation) ([]McpTarget, error) {
		place, err := mcpEvsWritePlace(call, repoText, pathText, operation == McpRepoDelete)
		if err != nil {
			return nil, err
		}
		return []McpTarget{mcpEvsPlaceTarget(call, place, operation)}, nil
	}
	writeAccess := func(call *McpCall, repoText string, pathText string, operation McpRepoOperation) ([]McpAccess, error) {
		place, err := mcpEvsWritePlace(call, repoText, pathText, operation == McpRepoDelete)
		if err != nil {
			return nil, err
		}
		return mcpEvsAccess(place.RepoId, protocol.AclAction_ACL_ACTION_WRITE), nil
	}

	AddTool(catalog, &McpToolSpec[mcpEvsWriteIn]{
		Name:   "evs_write",
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Writes a file of a repo on the version it was read at, as one signed push; a shared repo's agent-config file is an outward action that waits for approval. " +
			"While the device that holds a Community store is offline the push waits in this device's queue and answers queued with its queue_id, which a later write of the path names as base_queue_id.",
		Targets: func(call *McpCall, in *mcpEvsWriteIn) ([]McpTarget, error) {
			return writeTargets(call, in.Repo, in.Path, McpRepoWrite)
		},
		Access: func(call *McpCall, in *mcpEvsWriteIn) ([]McpAccess, error) {
			return writeAccess(call, in.Repo, in.Path, McpRepoWrite)
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsWriteIn, result *McpResult) (*mcpEvsWriteOut, error) {
		switch in.Versioning {
		case sidecar.EvsVersioningKeepSetting, sidecar.EvsVersioningOn, sidecar.EvsVersioningOff:
		default:
			return nil, mcpArgumentsRefused(`"versioning" is on or off, or left out.`)
		}
		baseQueued, err := mcpEvsQueueBase(in.BaseQueueId, in.BaseVersion)
		if err != nil {
			return nil, err
		}
		basePushId, err := mcpEvsPushBase(in.BasePushId, in.BaseVersion)
		if err != nil {
			return nil, err
		}
		place, err := mcpEvsWritePlace(call, in.Repo, in.Path, false)
		if err != nil {
			return nil, err
		}
		return mcpEvsWritten(call, place)(mcpEvsWrite(ctx, call, place.RepoId, place.Path, in.BaseVersion, basePushId, baseQueued, []byte(in.Content), false, in.Message, in.Versioning, result))
	})

	AddTool(catalog, &McpToolSpec[mcpEvsDeleteIn]{
		Name:   "evs_delete",
		Tier:   McpTierWrite,
		MayAct: true,
		Description: "Removes a file of a repo on the version it was read at, as one signed push; a shared repo's agent-config file is an outward action that waits for approval. " +
			"While the device that holds a Community store is offline the push waits in this device's queue and answers queued with its queue_id.",
		Targets: func(call *McpCall, in *mcpEvsDeleteIn) ([]McpTarget, error) {
			return writeTargets(call, in.Repo, in.Path, McpRepoDelete)
		},
		Access: func(call *McpCall, in *mcpEvsDeleteIn) ([]McpAccess, error) {
			return writeAccess(call, in.Repo, in.Path, McpRepoDelete)
		},
	}, func(ctx context.Context, call *McpCall, in *mcpEvsDeleteIn, result *McpResult) (*mcpEvsWriteOut, error) {
		baseQueued, err := mcpEvsQueueBase(in.BaseQueueId, in.BaseVersion)
		if err != nil {
			return nil, err
		}
		basePushId, err := mcpEvsPushBase(in.BasePushId, in.BaseVersion)
		if err != nil {
			return nil, err
		}
		place, err := mcpEvsWritePlace(call, in.Repo, in.Path, true)
		if err != nil {
			return nil, err
		}
		return mcpEvsWritten(call, place)(mcpEvsWrite(ctx, call, place.RepoId, place.Path, in.BaseVersion, basePushId, baseQueued, nil, true, "", sidecar.EvsVersioningKeepSetting, result))
	})
}

// Each repo that evs_repos names: those the sidecar may read, then the secret ones, locked.
func mcpEvsRepoRows(call *McpCall, network McpEvsNetwork) ([]*mcpEvsRepoOut, error) {
	now := mcpCallNow(call)
	places := call.evsPlaces()
	repos := []*mcpEvsRepoOut{}
	repoIds := McpGuardOmit(network.RepoIds(), func(repoId sidecar.Id) McpTarget {
		return mcpEvsTarget(call, repoId, McpRepoName, "")
	})
	rows := map[sidecar.Id]*mcpEvsRepoOut{}
	kinds := map[sidecar.Id]protocol.RepoKind{}
	for _, repoId := range repoIds {
		readable, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, mcpEvsAccess(repoId, protocol.AclAction_ACL_ACTION_READ)[0].Resource, now)
		if !installed {
			return nil, errMcpNoPolicy
		}
		if !readable.Allowed {
			continue
		}
		writable, _ := network.Allow(protocol.AclAction_ACL_ACTION_WRITE, mcpEvsAccess(repoId, protocol.AclAction_ACL_ACTION_WRITE)[0].Resource, now)
		kind := network.RepoKind(repoId)
		row := &mcpEvsRepoOut{Repo: places.Repo(repoId), Path: places.Path(repoId, ""), Id: sidecar.ToolIdText(repoId), Kind: mcpRepoKindName(kind), Write: writable.Allowed}
		repos = append(repos, row)
		if sidecar.EvsRepoKindHasRemote(kind) {
			rows[repoId] = row
			kinds[repoId] = kind
		}
	}
	// the remotes of the rows named above, the config repo's and an unreadable repo's never asked
	if len(kinds) != 0 {
		for repoId, remote := range network.EvsRepoRemotes(kinds) {
			if row, ok := rows[repoId]; ok {
				row.Url, row.RefMode = remote.Url, remote.RefMode
			}
		}
	}
	for _, repoId := range network.RepoIds() {
		if network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_SECRET {
			repos = append(repos, &mcpEvsRepoOut{Repo: places.Repo(repoId), Id: sidecar.ToolIdText(repoId), Kind: mcpRepoKindName(protocol.RepoKind_REPO_KIND_SECRET), Locked: true})
		}
	}
	return repos, nil
}

// The entries of /evs: the repositories, as evs_repos names them.
func mcpEvsRootList(call *McpCall, result *McpResult) (*mcpEvsListOut, error) {
	network, ok := call.Network.(McpEvsNetwork)
	if !ok {
		return nil, errMcpEvsUnavailable
	}
	repos, err := mcpEvsRepoRows(call, network)
	if err != nil {
		return nil, err
	}
	result.SetSource("evs:repos")
	out := &mcpEvsListOut{Path: call.evsPlaces().File(sidecar.EvsPlace{}), Entries: []*mcpEvsEntryOut{}}
	for _, repo := range repos {
		entry := &mcpEvsEntryOut{Name: repo.Repo, Kind: "repo"}
		if repo.Locked {
			entry.Kind = "locked repo"
		}
		out.Entries = append(out.Entries, entry)
	}
	return out, nil
}

// A directory's path and a child's name joined.
func mcpEvsJoin(directory string, name string) string {
	if directory == "" {
		return name
	}
	return directory + "/" + name
}
