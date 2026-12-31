//go:build !ios_extension && !sidecar_http

// The evs tools in process (DESIGN-COMPUTE §7.5's evs_* row; DESIGN §16.5, §16.6; R-HARN-8, I-7, I-9, D-MCP-16,
// D-MCP-17; HARN-M11-06): evs_repos, evs_list, evs_history and evs_read at R, evs_write and evs_delete at W, O for a
// shared repo's agent-config files, as MCP's tools of the same names (mcp/tools_evs.go) on every leg the Harness runs,
// with the same arguments, results, tiers and refusals. What the Harness does in MCP's framework's place:
//
//	guard      every call names what it reaches to harnessGuard (harness_guard.go) before anything is read: never a
//	           secret repo, the config's contents, the team directory, the search index's files, approved-recipient
//	           records, a mailbox's vault/ family, a vault's harness/ config, nor a write under an agents' inbox
//	           (§20.4). A listing omits refused items and names the index's files only when asked (include_index)
//	allow      §8's local allow of read, or write, on the repo for the sidecar the Harness runs on
//	reads      over EvsRepo with the read's purpose and the call's run in its context, so an owner-bound repo's
//	           receipt gate holds as it does for MCP (EVS1-M3-01's gate, D-MCP-18); a file only up to the most a result
//	           holds, MCP's ResourceByteCount capped at ResultByteCount (256 KiB), never the whole file: one past it is
//	           refused by its sealed size before any of it is read, answering the result's own "narrow the call"
//	           (owner decision 815)
//	offline    on Community, where another device holds the network's store and is away, a read of what this
//	           device's cache lacks answers at once EVS_HOLDER_OFFLINE naming the holder, the record tools' as well
//	           (D-HARN-17; MCP's NoWait, D-MCP-36). Where the agent's calls may become jobs an evs_read of it waits
//	           for the store instead, holding its call alone, on Community and hosted alike (K-28; §34.6)
//	queue      a write goes through EvsRepo.Write, which on Community queues it while that device is away or behind a
//	           change already waiting (R-HARN-13): it answers status queued with its queue_id, which a later write of the
//	           path names as base_queue_id, and evs_read of the newest version reads it back, untrusted while it waits.
//	           An approved import's write never queues, since it would outlive the one run it was approved for
//	trust      by the version's push's sealed provenance (EvsFileInfo.Provenance): untrusted where a tainted run wrote
//	           it, an import brought it in, its agent's signature was refused, or the read gives none, and reading it
//	           taints the run, write-ahead, before its bytes are in the result, fenced (DESIGN §16.6); else own for this
//	           sidecar's version, member for another's
//	writes     a push sealing the run's tainted bit as the call reads it and the agent's id, its registered name the
//	           commit's label; a file-mode ref by path CAS on base_version, a git-mode ref through the local tier's
//	           WriteAtTip, which the phone and browser legs answer EVS_GIT_REF. A call that names base_push_id beside it
//	           is held to that push's version alone: after an import the store may hold another device's version of the
//	           same number
//	outward    a write or delete of an agent-config file (SidecarIngestSettings.AgentConfigPaths) in a shared repo is
//	           O: the tool's before-hook builds the action through NewCanonicalAction and HarnessRun.Authorize waits
//	           on approval_pending until a person decides, the evs effect pushing once the gate reserves its use
//	secrets    a shared repo's write whose content the redactor's scan matches is refused (R-MCP-5)
//
// evs_drop_preview is MCP's alone: the Harness's local profile reaches no admin's dry run. The enclave profile's
// reach and the private mark on a read of the mailbox or a vault file are HARN-M14-06's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The tools' names, MCP's.
const (
	HarnessToolEvsRepos   = "evs_repos"
	HarnessToolEvsList    = "evs_list"
	HarnessToolEvsHistory = "evs_history"
	HarnessToolEvsRead    = "evs_read"
	HarnessToolEvsWrite   = "evs_write"
	HarnessToolEvsDelete  = "evs_delete"
)

// The tools' descriptions, MCP's text: fixed by the build.
const (
	harnessEvsReposDescription   = "Lists the repos this sidecar may read in the network, by name, id and kind, and whether it may write each. A repo that holds a password or a key is listed as locked, and no tool opens it. Each other repo but the config repo carries url, the ur:// remote git clones and pushes, and ref_mode, git or file, as main's verified head gives it: a change in a git repo is yours alone until git pushes it, and one in a file repo is saved as it is written. Either is absent where it cannot be told now."
	harnessEvsListDescription    = "Lists a directory of a repo at its newest version: each child's name and kind. The search index's files are named only when asked."
	harnessEvsHistoryDescription = "Lists a path's versions, newest first: each version's number, its push, its signer, its time and whether it removed the path."
	harnessEvsReadDescription    = "Reads a file of a repo, its newest version or an older one, or the file a search hit names by its hit id; content a tainted run wrote, or an import brought in from outside, comes back marked untrusted, and reading it taints the run."
	harnessEvsWriteDescription   = "Writes a file of a repo on the version it was read at, as one signed push; a shared repo's agent-config file is an outward action that waits for approval. While the device that holds a Community store is offline the push waits in this device's queue and answers queued with its queue_id, which a later write of the path names as base_queue_id."
	harnessEvsDeleteDescription  = "Removes a file of a repo on the version it was read at, as one signed push; a shared repo's agent-config file is an outward action that waits for approval."
)

// The tools' argument schemas, MCP's arguments but network, which the Harness's own network fixes.
var (
	harnessEvsReposSchema = []byte(`{"type":"object","properties":{},"additionalProperties":false}`)
	harnessEvsListSchema  = []byte(`{"type":"object","properties":{` +
		`"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"A directory, as /evs/<repo>/<path> or inside repo; empty for the root."},` +
		`"include_index":{"type":"boolean","description":"Names the search index's files too."}},` +
		`"additionalProperties":false}`)
	harnessEvsHistorySchema = []byte(`{"type":"object","properties":{` +
		`"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The file, as /evs/<repo>/<path> or inside repo."}},` +
		`"required":["path"],"additionalProperties":false}`)
	harnessEvsReadSchema = []byte(`{"type":"object","properties":{` +
		`"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The file, as /evs/<repo>/<path> or inside repo."},` +
		`"version":{"type":"integer","minimum":0,"description":"An older version of the path, 0 the newest."},` +
		`"hit":{"type":"string","description":"A file's search hit, its hit_id, in place of repo, path and version."}},` +
		`"additionalProperties":false}`)
	harnessEvsWriteSchema = []byte(`{"type":"object","properties":{` +
		`"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The file, as /evs/<repo>/<path> or inside repo."},` +
		`"content":{"type":"string","description":"The file's new content."},` +
		`"base_version":{"type":"integer","minimum":0,"description":"The path's version the content was made on, 0 for a path that does not stand."},` +
		`"base_push_id":{"type":"string","description":"The push_id read with base_version, which tells that version from another device's of the same number."},` +
		`"base_queue_id":{"type":"string","description":"In place of a version, with base_version 0: the queue_id of the queued change the content was made on."},` +
		`"message":{"type":"string","description":"A git-mode ref's commit message."},` +
		`"versioning":{"type":"string","enum":["on","off"],"description":"Omitted, the path's own."}},` +
		`"required":["path","content","base_version"],"additionalProperties":false}`)
	harnessEvsDeleteSchema = []byte(`{"type":"object","properties":{` +
		`"repo":{"type":"string","description":"The repo's name or id."},` +
		`"path":{"type":"string","description":"The file, as /evs/<repo>/<path> or inside repo."},` +
		`"base_version":{"type":"integer","minimum":0,"description":"The path's version the removal was made on."},` +
		`"base_push_id":{"type":"string","description":"The push_id read with base_version, which tells that version from another device's of the same number."},` +
		`"base_queue_id":{"type":"string","description":"In place of a version, with base_version 0: the queue_id of the queued change the removal was made on."}},` +
		`"required":["path","base_version"],"additionalProperties":false}`)
)

// The ref every tool reads and writes: §16.2's tools write main.
const harnessEvsMainRef = "main"

// The search index's directory on a file-mode ref (§11.14), whose names evs_list gives only when asked.
const harnessEvsIndexName = ".ur-index"

// CanonicalAction's version that carries field 37, format 2's versioning (§16.8).
const harnessCanonicalActionVersionVersioning = 2

// What evs_read and evs_write answer of a change that waits in this device's write queue, MCP's.
const harnessEvsQueuedState = "queued"

// A change of a Git repository that is in the run's working copy, before git commit and git push.
const harnessEvsUnpushedState = "unpushed"

// What a pending drop's version reads with (§16.5), MCP's text.
const harnessEvsDropPendingWarning = "a drop lists this version: from not_before its history is dropped, and it reads no more"

// The evs tools' refusals, each constant, MCP's meaning in the Harness's words.
var (
	errHarnessEvsUnavailable = errors.New("this sidecar holds no evs client for the network yet: the person can run ur status in their own terminal")
	errHarnessEvsPath        = errors.New("path takes a file's path in the repository, as letters/spring.md: evs_list shows what there is")
	errHarnessEvsErased      = errors.New("this version was erased")
	errHarnessEvsAbsent      = errors.New("nothing stands at that path")
	errHarnessEvsConflict    = errors.New("the path moved past base_version: read it again and write on its version")
	errHarnessEvsGitRef      = errors.New("EVS_GIT_REF: the repo's ref is git-mode, and this device has no local tier to commit through")
	errHarnessEvsVersioning  = errors.New("versioning off is refused here: in a locked repo or on a git-mode ref every version is kept")
	errHarnessEvsLost        = errors.New("this version's content was lost with the server that held it: read another version of the path, or write the file again")
	errHarnessEvsProvisional = errors.New("this version's content has not come back yet: the project's history is still returning to the server")
	errHarnessEvsCollected   = errors.New("this version was replaced and is versionless, so evs keeps none of its content: read the path's newest version")
	errHarnessEvsDropped     = errors.New("EVS_DROPPED: this version's history was dropped, so nothing of it is read")
	errHarnessEvsSecret      = errors.New("the content holds what reads as a secret, which a shared repo never takes: write it to your vault, or leave it out")
	errHarnessEvsUnchecked   = errors.New("your person's redaction list cannot be read now, so nothing is written to a shared repo: tell them, and write it to your vault meanwhile")
	errHarnessEvsTooLarge    = errors.New("the file is past what a read in the Harness holds: the person can read it with ur evs in their own terminal")
	errHarnessEvsOutward     = errors.New("this write is outward and could not go through the gate")
	errHarnessEvsUncertain   = errors.New("the write's outcome is not known yet: send the same call again")
	errHarnessEvsReceipt     = errors.New("this repo's owner reads a receipt of every read first, and this device cannot deposit one now")
	errHarnessEvsTipMoved    = errors.New("the repo's tip moved on each of this device's tries while the path stood still: send the same call again")
	errHarnessEvsStale       = errors.New("the repo's head moved past this read on each of this device's tries: send the same call again")
	errHarnessEvsGitRefused  = errors.New("the repo's ref refused the commit")
	errHarnessEvsUnchanged   = errors.New("the write changes nothing: the path holds that content already, or a removal names a path the ref lacks")
	errHarnessEvsInvalid     = errors.New("the repo takes no such write: content past its file bound, or a name or label it cannot carry")
	errHarnessEvsLimitedUse  = errors.New("this run carries a connected service's limited_use mark, which a commit through the local tier does not carry yet: write the file to a file-mode ref")
	errHarnessEvsPrefixRule  = errors.New("EVS_PREFIX_RULE: the repo's prefix rules hold this path")
	errHarnessEvsVersionArg  = errors.New("versioning is on or off, or omitted for the path's own")
	errHarnessEvsQueueBase   = errors.New("base_queue_id is a queued change's queue_id, with base_version 0")
	errHarnessEvsPushBase    = errors.New("base_push_id is the push_id that evs_read or evs_history gave with base_version")
	errHarnessEvsQueuedBase  = errors.New("an agent-config file's write is outward and is made on a version its store holds, never on a queued change: write it again once the queued change has landed")
)

// EVS_PREFIX_RULE's answers by detail, MCP's.
var errHarnessEvsPrefixRules = map[string]error{
	"refused":     errors.New("EVS_PREFIX_RULE (refused): the repo's prefix rules do not give this device the path"),
	"pending":     errors.New("EVS_PREFIX_RULE (pending): a rule set of the repo is not readable on this device yet"),
	"update":      errors.New("EVS_PREFIX_RULE (update): a rule set of the repo needs a later release"),
	"depth":       errors.New("EVS_PREFIX_RULE (depth): too many ignored versions lie over the path"),
	"unavailable": errors.New("EVS_PREFIX_RULE (unavailable): the version the rules allow is gone from evs and this device holds no copy"),
	"base":        errors.New("EVS_PREFIX_RULE (base): a new shared branch holds a file outside this device's prefixes"),
	"tag":         errors.New("EVS_PREFIX_RULE (tag): a tag reaches a file outside this device's prefixes"),
	"merge":       errors.New("EVS_PREFIX_RULE (merge): the merge brings files into this shared branch that this device may not change there: push it as a new branch or to a branch of your own, or merge this branch into main"),
}

// Registers the six tools.
func init() {
	registerHarnessDesignTool(HarnessToolEvsRepos, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsRepos, description: harnessEvsReposDescription,
			schema: harnessEvsReposSchema, tier: HarnessToolTierRead, execute: harnessEvsRepos}
	})
	registerHarnessDesignTool(HarnessToolEvsList, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsList, description: harnessEvsListDescription,
			schema: harnessEvsListSchema, tier: HarnessToolTierRead, execute: harnessEvsList}
	})
	registerHarnessDesignTool(HarnessToolEvsHistory, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsHistory, description: harnessEvsHistoryDescription,
			schema: harnessEvsHistorySchema, tier: HarnessToolTierRead, execute: harnessEvsHistoryCall}
	})
	registerHarnessDesignTool(HarnessToolEvsRead, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsRead, description: harnessEvsReadDescription,
			schema: harnessEvsReadSchema, tier: HarnessToolTierRead, execute: harnessEvsReadCall}
	})
	registerHarnessDesignTool(HarnessToolEvsWrite, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsWrite, description: harnessEvsWriteDescription,
			schema: harnessEvsWriteSchema, tier: HarnessToolTierWrite, runTier: harnessEvsWriteTier,
			outward: harnessEvsWriteOutward, execute: harnessEvsWriteCall}
	})
	registerHarnessDesignTool(HarnessToolEvsDelete, func(harness *Harness) *harnessDesignTool {
		return &harnessDesignTool{harness: harness, name: HarnessToolEvsDelete, description: harnessEvsDeleteDescription,
			schema: harnessEvsDeleteSchema, tier: HarnessToolTierWrite, runTier: harnessEvsWriteTier,
			outward: harnessEvsWriteOutward, execute: harnessEvsWriteCall}
	})
}

// A path a call names: names joined by /, none empty, "" the root alone where root is allowed. No name is . or .., which
// a clone could not hold and which ur refuses in its own paths (harness_ur_paths.go).
func harnessEvsPath(path string, root bool) (string, error) {
	if path == "" {
		if root {
			return "", nil
		}
		return "", errHarnessEvsPath
	}
	if !utf8.ValidString(path) {
		return "", errHarnessEvsPath
	}
	for _, name := range strings.Split(path, "/") {
		if name == "" || name == "." || name == ".." {
			return "", errHarnessEvsPath
		}
	}
	return path, nil
}

// A directory's path and a child's name joined.
func harnessEvsJoin(directory string, name string) string {
	if directory == "" {
		return name
	}
	return directory + "/" + name
}

// A repo kind's name: general, record, config, directory, team_record, mailcfg, vault, mailbox or secret.
func harnessRepoKindName(kind protocol.RepoKind) string {
	return strings.TrimPrefix(strings.ToLower(kind.String()), "repo_kind_")
}

// Whether a repo is shared: one its owner's devices alone do not read, so not vault, mailbox or secret.
func harnessEvsShared(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET:
		return false
	}
	return true
}

// The guard's target of a call reaching repoId's path by operation, at the network's state: a general repo's rcpt/
// family judged by a complete view of mailcfg, and its inbox/ by whether it is the Team inbox.
func harnessEvsTarget(ctx context.Context, network harnessDesignNetwork, repoId Id, operation harnessRepoOperation, path string) harnessGuardTarget {
	kind := network.RepoKind(repoId)
	target := harnessGuardTarget{Kind: harnessTargetRepo, RepoKind: kind, Operation: operation, Ref: harnessEvsMainRef, Path: path}
	if kind == protocol.RepoKind_REPO_KIND_GENERAL && (harnessGuardRecipientPath(path) || MailAgentGroupPath(path)) {
		inboxes, err := network.MailGroupInboxes(ctx)
		target.OrdinaryFileRepo = err == nil && inboxes != nil && !inboxes[repoId]
	}
	if kind == protocol.RepoKind_REPO_KIND_GENERAL && harnessGuardAgentsInboxPath(path) {
		target.TeamInbox = network.AgentsInboxRepo(repoId)
	}
	return target
}

// The network's repo calls for repoId, refused where it holds no evs client.
func harnessEvsRepoOf(network harnessDesignNetwork, repoId Id) (harnessEvsRepo, error) {
	repo := network.EvsRepo(repoId)
	if repo == nil {
		return nil, errHarnessEvsUnavailable
	}
	return repo, nil
}

// EVS_HOLDER_OFFLINE as the evs and record tools answer it (D-HARN-17; MCP's meaning, D-MCP-36): on Community another
// device holds the network's store and cannot be reached, and the call needs what this device's cache lacks, so it
// answers at once rather than wait out the holder, naming the holder by its config device name, quoted, and its
// sidecar_id, and never a path (I-13). The same call answers once the holder is back. Unwrap gives the store's own
// *EvsHolderOfflineError. A holder that is there, and that a repo has yet to leave for the hosted store, is not said to be
// offline (EvsHolderOfflineError.Moving).
type harnessHolderOfflineError struct {
	offline *EvsHolderOfflineError
}

// The code, the holder and what to do.
func (self *harnessHolderOfflineError) Error() string {
	if self.offline.Moving && self.offline.HolderId == (Id{}) {
		// the hosted store alone says so, which knows no holder
		return EvsHolderOfflineCode + ": the repo is still moving to the hosted store: send the same call again once it is there"
	}
	holder := "sidecar " + self.offline.HolderId.String()
	if self.offline.Holder != "" {
		holder = strconv.Quote(self.offline.Holder) + " (" + holder + ")"
	}
	if self.offline.Moving {
		return EvsHolderOfflineCode + ": the repo is still moving to the hosted store from " + holder +
			", which does not serve it to this device: send the same call again once the repo has moved"
	}
	return EvsHolderOfflineCode + ": the device that holds this network's store, " + holder +
		", is offline, and this device's cache does not hold what the call needs: send the same call again once it is back"
}

// The store's own error, for errors.Is(err, ErrEvsHolderOffline) and EvsHolderOfflineOf.
func (self *harnessHolderOfflineError) Unwrap() error {
	return self.offline
}

// err's holder-offline answer naming the holder, and false for any other error.
func harnessHolderOfflineOf(err error) (error, bool) {
	var answered *harnessHolderOfflineError
	if errors.As(err, &answered) {
		return answered, true
	}
	offline, ok := EvsHolderOfflineOf(err)
	if !ok {
		return nil, false
	}
	return &harnessHolderOfflineError{offline: offline}, true
}

// An evs error as a tool answers it, by constant text, never a path (I-13); the store's holder away answers its
// offline error naming the holder (D-HARN-17).
func harnessEvsError(err error) error {
	if answer, ok := harnessHolderOfflineOf(err); ok {
		return answer
	}
	var conflict *EvsPathConflictError
	switch {
	case errors.Is(err, ErrHarnessVersionHeld):
		return ErrHarnessVersionHeld
	case errors.As(err, &conflict), errors.Is(err, ErrEvsPathMoved):
		return errHarnessEvsConflict
	case errors.Is(err, ErrEvsGitRef):
		return errHarnessEvsGitRef
	case errors.Is(err, ErrEvsErased):
		return errHarnessEvsErased
	case errors.Is(err, ErrEvsDropped):
		return errHarnessEvsDropped
	case errors.Is(err, ErrEvsCollected):
		return errHarnessEvsCollected
	case errors.Is(err, ErrEvsContentLost):
		return errHarnessEvsLost
	case errors.Is(err, ErrEvsContentProvisional):
		return errHarnessEvsProvisional
	case errors.Is(err, ErrEvsPathAbsent):
		return errHarnessEvsAbsent
	case errors.Is(err, ErrEvsFormatUnsupported):
		return errHarnessEvsVersioning
	case errors.Is(err, ErrEvsReceiptGate):
		return errHarnessEvsReceipt
	case harnessEvsGitTipMoved(err):
		return errHarnessEvsTipMoved
	case errors.Is(err, ErrEvsReadStale):
		return errHarnessEvsStale
	case errors.Is(err, ErrEvsGitOutcomePending):
		return errHarnessEvsUncertain
	case errors.Is(err, ErrEvsGitWriteRefused):
		return errHarnessEvsGitRefused
	case harnessEvsGitUnchanged(err):
		return errHarnessEvsUnchanged
	case errors.Is(err, ErrEvsPrefixRule), errors.Is(err, ErrAclPrefixRule):
		detail := ""
		var evsErr *EvsPrefixRuleError
		var aclErr *AclPrefixRuleError
		switch {
		case errors.As(err, &evsErr):
			detail = string(evsErr.Detail)
		case errors.As(err, &aclErr):
			detail = aclErr.Detail.String()
		}
		if answer, ok := errHarnessEvsPrefixRules[detail]; ok {
			return answer
		}
		return errHarnessEvsPrefixRule
	case errors.Is(err, ErrEvsWriteInvalid):
		return errHarnessEvsInvalid
	}
	if isFile, isDirectory := EvsOtherKind(err); isFile {
		return errHarnessEvsFile
	} else if isDirectory {
		return errHarnessEvsFolder
	}
	return err
}

// A version's setting as the tools name it: on (0), off (1) or index (2), §11.7's.
func harnessEvsVersioningName(versioning uint32) string {
	switch protocol.EvsVersioning(versioning) {
	case protocol.EvsVersioning_EVS_VERSIONING_KEPT:
		return EvsVersioningOn
	case protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS:
		return EvsVersioningOff
	}
	return "index"
}

// An entry kind's name.
func harnessEvsEntryKindName(kind protocol.EvsEntryKind) string {
	return strings.TrimPrefix(strings.ToLower(kind.String()), "evs_entry_")
}

// One repo evs_repos names, MCP's.
type harnessEvsRepoOut struct {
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

// evs_repos' data, MCP's.
type harnessEvsReposOut struct {
	Repos []*harnessEvsRepoOut `json:"repos"`
	// What a query picked of them.
	Note string `json:"note,omitempty"`
}

// evs_list's arguments, MCP's.
type harnessEvsListIn struct {
	Repo         string `json:"repo,omitempty"`
	Path         string `json:"path,omitempty"`
	IncludeIndex bool   `json:"include_index,omitempty"`
	// ls's limit on a path of /evs; nil for every entry
	limit *int
	// what evs_read says of a folder that it lists
	note string
}

// One child a listing names, MCP's.
type harnessEvsEntryOut struct {
	Held       bool   `json:"held,omitempty"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Versioning string `json:"versioning,omitempty"`
}

// evs_list's data, MCP's.
type harnessEvsListOut struct {
	Guidance string `json:"repository_guidance,omitempty"`
	// Absent for /evs, whose entries are the repositories.
	Repo string `json:"repo,omitempty"`
	Path string `json:"path"`
	// The repository's newest version, which is none of a file's.
	RepoVersion uint64                `json:"repo_version,omitempty"`
	Entries     []*harnessEvsEntryOut `json:"entries"`
	// Entries past the limit that the call gave.
	More int `json:"more,omitempty"`
	// Why this is a list, where a read was asked for.
	Note string `json:"note,omitempty"`
}

// evs_history's arguments, MCP's.
type harnessEvsHistoryIn struct {
	Repo string `json:"repo,omitempty"`
	Path string `json:"path"`
}

// One version of a path, MCP's.
type harnessEvsVersionOut struct {
	Version       uint64 `json:"version"`
	CommitVersion uint64 `json:"commit_version"`
	PushId        string `json:"push_id"`
	SignerId      string `json:"signer_id"`
	Time          string `json:"time"`
	Removed       bool   `json:"removed,omitempty"`
	Versioning    string `json:"versioning"`
	State         string `json:"state"`
	DropId        string `json:"drop_id,omitempty"`
	DropSignerId  string `json:"drop_signer_id,omitempty"`
	NotBefore     string `json:"not_before,omitempty"`
}

// evs_history's data, MCP's.
type harnessEvsHistoryOut struct {
	Guidance    string                  `json:"repository_guidance,omitempty"`
	Held        bool                    `json:"held,omitempty"`
	Repo        string                  `json:"repo"`
	Path        string                  `json:"path"`
	RepoVersion uint64                  `json:"repo_version"`
	Versions    []*harnessEvsVersionOut `json:"versions"`
}

// evs_read's arguments, MCP's: repo and path, or a search hit standing for them.
type harnessEvsReadIn struct {
	Repo    string `json:"repo,omitempty"`
	Path    string `json:"path,omitempty"`
	Version uint64 `json:"version,omitempty"`
	Hit     string `json:"hit,omitempty"`
	// what a tool of the workspace takes of the file's bytes, whose answer is returned in their place; nil for all of them
	lines func(name string, content []byte) (string, error)
	// Reads what the network holds, and not the run's working copy: for a write that goes to the network too.
	pushed bool
}

// The lines that a read wants of a file.
type harnessReadLines struct {
	args      *harnessReadArgs
	settings  *HarnessSettings
	documents FileDocuments
}

// The lines wanted of a file of this name, and of a document that holds none its text's (harnessEvsReadIn.lines).
func (self *harnessReadLines) of(name string, content []byte) (string, error) {
	lines, note, err := harnessReadableFile(self.documents, name, bytes.NewReader(content))
	if err != nil {
		return "", err
	}
	text, err := self.args.window(lines, self.settings)
	if err == nil && note != "" {
		text += "\n\n" + note
	}
	return text, err
}

// evs_read's data, MCP's.
type harnessEvsReadOut struct {
	Guidance      string `json:"repository_guidance,omitempty"`
	Held          bool   `json:"held,omitempty"`
	Repo          string `json:"repo"`
	Path          string `json:"path"`
	Version       uint64 `json:"version"`
	CommitVersion uint64 `json:"commit_version"`
	PushId        string `json:"push_id,omitempty"`
	SignerId      string `json:"signer_id"`
	Time          string `json:"time,omitempty"`
	Size          uint64 `json:"size"`
	Encoding      string `json:"encoding"`
	Content       string `json:"content"`
	Versioning    string `json:"versioning"`
	State         string `json:"state"`
	DropId        string `json:"drop_id,omitempty"`
	DropSignerId  string `json:"drop_signer_id,omitempty"`
	NotBefore     string `json:"not_before,omitempty"`
	QueueId       string `json:"queue_id,omitempty"`
	Warning       string `json:"warning,omitempty"`
}

// evs_write's arguments, MCP's.
type harnessEvsWriteIn struct {
	Repo        string `json:"repo,omitempty"`
	Path        string `json:"path"`
	Content     string `json:"content"`
	BaseVersion uint64 `json:"base_version"`
	// the push that made base_version, as evs_read or evs_history gave it: omitted, the number alone holds the write
	BasePushId  string `json:"base_push_id,omitempty"`
	BaseQueueId string `json:"base_queue_id,omitempty"`
	Message     string `json:"message,omitempty"`
	Versioning  string `json:"versioning,omitempty"`
}

// evs_delete's arguments, MCP's.
type harnessEvsDeleteIn struct {
	Repo        string `json:"repo,omitempty"`
	Path        string `json:"path"`
	BaseVersion uint64 `json:"base_version"`
	// As evs_write's.
	BasePushId  string `json:"base_push_id,omitempty"`
	BaseQueueId string `json:"base_queue_id,omitempty"`
}

// evs_write's and evs_delete's data, MCP's.
type harnessEvsWriteOut struct {
	// written, or queued with queue_id and how many changes wait, no version until the store's holder gives one, or unpushed
	// for a change in the run's working copy of a Git repository
	Status string `json:"status"`
	// What was written; absent in a record from before the tools wrote it.
	Repo       string `json:"repo,omitempty"`
	Path       string `json:"path,omitempty"`
	Version    uint64 `json:"version,omitempty"`
	PushId     string `json:"push_id,omitempty"`
	QueueId    string `json:"queue_id,omitempty"`
	QueueCount int    `json:"queue_count,omitempty"`
	// What it changed, from the version it was made on (harness_changed.go).
	Changed string `json:"changed,omitempty"`
}

// The queued change a write names as its base, nil for none: its queue_id, bare or as `queued:<id>`.
func harnessEvsQueueBase(text string, base uint64) (*Id, error) {
	if text == "" {
		return nil, nil
	}
	queueId, ok := ParseEvsQueuedBase(text)
	if !ok {
		parsed, err := ParseId(text)
		if err != nil {
			return nil, errHarnessEvsQueueBase
		}
		queueId = parsed
	}
	if queueId == (Id{}) || base != 0 {
		return nil, errHarnessEvsQueueBase
	}
	return &queueId, nil
}

// The push a write names as the maker of its base version, nil for none: a push_id beside a base_version that stands.
func harnessEvsPushBase(text string, base uint64) (*Id, error) {
	if text == "" {
		return nil, nil
	}
	pushId, err := ParseId(text)
	if err != nil || pushId == (Id{}) || base == 0 {
		return nil, errHarnessEvsPushBase
	}
	return &pushId, nil
}

// A repo whose newest versions read with this device's queued changes over them.
type harnessQueuedReads struct {
	harnessEvsRepo
}

// See harnessQueuedReads.
func (self harnessQueuedReads) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	return self.harnessEvsRepo.ReadQueued(ctx, args, out)
}

// evs_repos: the repos the sidecar may read, by id and kind, and whether it may write each, each but the config repo with
// its url and main's ref mode where they can be told; then the secret repos, locked, as ls /evs shows them.
func harnessEvsRepos(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessToolResult, error) {
	in := &struct {
		// taken and not declared (harnessToolTaken)
		Query string `json:"query"`
	}{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	repos, err := harnessEvsRepoRows(ctx, tool, network)
	if err != nil {
		return nil, err
	}
	out := &harnessEvsReposOut{}
	out.Repos, out.Note = PickRepos(repos, in.Query, func(row *harnessEvsRepoOut) (string, string) { return row.Id, row.Repo })
	result := newHarnessDesignResult(call)
	result.SetSource("evs:repos")
	return result.toolResult(network, out, nil)
}

// Each repo that evs_repos names. See harnessEvsRepos.
func harnessEvsRepoRows(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork) ([]*harnessEvsRepoOut, error) {
	if network.Identity() == nil {
		return nil, errHarnessDesignUnenrolled
	}
	now := tool.now()
	places := tool.places(ctx, network)
	repos := []*harnessEvsRepoOut{}
	repoIds := harnessGuardOmit(network.RepoIds(), func(repoId Id) harnessGuardTarget {
		return harnessEvsTarget(ctx, network, repoId, harnessRepoName, "")
	})
	rows := map[Id]*harnessEvsRepoOut{}
	kinds := map[Id]protocol.RepoKind{}
	for _, repoId := range repoIds {
		readable, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		if !installed {
			return nil, errHarnessDesignNoPolicy
		}
		if !readable.Allowed {
			continue
		}
		writable, _ := network.Allow(protocol.AclAction_ACL_ACTION_WRITE, AclResource{Kind: AclResourceRepo, RepoId: repoId}, now)
		kind := network.RepoKind(repoId)
		row := &harnessEvsRepoOut{Repo: places.Repo(repoId), Path: places.Path(repoId, ""), Id: ToolIdText(repoId), Kind: harnessRepoKindName(kind), Write: writable.Allowed}
		repos = append(repos, row)
		if EvsRepoKindHasRemote(kind) {
			rows[repoId] = row
			kinds[repoId] = kind
		}
	}
	if len(kinds) != 0 {
		for repoId, remote := range network.EvsRepoRemotes(kinds) {
			if row, ok := rows[repoId]; ok {
				row.Url, row.RefMode = remote.Url, remote.RefMode
			}
		}
	}
	for _, repoId := range network.RepoIds() {
		if network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_SECRET {
			repos = append(repos, &harnessEvsRepoOut{Repo: places.Repo(repoId), Id: ToolIdText(repoId), Kind: harnessRepoKindName(protocol.RepoKind_REPO_KIND_SECRET), Locked: true})
		}
	}
	return repos, nil
}

// The place a call names by its repo and path: /evs itself or a repo's root only where isFolder.
func harnessEvsPlaceOf(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork, repo string, path string, isFolder bool) (*EvsPlaces, *EvsPlace, error) {
	places := tool.places(ctx, network)
	place, err := places.Place(repo, path)
	if err != nil {
		return nil, nil, err
	}
	if place.Ref == harnessEvsMainRef {
		place.Ref = ""
	}
	switch {
	case !isFolder && place.RepoId == (Id{}):
		return nil, nil, places.Explained(ErrEvsPlaceRepo, repo, path)
	case !isFolder && place.Path == "":
		return nil, nil, errHarnessEvsPath
	}
	return places, place, nil
}

// The guard's target of a call reaching place by operation.
func harnessEvsPlaceTarget(ctx context.Context, network harnessDesignNetwork, place *EvsPlace, operation harnessRepoOperation) harnessGuardTarget {
	target := harnessEvsTarget(ctx, network, place.RepoId, operation, place.Path)
	if place.Ref != "" {
		target.Ref = place.Ref
	}
	return target
}

// What evs reads of a place.
func (self *EvsPlace) readArgs() *EvsReadArgs {
	args := &EvsReadArgs{Path: self.Path}
	if self.Ref != "" {
		args.RefName = []byte(self.Ref)
	}
	return args
}

// The entries of /evs: the repositories, as evs_repos names them.
func harnessEvsRootList(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, limit *int, note string) (*HarnessToolResult, error) {
	repos, err := harnessEvsRepoRows(ctx, tool, network)
	if err != nil {
		return nil, err
	}
	out := &harnessEvsListOut{Path: evsPlaceRoot, Entries: []*harnessEvsEntryOut{}, Note: note}
	for _, repo := range repos {
		entry := &harnessEvsEntryOut{Name: repo.Repo, Kind: "repo"}
		if repo.Locked {
			entry.Kind = "locked repo"
		}
		out.Entries = append(out.Entries, entry)
	}
	out.cut(limit)
	result := newHarnessDesignResult(call)
	result.SetSource("evs:repos")
	return harnessPlaceAnswer(harnessAnswerFolder)(result.toolResult(network, out, nil))
}

// evs_list: a directory's children at the newest version, the refused ones omitted.
func harnessEvsList(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessToolResult, error) {
	in := &harnessEvsListIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	return in.list(ctx, tool, call, network)
}

// See harnessEvsList.
func (self *harnessEvsListIn) list(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork) (*HarnessToolResult, error) {
	places, place, err := harnessEvsPlaceOf(ctx, tool, network, self.Repo, self.Path, true)
	if err != nil {
		return nil, err
	}
	if place.RepoId == (Id{}) {
		return harnessEvsRootList(ctx, tool, call, network, self.limit, self.note)
	}
	repoId, path := place.RepoId, place.Path
	if err := harnessGuard([]harnessGuardTarget{harnessEvsPlaceTarget(ctx, network, place, harnessRepoList)}); err != nil {
		return nil, err
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(repoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return nil, err
	}
	if harnessPrivateRepo(network.RepoKind(repoId)) {
		if err := call.mark(ctx, HarnessMarkPrivate); err != nil {
			return nil, err
		}
	}
	repo, err := harnessReadRepoOf(ctx, network, repoId)
	if err != nil {
		return nil, err
	}
	result := newHarnessDesignResult(call)
	result.Member()
	result.SetSource("evs:" + repoId.String())
	listed := place.readArgs()
	listed.Settings, listed.IndexFiles = true, self.IncludeIndex
	listing, err := repo.List(ctx, listed)
	listing, err = call.memory().withMadeFolders(*place, listing, err)
	if err != nil {
		return nil, harnessEvsAbsentError(ctx, tool, network, repo, *place, err)
	}
	entries := harnessGuardOmit(listing.Entries, func(entry *EvsListEntry) harnessGuardTarget {
		child := *place
		child.Path = harnessEvsJoin(path, string(entry.Name))
		return harnessEvsPlaceTarget(ctx, network, &child, harnessRepoList)
	})
	out := &harnessEvsListOut{Repo: places.Repo(repoId), Path: places.File(*place), RepoVersion: listing.HeadVersion, Entries: []*harnessEvsEntryOut{}, Note: self.note}
	out.Guidance, err = result.guidance(ctx, network, repo, repoId, place.Ref)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		full := harnessEvsJoin(path, string(entry.Name))
		if !self.IncludeIndex && (full == harnessEvsIndexName || strings.HasPrefix(full, harnessEvsIndexName+"/")) {
			continue
		}
		shown := &harnessEvsEntryOut{Held: entry.Held, Name: string(entry.Name), Kind: harnessEvsEntryKindName(entry.Kind)}
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			shown.Versioning = harnessEvsVersioningName(entry.Versioning)
		}
		out.Entries = append(out.Entries, shown)
	}
	out.cut(self.limit)
	return harnessPlaceAnswer(harnessAnswerFolder)(result.toolResult(network, out, nil))
}

// Keeps limit entries at most, and counts the rest.
func (self *harnessEvsListOut) cut(limit *int) {
	if limit != nil && max(0, *limit) < len(self.Entries) {
		self.More = len(self.Entries) - max(0, *limit)
		self.Entries = self.Entries[:max(0, *limit)]
	}
}

// evs_history: a path's versions, newest first.
func harnessEvsHistoryCall(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessToolResult, error) {
	in := &harnessEvsHistoryIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	places, place, err := harnessEvsPlaceOf(ctx, tool, network, in.Repo, in.Path, false)
	if err != nil {
		return nil, err
	}
	repoId := place.RepoId
	if err := harnessGuard([]harnessGuardTarget{harnessEvsPlaceTarget(ctx, network, place, harnessRepoRead)}); err != nil {
		return nil, err
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(repoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return nil, err
	}
	if harnessPrivateRepo(network.RepoKind(repoId)) {
		if err := call.mark(ctx, HarnessMarkPrivate); err != nil {
			return nil, err
		}
	}
	repo, err := harnessEvsRepoOf(network, repoId)
	if err != nil {
		return nil, err
	}
	result := newHarnessDesignResult(call)
	result.Member()
	result.SetSource("evs:" + repoId.String())
	history, err := repo.History(ctx, place.readArgs())
	if err != nil {
		return nil, harnessEvsAbsentError(ctx, tool, network, repo, *place, err)
	}
	out := &harnessEvsHistoryOut{Held: history.Held, Repo: places.Repo(repoId), Path: places.File(*place), RepoVersion: history.HeadVersion,
		Versions: []*harnessEvsVersionOut{}}
	out.Guidance, err = result.guidance(ctx, network, repo, repoId, place.Ref)
	if err != nil {
		return nil, err
	}
	zone := harnessTimeZoneOf(network)
	for _, version := range history.Versions {
		state := version.State
		if state == "" {
			state = "kept"
		}
		shown := &harnessEvsVersionOut{
			Version:       version.Version,
			CommitVersion: version.CommitVersion,
			PushId:        version.PushId.String(),
			SignerId:      version.SignerSidecarId.String(),
			Time:          zone.TimeText(version.Time),
			Removed:       version.Removed,
			Versioning:    harnessEvsVersioningName(version.Versioning),
			State:         state,
		}
		if version.DropId != (Id{}) {
			shown.DropId, shown.DropSignerId = version.DropId.String(), version.DropSignerId.String()
			shown.NotBefore = zone.TimeText(version.DropNotBefore)
		}
		out.Versions = append(out.Versions, shown)
	}
	return harnessPlaceAnswer(harnessAnswerHistory)(result.toolResult(network, out, nil))
}

// evs_read's file: its repo, path and version as named, or as its hit names them, a file's hit standing alone.
func harnessEvsReadOf(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork, call *HarnessCall, in *harnessEvsReadIn) (*SearchHitRef, error) {
	if in.Hit == "" {
		_, place, err := harnessEvsPlaceOf(ctx, tool, network, in.Repo, in.Path, false)
		if err != nil {
			return nil, err
		}
		return &SearchHitRef{RepoId: place.RepoId, RefName: place.Ref, Path: place.Path, Version: in.Version}, nil
	}
	if in.Repo != "" || in.Path != "" || in.Version != 0 {
		return nil, errHarnessHitAlone
	}
	ref, err := harnessHitOfKind(network, call, in.Hit, IndexDocFile)
	if err != nil {
		return nil, err
	}
	// only a content ref whose name can be guarded may be opened
	if _, err := harnessEvsPath(ref.Path, false); err != nil || ref.RefName == "id:"+ref.RefId.String() {
		return nil, errHarnessHitKind
	}
	return ref, nil
}

// How a version reads by its signer and its push's sealed provenance: untrusted while it is a queued change, where the
// provenance is unknown, or for a tainted run's, an import's or one whose agent signature was refused; else own for this
// sidecar's, member for another's.
func harnessEvsTrust(info *EvsFileInfo, ownSidecarId Id) string {
	provenance := info.Provenance
	switch {
	case info.ContainerRead:
		return harnessDesignTrustUntrusted
	case info.Queued != nil || provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused:
		return harnessDesignTrustUntrusted
	case info.SignerSidecarId == ownSidecarId:
		return harnessDesignTrustOwn
	}
	return harnessDesignTrustMember
}

// The most of a file evs_read reads, and its answer past it: MCP's ResourceByteCount, capped at ResultByteCount, the
// most a result in the Harness holds, past which a read answers the result's own "narrow the call" (owner decision
// 815). A file past that would make a result the Harness refuses whole, so it is read not at all.
func harnessEvsReadLimit(settings *SidecarMcpSettings) (int64, error) {
	if result := int64(settings.ResultByteCount); result < settings.ResourceByteCount {
		return result, errHarnessDesignTooLarge
	}
	return settings.ResourceByteCount, errHarnessEvsTooLarge
}

// A buffer that keeps at most limit bytes and fails the write past them, so the read writing to it stops there.
type harnessLimitedBuffer struct {
	buffer bytes.Buffer
	limit  int64
	over   bool
}

// Keeps p, or fails past the limit, keeping nothing of it, and every write after.
func (self *harnessLimitedBuffer) Write(p []byte) (int, error) {
	if self.over || self.limit-int64(self.buffer.Len()) < int64(len(p)) {
		self.over = true
		return 0, errHarnessEvsTooLarge
	}
	return self.buffer.Write(p)
}

// Whether err says the store could not be reached: another device holds it and is away, nothing answered, or only the
// hosted store's front did. A refusal of the store's own is its answer.
func harnessStoreAway(err error) bool {
	if _, ok := harnessHolderOfflineOf(err); ok {
		return true
	}
	if refusal, ok := EvsErrorOf(err); ok {
		switch refusal.Status {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
		return false
	}
	var transport storeTransportFailure
	return errors.As(err, &transport)
}

// A call that reads what the cache lacks waits on the store alone (K-28): the run and the agent's other calls go on,
// and past its foreground limit it is a job. EVS's own cache, reconnect notification and retry interval serve a holder
// that is another device; a hosted store is asked again at StoreRetryInterval. A stop returns the first error, the
// holder's name in it, with no partial bytes from any read.
func harnessReadForJob(ctx context.Context, job *harnessJob, repo harnessEvsRepo, args *EvsReadArgs, content *harnessLimitedBuffer) (*EvsFileInfo, error) {
	info, err := repo.ReadHead(ctx, args, content)
	if job == nil || !harnessStoreAway(err) || content.over || ctx.Err() != nil {
		return info, err
	}
	away, on := err, "this network's store"
	if offline, ok := harnessHolderOfflineOf(err); ok {
		away = offline
		if holder, ok := EvsHolderOfflineOf(err); ok && holder.Holder != "" {
			on += " on " + strconv.Quote(holder.Holder)
		}
	}
	harness := job.agent.harness
	interval := harness.settings.StoreRetryInterval
	if interval <= 0 {
		interval = DefaultHarnessSettings().StoreRetryInterval
	}
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		for {
			waiting := *args
			waiting.NoWait = false
			content.buffer.Reset()
			info, err = repo.ReadHead(readCtx, &waiting, content)
			if !harnessStoreAway(err) || content.over {
				return
			}
			select {
			case <-readCtx.Done():
				return
			case <-harness.clock.After(interval):
			}
		}
	}()
	wait := &HarnessWait{Row: "K-28", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsCall, On: on,
		RunId: job.agent.run.Id(), AgentId: job.agent.id, CallId: job.call.Id}
	waitErr := harness.Wait(ctx, wait, answered, nil)
	cancel()
	<-answered
	if waitErr != nil || ctx.Err() != nil {
		content.buffer.Reset()
		return nil, away
	}
	return info, err
}

// evs_read: one version of a file, its trust by its push's provenance, an untrusted version tainting the run first.
func harnessEvsReadCall(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessToolResult, error) {
	in := &harnessEvsReadIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	return in.read(ctx, tool, call, network)
}

// See harnessEvsReadCall.
func (self *harnessEvsReadIn) read(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork) (*HarnessToolResult, error) {
	if self.namesFolder(ctx, tool, network) {
		return self.folder(ctx, tool, call, network)
	}
	ref, err := harnessEvsReadOf(ctx, tool, network, call, self)
	if err != nil {
		return nil, err
	}
	target := harnessEvsTarget(ctx, network, ref.RepoId, harnessRepoRead, ref.Path)
	if ref.RefName != "" {
		target.Ref = ref.RefName
	}
	if err := harnessGuard([]harnessGuardTarget{target}); err != nil {
		return nil, err
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(ref.RepoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return nil, err
	}
	if harnessPrivateRepo(network.RepoKind(ref.RepoId)) {
		if err := call.mark(ctx, HarnessMarkPrivate); err != nil {
			return nil, err
		}
	}
	repoOf := harnessReadRepoOf
	if self.pushed {
		repoOf = func(_ context.Context, network harnessDesignNetwork, repoId Id) (harnessEvsRepo, error) {
			return harnessEvsRepoOf(network, repoId)
		}
	}
	repo, err := repoOf(ctx, network, ref.RepoId)
	if err != nil {
		return nil, err
	}
	identity := network.Identity()
	if identity == nil {
		return nil, errHarnessDesignUnenrolled
	}
	result := newHarnessDesignResult(call)
	result.SetSource("evs:" + ref.RepoId.String())
	runId := call.Run().Id()
	ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	// read only up to the most a result holds, never the whole file (owner decision 815): a file past it is refused by
	// its sealed size before any of it is read, and the buffer takes no byte past it besides
	limit, tooLarge := harnessEvsReadLimit(network.Mcp())
	if self.lines != nil {
		// a part is returned, and what it is a part of may be longer than a result
		limit, tooLarge = network.Mcp().ResourceByteCount, errHarnessEvsTooLarge
	}
	content := &harnessLimitedBuffer{limit: limit}
	// First take a verified cache hit or learn which holder is away. Only
	// a job-capable loop can keep trying without holding the whole turn.
	readArgs := &EvsReadArgs{Path: ref.Path, Version: ref.Version, Provenance: true, MaxByteCount: limit, NoWait: true}
	if ref.RefName != "" {
		readArgs.RefName = []byte(ref.RefName)
	}
	info, err := harnessReadForJob(ctx, call.job, harnessQueuedReads{harnessEvsRepo: repo}, readArgs, content)
	if err == nil && call.job != nil {
		// A job may have outlived the local grant it started under.
		if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(ref.RepoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
			return nil, err
		}
	}
	if err != nil {
		if content.over || errors.Is(err, ErrEvsReadTooLarge) {
			return nil, tooLarge
		}
		var dropped *EvsDroppedError
		if errors.As(err, &dropped) {
			return nil, errHarnessEvsDropped
		}
		if self.Hit != "" {
			return nil, harnessEvsError(err)
		}
		if _, isDirectory := EvsOtherKind(err); isDirectory || errors.Is(err, ErrEvsPathAbsent) && call.memory().isMadeFolder(EvsPlace{RepoId: ref.RepoId, Ref: ref.RefName, Path: ref.Path}) {
			return self.folder(ctx, tool, call, network)
		}
		if ref.Version != 0 && errors.Is(err, ErrEvsPathAbsent) {
			return nil, errHarnessEvsNoVersion
		}
		return nil, harnessEvsAbsentError(ctx, tool, network, repo, EvsPlace{RepoId: ref.RepoId, Ref: ref.RefName, Path: ref.Path}, err)
	}
	if self.Hit != "" {
		current, err := harnessHitOfKind(network, call, self.Hit, IndexDocFile)
		if err != nil {
			return nil, err
		}
		if *current != *ref {
			return nil, errHarnessHitUnknown
		}
		if ref.RefName != "" && (info.RefId != ref.RefId || info.Version != ref.Version) {
			return nil, errHarnessHitUnknown
		}
	}
	result.Meter(int64(content.buffer.Len()))
	places, zone := tool.places(ctx, network), harnessTimeZoneOf(network)
	out := &harnessEvsReadOut{Held: info.Held,
		Repo:          places.Repo(ref.RepoId),
		Path:          places.File(EvsPlace{RepoId: ref.RepoId, Ref: ref.RefName, Path: ref.Path}),
		Version:       info.Version,
		CommitVersion: info.CommitVersion,
		SignerId:      info.SignerSidecarId.String(),
		Time:          zone.TimeText(info.Time),
		Size:          info.Size,
		Encoding:      "utf-8",
		Versioning:    harnessEvsVersioningName(info.Versioning),
		State:         "kept",
	}
	if info.PushId != (Id{}) {
		out.PushId = info.PushId.String()
	}
	if drop := info.Drop; drop != nil {
		out.State = EvsVersionStateDropPending
		out.DropId, out.DropSignerId = drop.DropId.String(), drop.SignerSidecarId.String()
		out.NotBefore = zone.TimeText(drop.NotBefore)
		out.Warning = harnessEvsDropPendingWarning
	}
	if queued := info.Queued; queued != nil {
		// this device's own change, which has no version or time from the holder yet
		out.State, out.QueueId = harnessEvsQueuedState, queued.QueueId.String()
		out.SignerId, out.Time = identity.SidecarId.String(), ""
	}
	text := content.buffer.String()
	if self.lines != nil {
		if text, err = self.lines(ref.Path, content.buffer.Bytes()); err != nil {
			return nil, err
		}
	}
	if !utf8.ValidString(text) {
		out.Encoding = "base64"
		text = base64.StdEncoding.EncodeToString(content.buffer.Bytes())
		result.Encoded(content.buffer.Bytes())
	}
	if info.Provenance.MarksLimitedUse() {
		// a version a marked run wrote: this run takes the mark, write-ahead, before these bytes are in the result, so the
		// router holds its calls to the models the rule admits (DESIGN-COMPUTE §25.10; CONN-M13-07)
		if err := call.Run().Mark(ctx, HarnessMarkLimitedUse); err != nil {
			return nil, err
		}
	}
	switch harnessEvsTrust(info, identity.SidecarId) {
	case harnessDesignTrustOwn:
	case harnessDesignTrustMember:
		result.Member()
	default:
		// taint before data: the run file is fsynced before these bytes are in the result (D-MCP-16)
		if err := result.Untrusted(ctx); err != nil {
			return nil, err
		}
		text = result.Fence(text)
	}
	if info.Queued == nil {
		harnessEvsActivity(ctx, call, network, ref.RepoId, ref.RefName, ref.Path, info.Version, 2)
	}
	call.runCounts().read(harnessWrittenChange{place: EvsPlace{RepoId: ref.RepoId, Ref: ref.RefName, Path: ref.Path}})
	out.Content = text
	out.Guidance, err = result.guidance(ctx, network, repo, ref.RepoId, ref.RefName)
	if err != nil {
		return nil, err
	}
	// the UI's view of a read holds its metadata, its content once, in the text the model reads
	details := *out
	details.Content = ""
	details.Guidance = ""
	return harnessPlaceAnswer(harnessAnswerFile)(result.toolResult(network, out, &details))
}

// A result as the answer of a read of this kind (HarnessToolResult.answerKind).
func harnessPlaceAnswer(kind string) func(result *HarnessToolResult, err error) (*HarnessToolResult, error) {
	return func(result *HarnessToolResult, err error) (*HarnessToolResult, error) {
		if result != nil {
			result.answerKind = kind
		}
		return result, err
	}
}

// One evs_write or evs_delete as planned before anything is written: what it reaches, judged by the guard and §8, and
// whether it is the outward case.
type harnessEvsWritePlan struct {
	repoId Id
	path   string
	// both as the answer writes them
	repo string
	file string
	base uint64
	// the push that made base, nil where the call named none (EvsPathWrite.IfPushId)
	basePushId *Id
	baseQueued *Id
	content    []byte
	remove     bool
	message    string
	versioning string
	// a shared repo's agent-config file: O, through HarnessRun.Authorize (§16.5)
	outward bool
	// what stood in the run's working copy before the write, set where it went there
	standing *harnessCopyStanding
}

// The call's plan: its arguments read, the guard and §8's write allow passed, versioning off refused where §11.7
// refuses it, and a shared repo's content scanned for secrets.
func harnessEvsWritePlanOf(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork, args []byte) (*harnessEvsWritePlan, error) {
	in := &harnessEvsWriteIn{}
	remove := tool.name == HarnessToolEvsDelete
	if remove {
		deleteIn := &harnessEvsDeleteIn{}
		if err := harnessDesignArgs(args, deleteIn); err != nil {
			return nil, err
		}
		in.Repo, in.Path, in.BaseVersion, in.BaseQueueId = deleteIn.Repo, deleteIn.Path, deleteIn.BaseVersion, deleteIn.BaseQueueId
		in.BasePushId = deleteIn.BasePushId
	} else if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	switch in.Versioning {
	case EvsVersioningKeepSetting, EvsVersioningOn, EvsVersioningOff:
	default:
		return nil, errHarnessEvsVersionArg
	}
	baseQueued, err := harnessEvsQueueBase(in.BaseQueueId, in.BaseVersion)
	if err != nil {
		return nil, err
	}
	basePushId, err := harnessEvsPushBase(in.BasePushId, in.BaseVersion)
	if err != nil {
		return nil, err
	}
	places := tool.places(ctx, network)
	placeOf := places.Place
	if remove {
		placeOf = places.PlaceWhole
	}
	place, err := placeOf(in.Repo, in.Path)
	if err != nil {
		return nil, err
	}
	switch {
	case place.RepoId == (Id{}):
		return nil, ErrEvsPlaceRepo
	case place.Ref != "" && place.Ref != harnessEvsMainRef:
		return nil, ErrEvsPlaceRef
	case place.Path != "" && EvsPlaceIsFolder(in.Repo, in.Path):
		return nil, ErrEvsPlaceFolder
	}
	path, err := harnessEvsPath(place.Path, false)
	if err != nil {
		return nil, err
	}
	repoId := place.RepoId
	operation := harnessRepoWrite
	if remove {
		operation = harnessRepoDelete
	}
	if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, repoId, operation, path)}); err != nil {
		return nil, err
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(repoId, protocol.AclAction_ACL_ACTION_WRITE)); err != nil {
		return nil, err
	}
	if in.Versioning == EvsVersioningOff && network.EvsRepoLocked(repoId) {
		return nil, errHarnessEvsVersioning
	}
	plan := &harnessEvsWritePlan{repoId: repoId, path: path, repo: places.Repo(repoId), file: places.Path(repoId, path), base: in.BaseVersion, basePushId: basePushId, baseQueued: baseQueued, remove: remove, message: in.Message,
		versioning: in.Versioning}
	if !remove {
		plan.content = []byte(in.Content)
	}
	shared := harnessEvsShared(network.RepoKind(repoId))
	if shared && !remove {
		// a git ref's message reaches everyone the files do
		for _, text := range [][]byte{plan.content, []byte(plan.message)} {
			matches, err := network.ScanSharedWrite(text)
			if err != nil {
				return nil, errHarnessEvsUnchecked
			}
			if 0 < len(matches) {
				return nil, errHarnessEvsSecret
			}
		}
	}
	plan.outward = shared && (harnessAgentConfigPath(network.Ingest(), path) || harnessSkillsOwnPath(network, repoId, path))
	if plan.outward && plan.baseQueued != nil {
		return nil, errHarnessEvsQueuedBase
	}
	return plan, nil
}

// W, or O for a shared repo's agent-config file. A call whose plan is refused runs at W, where Execute answers the
// refusal before anything is written.
func harnessEvsWriteTier(tool *harnessDesignTool, call *HarnessCall, args []byte) string {
	if tool.harness == nil || tool.harness.network == nil {
		return HarnessToolTierWrite
	}
	plan, err := harnessEvsWritePlanOf(context.Background(), tool, tool.harness.network, args)
	if err != nil || !plan.outward {
		return HarnessToolTierWrite
	}
	return HarnessToolTierOutward
}

// A parked approval names a specific version. Recheck read access and the live
// version, and the push that made it, before presenting the effect again. The
// write still compares that version at commit, so a second intervening change
// cannot slip through.
func harnessEvsParkedBase(ctx context.Context, tool *harnessDesignTool, network harnessDesignNetwork, plan *harnessEvsWritePlan) (uint64, *Id, error) {
	if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, plan.repoId, harnessRepoRead, plan.path)}); err != nil {
		return 0, nil, err
	}
	if err := harnessDesignAllow(network, tool.now(), harnessDesignRepoAccess(plan.repoId, protocol.AclAction_ACL_ACTION_READ)); err != nil {
		return 0, nil, err
	}
	repo, err := harnessEvsRepoOf(network, plan.repoId)
	if err != nil {
		return 0, nil, err
	}
	history, err := repo.History(ctx, &EvsReadArgs{Path: plan.path, Fresh: true, NewestLife: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, harnessEvsError(err)
	}
	if history == nil || len(history.Versions) == 0 || history.Versions[0] == nil || history.Versions[0].Ignored {
		return 0, nil, errHarnessEvsConflict
	}
	if history.Versions[0].Removed {
		return 0, nil, nil
	}
	return history.Versions[0].Version, evsNamedPush(history.Versions[0].PushId), nil
}

// The agent-config write's action, bound to the run and agent by HarnessRun.Authorize, and the evs effect, sealing the
// same agent id and the run's taint as the call reads it. A write that names its versioning carries it as field 37 at
// version 2 (§16.8).
func harnessEvsWriteOutward(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (*HarnessAuthorizeRequest, error) {
	plan, err := harnessEvsWritePlanOf(ctx, tool, network, args)
	if err != nil {
		return nil, err
	}
	if !plan.outward {
		return nil, ErrHarnessToolUngated
	}
	if plan.remove {
		// before the person is asked for a deletion that wouldn't be done
		repo, err := harnessEvsRepoOf(network, plan.repoId)
		if err != nil {
			return nil, err
		}
		if err := EvsRemovesFile(ctx, repo, plan.path); err != nil {
			return nil, harnessEvsError(err)
		}
	}
	summary := ""
	if len(call.announcedApprovals) != 0 {
		base, pushId, err := harnessEvsParkedBase(ctx, tool, network, plan)
		if err != nil {
			return nil, err
		}
		switch {
		case base != plan.base:
			summary = "The target changed from version " + strconv.FormatUint(plan.base, 10) + " to " + strconv.FormatUint(base, 10)
			plan.base, plan.basePushId = base, pushId
		case plan.basePushId != nil && pushId != nil && *plan.basePushId != *pushId:
			// another version under the number that was approved: the action would read the same, so it is not asked again
			return nil, errHarnessEvsConflict
		}
	}
	kind := SidecarActionAgentConfigWrite
	action := &protocol.CanonicalAction{RepoId: plan.repoId.Bytes(), Path: plan.path, BaseVersion: plan.base}
	if plan.remove {
		kind = SidecarActionAgentConfigDelete
	} else {
		sum := sha256.Sum256(plan.content)
		action.ContentSha256 = sum[:]
		switch plan.versioning {
		case EvsVersioningOn:
			action.Version, action.Versioning = harnessCanonicalActionVersionVersioning, uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		case EvsVersioningOff:
			action.Version, action.Versioning = harnessCanonicalActionVersionVersioning, uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS)
		}
	}
	action.Kind = uint32(kind)
	stored, err := NewCanonicalAction(action)
	if err != nil {
		return nil, errHarnessEvsOutward
	}
	_, agentId := call.Run().commandOrigin()
	effect := &EvsWriteEffect{
		Path: plan.path, BaseVersion: plan.base, BasePushId: plan.basePushId, Remove: plan.remove, Message: plan.message, AgentLabel: call.AgentName(),
		AgentId: agentId, Tainted: call.Run().Tainted(), LimitedUse: call.Run().LimitedUse(), Versioning: plan.versioning,
	}
	if !plan.remove {
		// the call's own bytes, which the gate's effect reads within HarnessRun.Authorize
		effect.Content = bytes.NewReader(plan.content)
	}
	sidecarEffect := network.EvsWriteEffect(plan.repoId, effect)
	if sidecarEffect == nil {
		return nil, errHarnessEvsUnavailable
	}
	return &HarnessAuthorizeRequest{
		Kind:           kind,
		Action:         stored,
		PolicyRisk:     SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal,
		Summary:        summary,
		Effect:         sidecarEffect,
	}, nil
}

// One planned write on a file-mode ref, which the write queue may hold (see the file header's queue row).
func harnessEvsWriteFile(ctx context.Context, repo harnessEvsRepo, plan *harnessEvsWritePlan, agentId *Id, tainted bool, limitedUse bool) (*EvsWriteResult, error) {
	if ctx.Value(evsExecutionCheckKey{}) == nil || plan.baseQueued != nil {
		args := &EvsWriteArgs{Path: plan.path, Remove: plan.remove, AgentId: agentId, Tainted: tainted, LimitedUse: limitedUse, IfQueued: plan.baseQueued}
		if plan.baseQueued == nil {
			args.IfBaseVersion, args.IfPushId = &plan.base, plan.basePushId
		}
		if !plan.remove {
			args.Content, args.Size, args.Versioning = bytes.NewReader(plan.content), int64(len(plan.content)), plan.versioning
		}
		return repo.Write(ctx, args)
	}
	write := &EvsPathWrite{Path: plan.path, Remove: plan.remove, IfBaseVersion: &plan.base, IfPushId: plan.basePushId}
	if !plan.remove {
		write.Content = bytes.NewReader(plan.content)
		write.Options = &EvsWriteOptions{Versioning: plan.versioning}
	}
	written, err := repo.WritePaths(ctx, &EvsWritePathsArgs{
		Writes: []*EvsPathWrite{write}, AgentId: agentId, Tainted: tainted, LimitedUse: limitedUse, saves: true, insists: true,
	})
	if err != nil {
		return nil, err
	}
	return &EvsWriteResult{PushId: written.PushId, Version: written.Version, PathVersion: written.PathVersions[0]}, nil
}

// evs_write and evs_delete: the W push, or for the outward case what the gate's effect came to.
func harnessEvsWriteCall(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, args []byte) (answer *HarnessToolResult, err error) {
	plan, err := harnessEvsWritePlanOf(ctx, tool, network, args)
	if err != nil {
		return nil, err
	}
	if isNew := plan.base == 0 && plan.baseQueued == nil; (isNew || plan.remove) && call.memory().isMadeFolder(EvsPlace{RepoId: plan.repoId, Path: plan.path}) {
		if plan.remove {
			return nil, ErrEvsDeleteFolder
		}
		return nil, errHarnessPlaceFolder
	}
	if call.agent != nil && (plan.remove || len(plan.content) == 0 && plan.base != 0) {
		look := newHarnessQuietLook(network, call.agent.harness.clock, &harnessShellGuard{network: network, call: call})
		places := harnessPlacesOf(ctx, network, call.agent.harness.clock.Now())
		if held := call.agent.heldDeletion([]string{plan.file}, nil, look.filesIn(ctx, places), func(name string) bool {
			return look.isKeptElsewhere(ctx, places, name, call.memory(), nil)
		}); held != nil {
			return nil, refusalSaying(errHarnessDeletionHeld, held.text())
		}
	}
	copied := false
	defer func() {
		place := EvsPlace{RepoId: plan.repoId, Path: plan.path}
		if err == nil && !copied {
			call.wrotePlace(place, int64(len(plan.content)), plan.remove)
		} else if err == nil && !plan.remove {
			call.runCounts().wrote(harnessWrittenChange{place: place})
		}
	}()
	result := newHarnessDesignResult(call)
	result.SetSource("evs:" + plan.repoId.String())
	if plan.outward {
		outcome := call.Outcome()
		switch {
		case outcome == nil:
			// the before-hook ran no gate for this call: nothing outward runs ungated
			return nil, errHarnessEvsOutward
		case outcome.State == ApprovalOutcomeDone:
			out := &harnessEvsWriteOut{Status: "written", Repo: plan.repo, Path: plan.file}
			if pushId, pathVersion, err := ParseEvsEffectRef(outcome.EffectRef); err == nil {
				out.Version, out.PushId = pathVersion, pushId.String()
				result.Meter(int64(len(plan.content)))
				if pathVersion == plan.base+1 {
					// else the person approved it over a newer version than the call read
					out.Changed = harnessEvsChangedText(ctx, newHarnessQuietLook(network, tool.clock(), &harnessShellGuard{network: network, call: call}), plan)
				}
			}
			written, err := result.toolResult(network, out, nil)
			if copied, copyErr := harnessCopyOf(ctx, network, plan.repoId); err == nil && copyErr == nil && copied != nil {
				copied.Close()
				folder := strings.TrimSuffix(plan.file, "/"+plan.path)
				written.note = "It is saved on main. Your own copy at " + harnessShownName(folder) + " has it after git -C " + harnessNoteWord(folder) + " pull"
			}
			return written, err
		case outcome.State == ApprovalOutcomeNotDone:
			return nil, errHarnessEvsConflict
		}
		return nil, errHarnessEvsUncertain
	}
	if !plan.remove {
		if err := harnessFirstCopy(ctx, call, network, plan.repoId); err != nil {
			return nil, err
		}
	}
	look := newHarnessQuietLook(network, tool.clock(), &harnessShellGuard{network: network, call: call})
	if copied, err = plan.intoCopy(ctx, tool, network, look); err != nil {
		return nil, err
	}
	if copied {
		written, err := result.toolResult(network, &harnessEvsWriteOut{Status: harnessEvsUnpushedState, Repo: plan.repo, Path: plan.file,
			Changed: harnessEvsChangedText(ctx, look, plan)}, nil)
		if err == nil && call.Run().copiesTold.first(plan.repoId) {
			written.note = ScriptUnpushedText(strings.TrimSuffix(plan.file, "/"+plan.path))
		}
		return written, err
	}
	repo, err := harnessEvsRepoOf(network, plan.repoId)
	if err != nil {
		return nil, err
	}
	if plan.remove {
		if err := EvsRemovesFile(ctx, repo, plan.path); err != nil {
			return nil, harnessEvsError(err)
		}
	}
	_, agentId := call.Run().commandOrigin()
	// the run's taint as this call finds it, before anything is written: what the push's provenance seals (QD-042)
	tainted := call.Run().Tainted()
	// and its limited_use mark, sealed beside the bit (DESIGN-COMPUTE §25.10)
	limitedUse := call.Run().LimitedUse()
	written, err := harnessEvsWriteFile(ctx, repo, plan, agentId, tainted, limitedUse)
	if err == nil {
		if queued := written.Queued; queued != nil {
			// nothing has reached the store's holder, so nothing is metered and no version is there to link
			return result.toolResult(network, &harnessEvsWriteOut{Status: harnessEvsQueuedState, Repo: plan.repo, Path: plan.file, QueueId: queued.QueueId.String(), QueueCount: queued.Count,
				Changed: harnessEvsChangedText(ctx, look, plan)}, nil)
		}
		if !plan.remove {
			kind := uint32(3)
			if plan.base == 0 && plan.baseQueued == nil {
				kind = 4
			}
			harnessEvsActivity(ctx, call, network, plan.repoId, "", plan.path, written.PathVersion, kind)
		}
		result.Meter(int64(len(plan.content)))
		return result.toolResult(network, &harnessEvsWriteOut{Status: "written", Repo: plan.repo, Path: plan.file, Version: written.PathVersion, PushId: written.PushId.String(),
			Changed: harnessEvsChangedText(ctx, look, plan)}, nil)
	}
	if !errors.Is(err, ErrEvsGitRef) {
		return nil, harnessEvsError(err)
	}
	if plan.baseQueued != nil {
		// a git-mode ref's update queues in the local tier, never behind a file change's queue_id
		return nil, errHarnessEvsConflict
	}
	if plan.versioning == EvsVersioningOff {
		return nil, errHarnessEvsVersioning
	}
	if limitedUse {
		// a commit through the local tier carries no limited_use bit yet: nothing is written there
		return nil, errHarnessEvsLimitedUse
	}
	commit := &EvsWriteAtTipArgs{
		Path: plan.path, BaseVersion: plan.base, BasePushId: plan.basePushId, Remove: plan.remove, Message: plan.message,
		AgentLabel: call.AgentName(), AgentId: agentId, Tainted: tainted,
	}
	if !plan.remove {
		commit.Content = bytes.NewReader(plan.content)
	}
	committed, err := repo.WriteAtTip(ctx, commit)
	if err != nil {
		return nil, harnessEvsError(err)
	}
	result.Meter(int64(len(plan.content)))
	return result.toolResult(network, &harnessEvsWriteOut{Status: "written", Repo: plan.repo, Path: plan.file, Version: committed.PathVersion, PushId: committed.PushId.String(),
		Changed: harnessEvsChangedText(ctx, look, plan)}, nil)
}
