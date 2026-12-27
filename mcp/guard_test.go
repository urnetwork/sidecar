//go:build !js && !ios && !android && !sdk_mobile_bind

// McpGuard's rows, each refusal beside what its row lets pass: secret repos, the config repo but evs_repos naming
// it, the search index's files but evs_list naming them, the team directory, writes by kind, the vault's harness
// config, a mailbox's vault entries, an unknown repo, statements but the own-resource filings and the daemon's
// harness decisions, record_append's kinds, the directory's person acts, DROP, and a target the guard does not know.
//
// A mailbox's vault/ family (QD-673) is held against every reach of it: each evs tool, search tool and the ur://evs
// resource by the operation it reports, on the paths MailVault writes, the family's directory and shards included;
// evs_list and a search's hits leaving it out through McpGuardOmit; and tools that reach repos as the evs tools do,
// called through the framework, refused before their handlers. The evs tools, evs_drop_preview, the search tools
// and ur://evs are their owners' (MCP-M3-13, MCP-M10-01, SEARCH-M10-29), so these cases hold the targets each will
// report; their own tests call each one on a mailbox's vault/ family once it lands.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A repo target of kind, path and operation.
func testRepoTarget(kind protocol.RepoKind, operation McpRepoOperation, ref string, path string) McpTarget {
	return McpTarget{Kind: McpTargetRepo, RepoKind: kind, Operation: operation, Ref: ref, Path: path}
}

// A statement target.
func testStatementTarget(signedType bridge.SignedType, ownResource bool, harnessDecision bool) McpTarget {
	return McpTarget{Kind: McpTargetStatement, SignedType: signedType, OwnResource: ownResource, HarnessDecision: harnessDecision}
}

// Every row's refusals and what it lets pass.
func TestGuardRefusesItsTable(t *testing.T) {
	general := protocol.RepoKind_REPO_KIND_GENERAL
	cases := []struct {
		name    string
		target  McpTarget
		refused bool
	}{
		{name: "a general repo read", target: testRepoTarget(general, McpRepoRead, "", "notes/a.md")},
		{name: "a general repo write", target: testRepoTarget(general, McpRepoWrite, "", "notes/a.md")},
		{name: "a record repo searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_RECORD, McpRepoSearch, "", "")},

		{name: "a secret repo read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_SECRET, McpRepoRead, "", "key"), refused: true},
		{name: "a secret repo named", target: testRepoTarget(protocol.RepoKind_REPO_KIND_SECRET, McpRepoName, "", ""), refused: true},
		{name: "a secret repo searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_SECRET, McpRepoSearch, "", ""), refused: true},

		{name: "the config repo named", target: testRepoTarget(protocol.RepoKind_REPO_KIND_CONFIG, McpRepoName, "", "")},
		{name: "the config repo read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_CONFIG, McpRepoRead, "", "acl.hujson"), refused: true},
		{name: "the config repo listed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_CONFIG, McpRepoList, "", ""), refused: true},
		{name: "the config repo written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_CONFIG, McpRepoWrite, "", "acl.hujson"), refused: true},

		{name: "the index's files listed", target: testRepoTarget(general, McpRepoList, "", ".ur-index/i1")},
		{name: "the index's files read", target: testRepoTarget(general, McpRepoRead, "", ".ur-index/i1/b0"), refused: true},
		{name: "the index ref read", target: testRepoTarget(general, McpRepoRead, "ur/index", "i1/b0"), refused: true},
		{name: "the index's files written", target: testRepoTarget(general, McpRepoWrite, "", ".ur-index/i1/b0"), refused: true},

		{name: "the directory named", target: testRepoTarget(protocol.RepoKind_REPO_KIND_DIRECTORY, McpRepoName, "", "")},
		{name: "the directory read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_DIRECTORY, McpRepoRead, "", "a/1"), refused: true},

		{name: "mailcfg read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILCFG, McpRepoRead, "", "addr/x")},
		{name: "mailcfg written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILCFG, McpRepoWrite, "", "addr/x"), refused: true},
		{name: "mailcfg deleted", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILCFG, McpRepoDelete, "", "addr/x"), refused: true},

		{name: "the vault's harness config read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "harness/config.json")},
		{name: "the vault's harness config written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "harness/config.json"), refused: true},
		{name: "read a personal draft", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "drafts/synthetic"), refused: true},
		{name: "search personal drafts", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoSearch, "", "drafts"), refused: true},
		{name: "list personal drafts", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoList, "", "drafts/"), refused: true},
		{name: "delete a personal draft", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoDelete, "", "drafts/synthetic"), refused: true},
		{name: "write a personal draft", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "drafts/synthetic"), refused: true},
		{name: "general repo named drafts", target: testRepoTarget(general, McpRepoRead, "", "drafts/synthetic")},
		{name: "device offers read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "offers/one.json")},
		{name: "device offers write", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "offers/one.json"), refused: true},
		{name: "device offers removal", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoDelete, "", "offers"), refused: true},
		{name: "native lease", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "session-claims/x"), refused: true},
		{name: "attached lease", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "session-claims/attached/x"), refused: true},
		{name: "lease folder removal", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoDelete, "", "session-claims"), refused: true},
		{name: "lease list", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoList, "", "session-claims/"), refused: true},
		{name: "lease search", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoSearch, "", "session-claims/attached"), refused: true},
		{name: "a Go app's permissions read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "go-apps/files/x"), refused: true},
		{name: "a Go app's permissions written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "go-apps/files/x"), refused: true},
		{name: "a Go app's permissions written by another spelling", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "/go-apps/files/x"), refused: true},
		{name: "what runs removed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoDelete, "", "go-apps"), refused: true},
		{name: "the person's answers to proposed events read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "calendar-offers/answers"), refused: true},
		{name: "the person's answers to proposed events written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "calendar-offers/answers"), refused: true},
		{name: "general repo named go-apps", target: testRepoTarget(general, McpRepoWrite, "", "go-apps/files/x")},
		{name: "unrelated lease name", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "session-claims-old/x")},
		{name: "unrelated repo", target: testRepoTarget(protocol.RepoKind_REPO_KIND_GENERAL, McpRepoWrite, "", "session-claims/x")},
		{name: "another vault path written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoWrite, "", "notes/x")},

		{name: "a mailbox's vault entry read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "vault/m1"), refused: true},
		{name: "a mailbox's vault entry searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoSearch, "", "vault/"), refused: true},
		{name: "a mailbox's vault directory read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "vault"), refused: true},
		{name: "a mailbox's vault directory listed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoList, "", "vault"), refused: true},
		{name: "a mailbox's vault entry written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoWrite, "", "vault/0a/m1"), refused: true},
		// MAILCAL-M13-08: a mailbox's and a group inbox's mail families reach an agent through mail_list and mail_read
		{name: "a mailbox's message read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "m/1"), refused: true},
		{name: "a mailbox's message searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoSearch, "", "m/")},
		{name: "a group inbox's flags listed", target: testRepoTarget(general, McpRepoList, "", "f"), refused: true},
		{name: "an ordinary file repo's m/ read", target: McpTarget{Kind: McpTargetRepo, RepoKind: general, Operation: McpRepoRead, Path: "m/1", OrdinaryFileRepo: true}},
		{name: "a mailbox's root listed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoList, "", "")},
		{name: "a mailbox named", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoName, "", "")},
		{name: "a mailbox's vaults/ read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "vaults/m1")},
		{name: "a general repo's vault/ read", target: testRepoTarget(general, McpRepoRead, "", "vault/m1")},

		// QD-1097: the rcpt/ family on a mailbox, and on a general repo mailcfg does not confirm is an ordinary file
		// repo, a group inbox or one mailcfg could not be read for, the target's OrdinaryFileRepo unset
		{name: "Block Wizard decisions listed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoList, "", "bw"), refused: true},
		{name: "Block Wizard decision read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "bw/ab/x"), refused: true},
		{name: "Block Wizard decision written", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoWrite, "other", "bw/ab/x"), refused: true},
		{name: "Block Wizard decision deleted", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoDelete, "", "bw/ab/x"), refused: true},
		{name: "Block Wizard decision searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoSearch, "", "bw/ab"), refused: true},
		{name: "Block Wizard sibling", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "bws/ab")},
		{name: "a mailbox's approved recipient read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "rcpt/ab/x"), refused: true},
		{name: "a mailbox's rcpt directory listed", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoList, "", "rcpt"), refused: true},
		{name: "a mailbox's rcpt shard searched", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoSearch, "", "rcpt/ab"), refused: true},
		{name: "a mailbox's approved recipient written on another ref", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoWrite, "draft", "rcpt/ab/x"), refused: true},
		{name: "a group inbox's approved recipient read", target: testRepoTarget(general, McpRepoRead, "", "rcpt/ab/x"), refused: true},
		{name: "a group inbox's approved recipient deleted", target: testRepoTarget(general, McpRepoDelete, "", "rcpt/ab/x"), refused: true},
		{name: "an ordinary file repo's rcpt read", target: McpTarget{Kind: McpTargetRepo, RepoKind: general, Operation: McpRepoRead, Path: "rcpt/ab/x", OrdinaryFileRepo: true}},
		{name: "an ordinary file repo's rcpt written", target: McpTarget{Kind: McpTargetRepo, RepoKind: general, Operation: McpRepoWrite, Path: "rcpt", OrdinaryFileRepo: true}},
		{name: "a mailbox's rcpt sibling read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoRead, "", "rcpts/x")},
		{name: "a vault's rcpt/ read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_VAULT, McpRepoRead, "", "rcpt/ab/x")},

		{name: "an unknown repo read", target: testRepoTarget(protocol.RepoKind_REPO_KIND_UNSPECIFIED, McpRepoRead, "", "x"), refused: true},
		{name: "an unknown operation", target: testRepoTarget(general, McpRepoOperation(99), "", "x"), refused: true},

		{name: "an AdminSet", target: testStatementTarget(bridge.SignedType_SIGNED_ADMIN_SET, true, false), refused: true},
		{name: "a SidecarAdmit", target: testStatementTarget(bridge.SignedType_SIGNED_SIDECAR_ADMIT, true, false), refused: true},
		{name: "a KeyRegister", target: testStatementTarget(bridge.SignedType_SIGNED_KEY_REGISTER, true, false), refused: true},
		{name: "an IndexerSet", target: testStatementTarget(bridge.SignedType_SIGNED_INDEXER_SET, true, false), refused: true},
		{name: "a person's decision", target: testStatementTarget(bridge.SignedType_SIGNED_APPROVAL_DECISION, false, false), refused: true},
		{name: "the daemon's harness decision", target: testStatementTarget(bridge.SignedType_SIGNED_APPROVAL_DECISION, false, true)},
		{name: "an ApprovalCancel", target: testStatementTarget(bridge.SignedType_SIGNED_APPROVAL_CANCEL, true, true), refused: true},
		{name: "its own GrantActivate", target: testStatementTarget(bridge.SignedType_SIGNED_GRANT_ACTIVATE, true, false)},
		{name: "another's GrantActivate", target: testStatementTarget(bridge.SignedType_SIGNED_GRANT_ACTIVATE, false, false), refused: true},
		{name: "its own GrantRevoke", target: testStatementTarget(bridge.SignedType_SIGNED_GRANT_REVOKE, true, false)},
		{name: "its own BridgeRoute", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_ROUTE, true, false)},
		{name: "its own BridgeMap", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_MAP, true, false)},
		{name: "its own BridgeAddress", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_ADDRESS, true, false)},
		{name: "its own BridgeWithdraw", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, true, false)},
		{name: "another's BridgeWithdraw", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, false, false), refused: true},
		{name: "a BridgeBlock", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_BLOCK, true, false), refused: true},
		{name: "a BridgeEgress", target: testStatementTarget(bridge.SignedType_SIGNED_BRIDGE_EGRESS, true, false), refused: true},
		{name: "a Suspend", target: testStatementTarget(bridge.SignedType_SIGNED_SUSPEND, true, false), refused: true},
		{name: "an EvsShare", target: testStatementTarget(bridge.SignedType_SIGNED_EVS_SHARE, true, false), refused: true},
		{name: "an OwnerConfirm", target: testStatementTarget(bridge.SignedType_SIGNED_OWNER_CONFIRM, true, false), refused: true},
		{name: "a RepoGrant", target: testStatementTarget(bridge.SignedType_SIGNED_REPO_GRANT, true, false), refused: true},

		{name: "a claim", target: McpTarget{Kind: McpTargetRecordAppend, RecordKind: sidecar.RecordKindClaim}},
		{name: "a note", target: McpTarget{Kind: McpTargetRecordAppend, RecordKind: sidecar.RecordKindNote}},
		{name: "an announce", target: McpTarget{Kind: McpTargetRecordAppend, RecordKind: sidecar.RecordKindAnnounce}, refused: true},
		{name: "a decision entry", target: McpTarget{Kind: McpTargetRecordAppend, RecordKind: sidecar.RecordKindDecision}, refused: true},

		{name: "a directory person act", target: McpTarget{Kind: McpTargetDirectoryAct}, refused: true},
		{name: "a DROP", target: McpTarget{Kind: McpTargetDrop}, refused: true},
		{name: "no kind", target: McpTarget{}, refused: true},
	}
	for _, c := range cases {
		refusal := McpGuard([]McpTarget{c.target})
		if (refusal != nil) != c.refused {
			t.Errorf("%s: refusal %v, want refused %t", c.name, refusal, c.refused)
		}
		if refusal != nil && refusal.Code != McpCodeRefused {
			t.Errorf("%s: code %d", c.name, refusal.Code)
		}
		if McpGuardAdmits(c.target) == c.refused {
			t.Errorf("%s: admits %t", c.name, !c.refused)
		}
	}
}

// One refused target refuses the whole call, and the refusal's text names its row, never the target.
func TestGuardRefusesTheCallAtItsFirstRefusedTarget(t *testing.T) {
	secretPath := "the-secret-name-of-a-file"
	refusal := McpGuard([]McpTarget{
		testRepoTarget(protocol.RepoKind_REPO_KIND_GENERAL, McpRepoRead, "", "fine"),
		testRepoTarget(protocol.RepoKind_REPO_KIND_SECRET, McpRepoRead, "", secretPath),
		testRepoTarget(protocol.RepoKind_REPO_KIND_CONFIG, McpRepoRead, "", "acl.hujson"),
	})
	if refusal == nil || refusal.Message != "MCP never reaches a secret repo" {
		t.Errorf("the refusal %v", refusal)
	}
	if McpGuard(nil) != nil {
		t.Error("no target refused")
	}
}

// The vault row's text, which names the row and never the path.
const testVaultRefusal = "MCP never reaches a mailbox's vault entries"

// The vault entry and message the mailbox fixture holds.
var (
	testVaultEntryId = sidecar.Id{0x01, 0x9a, 0x6e, 0x3b, 0x55, 0x10, 0x7c, 0x42, 0x8d, 0x21, 0x0f, 0xe4, 0x6a, 0x93, 0x17, 0xc8}
	testMessageId    = sidecar.Id{0x01, 0x9a, 0x6e, 0x3b, 0x56, 0x22, 0x0d, 0x14, 0x9b, 0x7e, 0x31, 0x05, 0xc2, 0x48, 0xd9, 0x6f}
)

// A mailbox's files (§15.7) from the paths the mail code writes: the vault/ family's, an entry, its shard and the
// family's directory; then every other family's, with names that only begin as the family does, or hold it deeper.
func testMailboxPaths() (vaultPaths []string, otherPaths []string) {
	entry := sidecar.MailVaultPath(testVaultEntryId)
	vaultPaths = []string{entry, entry[:strings.LastIndexByte(entry, '/')], "vault"}
	otherPaths = []string{
		sidecar.MailProverPath(testMessageId), sidecar.MailForwardPath, sidecar.MailSpamModelPath, "vaults/x", "vault-1",
		"ms/vault",
	}
	effectKey := bytes.Repeat([]byte{0x5a}, 32)
	for _, pathOf := range []func(effectKey []byte) (string, error){sidecar.MailOutboxPath, sidecar.MailOutcomePath} {
		if path, err := pathOf(effectKey); err == nil {
			otherPaths = append(otherPaths, path)
		}
	}
	return vaultPaths, otherPaths
}

// What each evs tool, search tool and the ur://evs resource reports to the guard for a path it reaches (§16.5;
// McpRepoOperation's rows): its Targets' operation, which each item of a listing it makes takes as well.
var testRepoReaches = []struct {
	reach     string
	operation McpRepoOperation
}{
	{reach: "evs_repos", operation: McpRepoName},
	{reach: "evs_list", operation: McpRepoList},
	{reach: "evs_history", operation: McpRepoRead},
	{reach: "evs_read", operation: McpRepoRead},
	{reach: "evs_find", operation: McpRepoRead},
	{reach: "evs_rg", operation: McpRepoRead},
	{reach: "evs_drop_preview", operation: McpRepoRead},
	{reach: "evs_write", operation: McpRepoWrite},
	{reach: "evs_delete", operation: McpRepoDelete},
	{reach: "search", operation: McpRepoSearch},
	{reach: "search_agents", operation: McpRepoSearch},
	{reach: "search_status", operation: McpRepoName},
	{reach: "ur://evs read", operation: McpRepoRead},
	{reach: "ur://evs subscribe", operation: McpRepoRead},
}

// A parent listing and a stale search hit are two ways to reach a lease
// without submitting its path to the tool. Both must omit the whole family.
func TestGuardOmitsSessionClaims(t *testing.T) {
	vault := protocol.RepoKind_REPO_KIND_VAULT
	hide := []string{"session-claims", "session-claims/", "session-claims/one", "session-claims/attached",
		"session-claims/attached/two", "./session-claims/one", "x/../session-claims/y", "/session-claims/one", "session-claims/../notes"}
	show := []string{"", "notes", "session-claims-old/x", "x/session-claims", "offers/device.json"}
	for _, op := range []McpRepoOperation{McpRepoList, McpRepoSearch, McpRepoRead} {
		rows := McpGuardOmit(slices.Concat(show, hide), func(path string) McpTarget {
			return testRepoTarget(vault, op, "", path)
		})
		if !slices.Equal(rows, show) {
			t.Fatal("unexpected lease visibility", op)
		}
	}
}

// QD-673: every evs tool, search tool and the ur://evs resource is refused on a mailbox's vault/ family, on any ref and
// by the vault row's text, the family as a prefix included; each passes on the mailbox's other files, naming the
// mailbox passes, and no other kind of repo's vault/ path is refused. Every §16.5 evs and search tool has a case, so a
// new one is held to the row.
func TestGuardRefusesEveryReachOfAMailboxVault(t *testing.T) {
	reachNames := map[string]bool{}
	for _, reach := range testRepoReaches {
		reachNames[reach.reach] = true
	}
	for _, design := range mcpCatalogDesign {
		if mcpCatalogGuarded(design.name) && !reachNames[design.name] {
			t.Errorf("%s reaches repos and has no case here", design.name)
		}
	}
	mailbox := protocol.RepoKind_REPO_KIND_MAILBOX
	vaultPaths, otherPaths := testMailboxPaths()
	for _, reach := range testRepoReaches {
		for _, ref := range []string{"", "other-ref"} {
			for _, path := range append(slices.Clone(vaultPaths), "vault/") {
				target := testRepoTarget(mailbox, reach.operation, ref, path)
				refusal := McpGuard([]McpTarget{target})
				// the row's own text, which names no path
				if refusal == nil || refusal.Code != McpCodeRefused || refusal.Message != testVaultRefusal || McpGuardAdmits(target) {
					t.Errorf("%s of %q on ref %q: %v", reach.reach, path, ref, refusal)
				}
			}
		}
		if reach.operation == McpRepoName {
			// naming the mailbox, as evs_repos and search_status do, names nothing in it
			if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, reach.operation, "", "")}); refusal != nil {
				t.Errorf("%s naming the mailbox: %v", reach.reach, refusal)
			}
			continue
		}
		for _, path := range otherPaths {
			if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, reach.operation, "", path)}); refusal != nil {
				t.Errorf("%s of the mailbox's %q: %v", reach.reach, path, refusal)
			}
		}
		// a group inbox, a record repo and the member's vault hold no mailbox vault entries
		for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_VAULT} {
			if refusal := McpGuard([]McpTarget{testRepoTarget(kind, reach.operation, "", vaultPaths[0])}); refusal != nil {
				t.Errorf("%s of a %s repo's %q: %v", reach.reach, kind, vaultPaths[0], refusal)
			}
		}
	}
}

// QD-673: evs_list leaves a mailbox's vault/ family out. A listing of the mailbox's root names no vault directory, a
// listing of every path names nothing under it, each other file named in its order, and a listing of the family
// itself, its directory or a shard, is refused at the call. The index's files stay named, as evs_list names them
// when asked (§11.14).
func TestEvsListLeavesMailboxVaultOut(t *testing.T) {
	mailbox := protocol.RepoKind_REPO_KIND_MAILBOX
	listed := func(paths []string) []string {
		return McpGuardOmit(paths, func(path string) McpTarget { return testRepoTarget(mailbox, McpRepoList, "", path) })
	}
	// the mail families are the mail row's to leave out (testMailFamilyPaths)
	rootPaths := []string{".ur-index", "f", "forward", "i", "m", "o", "or", "p", "r", "ra", "s", "vault"}
	if got := listed(rootPaths); !slices.Equal(got, []string{".ur-index", "forward", "o", "or", "p", "ra", "s"}) {
		t.Errorf("the root's listing %v", got)
	}
	vaultPaths, otherPaths := testMailboxPaths()
	if !slices.ContainsFunc(otherPaths, func(path string) bool { return strings.HasPrefix(path, "o/") }) {
		t.Fatalf("the fixture holds no outbox path: %v", otherPaths)
	}
	// the family's paths among the others, in a listing's order
	allPaths := slices.Concat(otherPaths[:2], vaultPaths[:1], otherPaths[2:4], vaultPaths[1:], otherPaths[4:], []string{".ur-index/i1/b0"})
	if got := listed(allPaths); !slices.Equal(got, slices.Concat(otherPaths, []string{".ur-index/i1/b0"})) {
		t.Errorf("every path's listing %v", got)
	}
	for _, path := range vaultPaths {
		if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, McpRepoList, "", path)}); refusal == nil || refusal.Message != testVaultRefusal {
			t.Errorf("evs_list of %q: %v", path, refusal)
		}
	}
	if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, McpRepoList, "", "")}); refusal != nil {
		t.Errorf("evs_list of the mailbox's root: %v", refusal)
	}
	if got := listed(nil); got == nil || len(got) != 0 {
		t.Errorf("an empty listing %v", got)
	}
}

// QD-673: a search of a mailbox's vault/ family is refused at the call, by its path_prefix filter, and a search of
// the mailbox names no hit there, each other hit kept: a second line, since no index holds vault/ (D-MAIL-16).
// search_status and evs_repos name the mailbox and leave a secret repo out.
func TestSearchLeavesMailboxVaultOut(t *testing.T) {
	mailbox := protocol.RepoKind_REPO_KIND_MAILBOX
	vaultPaths, otherPaths := testMailboxPaths()
	for _, prefix := range append(slices.Clone(vaultPaths), "vault/") {
		if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, McpRepoSearch, "", prefix)}); refusal == nil || refusal.Message != testVaultRefusal {
			t.Errorf("a search under %q: %v", prefix, refusal)
		}
	}
	if refusal := McpGuard([]McpTarget{testRepoTarget(mailbox, McpRepoSearch, "", "")}); refusal != nil {
		t.Errorf("a search of the mailbox: %v", refusal)
	}
	type hit struct {
		repoKind protocol.RepoKind
		path     string
	}
	hits := []hit{{repoKind: mailbox, path: vaultPaths[0]}, {repoKind: mailbox, path: otherPaths[0]},
		{repoKind: protocol.RepoKind_REPO_KIND_GENERAL, path: vaultPaths[0]}, {repoKind: mailbox, path: vaultPaths[1]}}
	kept := McpGuardOmit(hits, func(item hit) McpTarget { return testRepoTarget(item.repoKind, McpRepoSearch, "", item.path) })
	if !slices.Equal(kept, []hit{hits[1], hits[2]}) {
		t.Errorf("the hits kept %v", kept)
	}

	repoKinds := []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_SECRET, mailbox, protocol.RepoKind_REPO_KIND_CONFIG}
	namedRepoKinds := McpGuardOmit(repoKinds, func(kind protocol.RepoKind) McpTarget { return testRepoTarget(kind, McpRepoName, "", "") })
	if !slices.Equal(namedRepoKinds, []protocol.RepoKind{protocol.RepoKind_REPO_KIND_GENERAL, mailbox, protocol.RepoKind_REPO_KIND_CONFIG}) {
		t.Errorf("the repos named %v", namedRepoKinds)
	}
}

// A test tool's input: a repo by id and a path in it, as the evs tools take them.
type testRepoIn struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
}

// A test tool's output: the paths it names.
type testRepoOut struct {
	Paths []string `json:"paths"`
}

// path's target in in's repo, at the kind the call's network holds for the repo: UNSPECIFIED for one it does not
// hold, which the guard refuses but naming.
func testRepoTargetOf(call *McpCall, in *testRepoIn, operation McpRepoOperation, path string) McpTarget {
	kind := protocol.RepoKind_REPO_KIND_UNSPECIFIED
	if network, ok := mcpToolNetworkOf(call); ok {
		if repoId, err := sidecar.ParseId(in.Repo); err == nil {
			kind = network.RepoKind(repoId)
		}
	}
	return testRepoTarget(kind, operation, "", path)
}

// Registers test_repo_read, test_repo_write and test_repo_list, which reach a repo as the evs tools do: each reports
// its path at the network's kind for its repo, and test_repo_list names the mailbox fixture's paths under its prefix
// through McpGuardOmit.
func addTestRepoTools(catalog *McpCatalog) {
	none := func(call *McpCall, in *testRepoIn) ([]McpAccess, error) { return nil, nil }
	reach := func(operation McpRepoOperation) func(call *McpCall, in *testRepoIn) ([]McpTarget, error) {
		return func(call *McpCall, in *testRepoIn) ([]McpTarget, error) {
			return []McpTarget{testRepoTargetOf(call, in, operation, in.Path)}, nil
		}
	}
	echoPath := func(ctx context.Context, call *McpCall, in *testRepoIn, result *McpResult) (*testRepoOut, error) {
		result.SetSource("test:repo")
		return &testRepoOut{Paths: []string{in.Path}}, nil
	}
	AddTool(catalog, &McpToolSpec[testRepoIn]{Name: "test_repo_read", Tier: McpTierRead, Description: "reads a path", Access: none, Targets: reach(McpRepoRead)}, echoPath)
	AddTool(catalog, &McpToolSpec[testRepoIn]{Name: "test_repo_write", Tier: McpTierWrite, Description: "writes a path", Access: none, Targets: reach(McpRepoWrite)}, echoPath)
	AddTool(catalog, &McpToolSpec[testRepoIn]{Name: "test_repo_list", Tier: McpTierRead, Description: "lists under a path", Access: none, Targets: reach(McpRepoList)},
		func(ctx context.Context, call *McpCall, in *testRepoIn, result *McpResult) (*testRepoOut, error) {
			result.SetSource("test:repo")
			vaultPaths, otherPaths := testMailboxPaths()
			underPaths := []string{}
			for _, path := range slices.Concat(vaultPaths, otherPaths) {
				if in.Path == "" || path == in.Path || strings.HasPrefix(path, in.Path+"/") {
					underPaths = append(underPaths, path)
				}
			}
			return &testRepoOut{Paths: McpGuardOmit(underPaths, func(path string) McpTarget { return testRepoTargetOf(call, in, McpRepoList, path) })}, nil
		})
}

// A test_repo tool's output.
func testRepoOutOf(t *testing.T, response *testMcpResponse) *testRepoOut {
	t.Helper()
	out := &testRepoOut{}
	if err := json.Unmarshal(testEnvelopeOf(t, response).Data, out); err != nil {
		t.Fatal(err)
	}
	return out
}

// QD-673 through the framework: a tool reaching a mailbox's vault/ family as the evs tools do is refused by the vault
// row before its handler runs, a write and a listing as well as a read, and a listing of the mailbox names nothing of
// the family, while the mailbox's other files read, write and list. A repo the network does not hold is refused
// whatever the path.
func TestToolsOnMailboxVaultRefusedBeforeTheirHandlers(t *testing.T) {
	env := newTestToolEnv(t)
	mailboxId := sidecar.NewId()
	env.tools.stateLock.Lock()
	env.tools.repoKinds[mailboxId] = protocol.RepoKind_REPO_KIND_MAILBOX
	env.tools.stateLock.Unlock()
	conn := env.conn("2025-06-18")
	callRepoTool := func(name string, path string) *testMcpResponse {
		return env.callTool(conn, "2025-06-18", name, map[string]any{"repo": mailboxId.String(), "path": path})
	}

	vaultPaths, otherPaths := testMailboxPaths()
	for _, path := range vaultPaths {
		for _, name := range []string{"test_repo_read", "test_repo_write", "test_repo_list"} {
			wantMcpError(t, callRepoTool(name, path), McpCodeRefused, testVaultRefusal)
		}
	}
	for _, name := range []string{"test_repo_read", "test_repo_write"} {
		if out := testRepoOutOf(t, callRepoTool(name, otherPaths[0])); !slices.Equal(out.Paths, otherPaths[:1]) {
			t.Errorf("%s of %q: %v", name, otherPaths[0], out.Paths)
		}
	}
	if out := testRepoOutOf(t, callRepoTool("test_repo_list", "")); !slices.Equal(out.Paths, otherPaths) {
		t.Errorf("the mailbox's listing %v", out.Paths)
	}
	// a vault name below the top, as ms/vault, is no vault entry
	if out := testRepoOutOf(t, callRepoTool("test_repo_list", "ms")); !slices.Equal(out.Paths, []string{"ms/vault"}) {
		t.Errorf("the listing of ms: %v", out.Paths)
	}
	// and the mail families are the mail row's (MAILCAL-M13-08)
	wantMcpError(t, callRepoTool("test_repo_list", "m"), McpCodeRefused, "mail_list and mail_read")

	unknown := env.callTool(conn, "2025-06-18", "test_repo_read", map[string]any{"repo": sidecar.NewId().String(), "path": otherPaths[0]})
	wantMcpError(t, unknown, McpCodeRefused, "does not hold")
}

// An agents' inbox takes messages only (DESIGN-COMPUTE §20.4, D-SKILL-7): evs_write and evs_delete of inbox and of
// anything under it in an agent and an agents repo, and in a general repo the network calls the Team inbox or cannot
// say is not, refused with the row's text; reads pass, and so do writes outside inbox/ and in an ordinary general
// repo; the target of a call through a network that knows its repos carries what it says.
func TestGuardRefusesWritesUnderAnAgentsInbox(t *testing.T) {
	message := "inbox/5f1c2a3b4c5d6e7f8091a2b3c4d5e6f7/92de04ec55e4fd17325a86c562906b65.json"
	refused := []McpTarget{}
	for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_AGENT, protocol.RepoKind_REPO_KIND_AGENTS} {
		for _, operation := range []McpRepoOperation{McpRepoWrite, McpRepoDelete} {
			for _, path := range []string{"inbox", "inbox/5f1c2a3b4c5d6e7f8091a2b3c4d5e6f7", message} {
				refused = append(refused, McpTarget{Kind: McpTargetRepo, RepoKind: kind, Operation: operation, Path: path})
			}
		}
	}
	refused = append(refused, McpTarget{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_GENERAL, Operation: McpRepoWrite,
		Path: message, TeamInbox: true})
	for _, target := range refused {
		refusal := McpGuard([]McpTarget{target})
		if refusal == nil || !strings.Contains(refusal.Message, "agents' inbox takes messages only") {
			t.Errorf("%+v: %v", target, refusal)
		}
	}
	passed := []McpTarget{
		{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_AGENT, Operation: McpRepoRead, Path: message},
		{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_AGENT, Operation: McpRepoList, Path: "inbox"},
		{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_AGENT, Operation: McpRepoWrite, Path: "notes/plan.md"},
		{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_AGENTS, Operation: McpRepoWrite, Path: "inboxes/x"},
		{Kind: McpTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_GENERAL, Operation: McpRepoWrite, Path: message},
	}
	for _, target := range passed {
		if refusal := McpGuard([]McpTarget{target}); refusal != nil {
			t.Errorf("%+v: %v", target, refusal)
		}
	}
	// a network that knows its repos says which general repo is the Team inbox; one that cannot say is taken as one
	teamInbox, other := sidecar.NewId(), sidecar.NewId()
	known := &guardTestInboxNetwork{inboxRepoIds: map[sidecar.Id]bool{teamInbox: true}}
	if !mcpTeamInbox(&McpCall{Network: known}, teamInbox) || mcpTeamInbox(&McpCall{Network: known}, other) {
		t.Error("a network that knows its repos was not taken at its word")
	}
	if !mcpTeamInbox(&McpCall{}, other) {
		t.Error("a network that cannot say read as no Team inbox")
	}
}

// A network that knows which repos' inbox/ takes messages only.
type guardTestInboxNetwork struct {
	McpNetwork
	inboxRepoIds map[sidecar.Id]bool
}

func (self *guardTestInboxNetwork) AgentsInboxRepo(repoId sidecar.Id) bool {
	return self.inboxRepoIds[repoId]
}

// A mailbox's mail families (DESIGN-COMPUTE §23.4; MAILCAL-M13-08): its raw messages, group references, message list
// and flags, each family's directory and what is under it.
func testMailFamilyPaths() []string {
	month := sidecar.MailYearMonth(202611)
	return []string{
		sidecar.MailMessagePath(month, testMessageId), sidecar.MailGroupRefPath(month, testMessageId),
		sidecar.MailIndexPath(month, 1), sidecar.MailFlagPath(month, 1), "m", "r", "i", "f", "m/vault",
	}
}

// MAILCAL-M13-08: every evs tool, search tool and ur://evs resource is refused a mailbox's and a group inbox's m/, r/,
// i/ and f/ by the mail row's text, a general repo's while mailcfg has not ruled out a group inbox; a general repo
// mailcfg rules out, another kind of repo, and a path that only starts with a family's letter pass; naming the repo
// passes.
func TestMailAgentRefusedPath(t *testing.T) {
	const mailRefusal = "MCP never reaches a mailbox's mail through evs: use mail_list and mail_read"
	for _, reach := range testRepoReaches {
		if reach.operation == McpRepoName || reach.operation == McpRepoSearch {
			// naming the repo names nothing in it, and a search reads mail through its index (§16.10)
			if refusal := McpGuard([]McpTarget{testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, reach.operation, "", "m/202611")}); refusal != nil {
				t.Errorf("%s of the mailbox's m/: %v", reach.reach, refusal)
			}
			continue
		}
		for _, path := range testMailFamilyPaths() {
			for _, target := range []McpTarget{
				testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, reach.operation, "", path),
				testRepoTarget(protocol.RepoKind_REPO_KIND_GENERAL, reach.operation, "", path),
			} {
				refusal := McpGuard([]McpTarget{target})
				if refusal == nil || refusal.Code != McpCodeRefused || (refusal.Message != mailRefusal && refusal.Message != testVaultRefusal) {
					t.Errorf("%s of a %s's %q: %v", reach.reach, target.RepoKind, path, refusal)
				}
			}
			ordinary := testRepoTarget(protocol.RepoKind_REPO_KIND_GENERAL, reach.operation, "", path)
			ordinary.OrdinaryFileRepo = true
			if refusal := McpGuard([]McpTarget{ordinary}); refusal != nil && refusal.Message == mailRefusal {
				t.Errorf("%s of an ordinary repo's %q: %v", reach.reach, path, refusal)
			}
			if refusal := McpGuard([]McpTarget{testRepoTarget(protocol.RepoKind_REPO_KIND_RECORD, reach.operation, "", path)}); refusal != nil {
				t.Errorf("%s of a record repo's %q: %v", reach.reach, path, refusal)
			}
		}
		for _, path := range []string{"ms", "mx/1", "index", "flags/1", "rr"} {
			if refusal := McpGuard([]McpTarget{testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, reach.operation, "", path)}); refusal != nil {
				t.Errorf("%s of the mailbox's %q: %v", reach.reach, path, refusal)
			}
		}
	}
	if refusal := McpGuard([]McpTarget{testRepoTarget(protocol.RepoKind_REPO_KIND_MAILBOX, McpRepoName, "", "")}); refusal != nil {
		t.Errorf("naming the mailbox: %v", refusal)
	}
	if !sidecar.MailAgentRefusedPath(protocol.RepoKind_REPO_KIND_MAILBOX, "m/202611/ab/x", false) ||
		sidecar.MailAgentRefusedPath(protocol.RepoKind_REPO_KIND_GENERAL, "m/202611/ab/x", true) {
		t.Error("MailAgentRefusedPath")
	}
}
