//go:build !ios_extension && !sidecar_http

// The mail families no agent's evs tool reaches (DESIGN-COMPUTE §23.4's Tools row; Appendix D's §16.5-§16.6 row;
// R-MAILCAL-2, R-MAILCAL-8, I-9; MAILCAL-M13-08): a mailbox's and a group inbox's raw messages (m/), group references
// (r/), message list (i/) and flags (f/), so mail reaches an agent only through mail_list and mail_read, which taint the
// run before any of it is returned, and no agent writes a flag that would mark mail read or hide it. mcp/guard.go's
// row and the Harness's guard (harness_guard.go) each call MailAgentRefusedPath, so the two tables refuse alike, as
// harness_guard_parity_test.go holds them.
//
// A general repo is a group inbox where mailcfg names it one; the guard reads it as one unless a complete, verified
// view of mailcfg rules that out (ordinaryFileRepo), the closed direction, as the recipients row does for rcpt/.
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The families a mailbox and a group inbox hold mail in (§15.7): raw messages, group references, the message list and
// the flags.
var mailAgentRefusedFamilies = []string{mailMessageFamily, mailGroupRefFamily, mailIndexFamily, mailFlagFamily}

// Whether an agent's evs tool is refused path in a repo of kind: a mailbox's m/, r/, i/ and f/ families, each family's
// directory and everything under it, and a general repo's alike unless ordinaryFileRepo, a complete view of mailcfg
// having ruled out a group inbox.
func MailAgentRefusedPath(kind protocol.RepoKind, path string, ordinaryFileRepo bool) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_MAILBOX:
	case protocol.RepoKind_REPO_KIND_GENERAL:
		if ordinaryFileRepo {
			return false
		}
	default:
		return false
	}
	for _, family := range mailAgentRefusedFamilies {
		if path == family || strings.HasPrefix(path, family+"/") {
			return true
		}
	}
	return false
}

// Whether path, in a general repo, is one MailAgentRefusedPath would refuse there unless mailcfg rules out a group
// inbox: the paths an evs tool reads mailcfg for, as it does for rcpt/.
func MailAgentGroupPath(path string) bool {
	return MailAgentRefusedPath(protocol.RepoKind_REPO_KIND_GENERAL, path, false)
}
