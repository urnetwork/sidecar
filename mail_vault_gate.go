// The gate on a mailbox's vault/ files (§15.8, §11.12; R-MAIL-4): the member's saved logins, the reverse alias key and
// Block Wizard's keys. Every device of the member can open them, so whatever reads files of a repo by path could hand
// a login's password to any program of the member, an agent's among them. A read of the family is therefore refused
// unless its caller says which reader it is, and only the readers named here are one:
//
//	file      each read that opens a version's content asks first (versionFields, evs_reconstruct.go), whatever it is
//	          for: a head read, an older version, the cache away from the holder, a search, an export
//	history   a git push's history blobs name no path, so a mailbox gives none (evs_export.go)
//	queue     a waiting change's content (evs_queue_read.go)
//	unnamed   a file of a mailbox whose path the reader does not know is refused as one of the family is; a deposit,
//	          which has its random id in a path's place, is none
//
// A read asks of the path a version stands at, so a login that stood outside vault/ would open to any reader there. No
// call moves or copies a mailbox's file: git and an import are refused one (ErrEvsMailboxGit, ErrEvsMailboxImport), and
// evs has no move. Whatever comes to offer one asks this gate first, and leaves vault/ where it is.
//
// What stays sealed asks nothing: an export of the store, a replica, a backup. Neither do names, versions and sizes: a
// login's file is named by a random id.
//
// The kind is the repo's at the newest verified config. A read that cannot learn it is refused, as the receipt gate
// refuses it.
//
// On every leg. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The mailbox family the gate closes (§15.7).
const mailVaultFamily = "vault"

var (
	// A read of a mailbox's vault/ file by anything but the vault's own code.
	ErrMailVaultClosed = errors.New("evs: a mailbox's saved logins are opened in Burner alone")
	// A git repository's history into a mailbox, and git over one: leaving the logins out of a clone would change every commit's id.
	ErrEvsMailboxImport = errors.New("a mailbox takes no import of a git repository")
	ErrEvsMailboxGit    = errors.New("a mailbox can't be cloned, fetched or mounted with git, because its saved logins would come with it. Use ur evs export: it writes the mail without them")
)

// A reader the gate lets through. TestMailVaultReadersAreTheseAlone holds each to the functions that may take it.
type mailVaultReader string

const (
	// The vault itself, behind which the apps, passkeys, fills and Block Wizard are (NewMailVault).
	mailVaultReaderVault mailVaultReader = "vault"
	// A merge of two stores' mailboxes, which writes the source's files into the destination's vault (mail_merge.go).
	mailVaultReaderMerge mailVaultReader = "merge"
	// A write that reads the version it writes over: what it reads goes into the same path's next version, sealed, and
	// nowhere else. The planner and a rekey (readBaseKeys), a history drop's kept version, a prefix repair and a change
	// of versioning.
	mailVaultReaderRewrite mailVaultReader = "rewrite"
)

// The key of a read's reader in its ctx.
type mailVaultReaderKey struct{}

// ctx of a read by reader.
func withMailVaultReader(ctx context.Context, reader mailVaultReader) context.Context {
	return context.WithValue(ctx, mailVaultReaderKey{}, reader)
}

// Whether path is the vault family or under it. evs takes no path with an empty name (evs_token.go), so there is no
// other spelling.
func mailVaultFamilyPath(path string) bool {
	return path == mailVaultFamily || strings.HasPrefix(path, mailVaultFamily+"/")
}

// The gate on one version of a read, before anything of it is opened: see the file header.
func (self *EvsRepo) checkMailVaultRead(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) error {
	if result.receiptExempt {
		// the config repo's head reader, which holds no state yet
		return nil
	}
	path := result.exportPath
	if read := result.pathOf(verified); read != nil {
		if len(read.token) != 0 {
			return nil
		}
		path = read.path
	}
	return self.checkMailVaultPath(ctx, path)
}

// The gate on path, "" where the reader does not know it.
func (self *EvsRepo) checkMailVaultPath(ctx context.Context, path string) error {
	if path != "" && !mailVaultFamilyPath(path) {
		return nil
	}
	if reader, ok := ctx.Value(mailVaultReaderKey{}).(mailVaultReader); ok && reader != "" {
		return nil
	}
	mailbox, err := self.isMailbox()
	if err != nil {
		return err
	}
	if mailbox {
		return ErrMailVaultClosed
	}
	return nil
}

// Whether the repo is a member's mailbox.
func (self *EvsRepo) isMailbox() (bool, error) {
	kind, err := self.repoKind()
	return kind == protocol.RepoKind_REPO_KIND_MAILBOX, err
}

// ErrEvsMailboxGit for a mailbox: what git asks before it makes, serves or fetches anything.
func (self *EvsRepo) checkMailboxGit() error {
	mailbox, err := self.isMailbox()
	if err != nil {
		return err
	}
	if mailbox {
		return ErrEvsMailboxGit
	}
	return nil
}
