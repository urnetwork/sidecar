//go:build !ios_extension

// RECORD.md section 11's attestation, on every leg but the iOS extension, which forwards alone (Q-RECORD-7; owner
// decision 453): a person's signed statement, reviewed, tested or approved, about commits they name. Its body's rules
// stand with every other body's, in record_body.go, which each reader of a record holds a stored one to.
//
//	who      a person, by a command confirmed on /dev/tty or in an app's UI, on a member's own device: a tagged
//	         sidecar files none, no MCP tool reaches it, and a caller with a harness process among its ancestors is
//	         refused, so a prompt-injected agent states nothing in a person's name
//	entry    kind attestation, source approver, no run: in the person's vault, and in a team the same statement in
//	         the team record too (section 6.3's row), each signed as every entry's header is by the device's key
//	commits  1 to 64 full git object names, SHA-1's or SHA-256's, as the person gave them: nothing here holds that a
//	         commit exists or that the person read it
//	gate     none. It is outside the I-8 gate, is never called an approval, and binds no merge: it shows who said so
//	sshsig   left empty: the owner dropped SSHSIGs from v0 (record_verify_packet.go's step 7)
//
// The entry is journaled when Attest returns and leaves as every entry does, so a device that is offline attests too.
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The request names no statement, no commit, a commit that is not a full object name, or text past its cap.
	ErrRecordAttestArgs = errors.New("record attestation request invalid")
	// The caller has a harness process among its ancestors, or its ancestry cannot be read.
	ErrRecordAttestHarness = errors.New("record attestation refused under a harness process")
	// The act is a person's: it takes a command confirmed on /dev/tty or in an app's UI.
	ErrRecordAttestUnconfirmed = errors.New("record attestation takes a confirmed command")
	// This sidecar is no member's device, so no person speaks from it.
	ErrRecordAttestNoMember = errors.New("record attestation comes from a member's own device")
)

// The word of a statement, or its number for one this build does not name.
func (self RecordStatement) String() string {
	if name, ok := recordStatementNames[self]; ok {
		return name
	}
	return fmt.Sprintf("statement %d", uint32(self))
}

// The statement text names: reviewed, tested or approved.
func ParseRecordStatement(text string) (RecordStatement, error) {
	for statement, name := range recordStatementNames {
		if name == text {
			return statement, nil
		}
	}
	return RecordStatementUnspecified, fmt.Errorf("%w: a statement is reviewed, tested or approved, not %q", ErrRecordAttestArgs, text)
}

// What a person states.
type RecordAttestArgs struct {
	Statement RecordStatement
	// Full git object names in lowercase hex.
	Commits []string
	// The evs repo the commits are in, nil for a repo elsewhere.
	RepoId *Id
	// The person's own words, empty for none.
	Note string
	// The person confirmed the command on /dev/tty or in an app's UI.
	Confirmed bool
	// The calling process has a harness process among its ancestors, or its ancestry could not be read.
	HarnessAncestor bool
}

// Files a person's statement and answers its entries as Append does: the vault's, then in a team the team record's and
// the vault's copy of it. A confirmed command only. ErrRecordLogUnread before this device has read the network's config.
func (self *SidecarRecord) Attest(ctx context.Context, args *RecordAttestArgs) ([]*RecordEntryRef, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no request", ErrRecordAttestArgs)
	}
	body := &protocol.AttestationBody{Statement: uint32(args.Statement), Commits: slices.Clone(args.Commits), Note: args.Note}
	if args.RepoId != nil {
		body.RepoId = args.RepoId.Bytes()
	}
	if err := recordAttestationValidate(body); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRecordAttestArgs, err)
	}
	if args.HarnessAncestor {
		return nil, ErrRecordAttestHarness
	}
	if !args.Confirmed {
		return nil, ErrRecordAttestUnconfirmed
	}
	auth := self.writer.auth()
	if _, ok := auth.Member(self.writer.sidecarId); !ok {
		if _, unread := auth.(RecordAuthUnavailable); unread {
			// whose device this is the config says, and it may well be a member's
			return nil, ErrRecordLogUnread
		}
		return nil, ErrRecordAttestNoMember
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.writer.Append(&RecordDraft{Kind: RecordKindAttestation, Source: RecordSourceApprover, NoSession: true, Body: body})
}
