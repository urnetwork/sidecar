// The record's production authority over a verified authorization log, including past pins and per-vault consent.

package sidecar

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only consented owners write their vault. Other devices can deposit, and read-only owners can deposit receipts.
func TestRecordAuthPublishedLogRightsAtTheirOwnPin(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	member := world.net.device("directory member first device", world.MemberId)
	mailboxId := testConfigId("record receipt mailbox")
	world.net.mustPost(member, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: mailboxId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
	})
	state := world.net.log.State()
	auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
	if id, ok := auth.Vault(world.MemberId); !ok || id != world.VaultId {
		t.Fatalf("member vault %s, %v", id, ok)
	}
	if !auth.Consented(world.VaultId, world.MemberDevice) || !auth.Writes(world.VaultId, world.MemberDevice) ||
		!auth.Reads(world.VaultId, world.MemberDevice) || !auth.Admins(world.VaultId, world.MemberDevice) {
		t.Fatal("the creator lost its vault")
	}
	// the deposit its write implies (QD-1173) is none of the record's: its stream is its route, and a gap in it
	// alarms at once
	if auth.Deposits(world.VaultId, world.MemberDevice) {
		t.Fatal("the vault's writer reads as a depositor of its own log")
	}
	if auth.Consented(world.VaultId, world.Unconsented) || !auth.Deposits(world.VaultId, world.Unconsented) ||
		auth.Reads(world.VaultId, world.Unconsented) || auth.Writes(world.VaultId, world.Unconsented) {
		t.Fatal("a depositor acquired owner access")
	}
	if !auth.Consented(world.VaultId, world.ReadOnly) || !auth.Reads(world.VaultId, world.ReadOnly) ||
		!auth.ReceiptOnly(world.VaultId, world.ReadOnly) || auth.Writes(world.VaultId, world.ReadOnly) ||
		auth.Admins(world.VaultId, world.ReadOnly) {
		t.Fatal("read-only owner rights")
	}
	if auth.Reads(world.VaultId, world.OwnerDevice) || auth.Admins(world.VaultId, world.OwnerDevice) ||
		auth.Admins(world.GeneralRepoId, world.MemberDevice) {
		t.Fatal("record administration crossed the vault or log kind")
	}
	if !auth.Deposits(mailboxId, world.ReadOnly) || !auth.ReceiptOnly(mailboxId, world.ReadOnly) ||
		auth.Reads(mailboxId, world.ReadOnly) || auth.Admins(mailboxId, world.MemberDevice) {
		t.Fatal("mailbox receipts and record log powers crossed")
	}
	historical, err := auth.At(world.PinAt(world.VaultAt))
	if err != nil || !historical.Writes(world.VaultId, world.Revoked) || auth.Writes(world.VaultId, world.Revoked) {
		t.Fatalf("historical membership: %v", err)
	}
	ended, ok, err := auth.RightEnded(world.VaultId, world.Revoked, world.VaultAt)
	if err != nil || !ok || ended != world.net.statesAt[world.RevokedAt].TimeMs() {
		t.Fatalf("wrong right-end time %d, %v, %v", ended, ok, err)
	}
	if !bytes.Equal(auth.IdentityKey(world.Revoked), historical.IdentityKey(world.Revoked)) {
		t.Fatal("revocation discarded the historical signer")
	}
	if _, err := auth.At(&bridge.AuthPin{Version: world.Tip(), Chain: make([]byte, 32)}); !errors.Is(err, ErrRecordAuthOffChain) {
		t.Fatalf("wrong-chain pin: %v", err)
	}
	if _, err := auth.AtPosition(world.Tip() + 1); !errors.Is(err, ErrRecordAuthAhead) {
		t.Fatalf("ahead pin: %v", err)
	}
	if _, ended, err := auth.RightEnded(world.VaultId, world.MemberDevice, world.VaultAt); err != nil || ended {
		t.Fatalf("a standing writer's right: %v, %v", ended, err)
	}
	// A later compromise reaches signed entries from before the original lost revocation.
	revoke := &bridge.SidecarRevoke{Header: world.net.header(), SidecarId: world.Revoked.Bytes(),
		Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, SinceN: world.VaultAt}
	world.net.mustPost(member, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
	if since, ok := NewRecordAuthView(world.net.log.State()).CompromisedSince(world.Revoked); !ok || since != world.VaultAt {
		t.Fatalf("later compromise did not reach its original pin: %d, %v", since, ok)
	}
}

// Past what the log retains the state answers neither that a writer's right ended nor that it held.
func TestRecordAuthRightEndedAnswersNothingPastRetention(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	world.FoldPastRetention(t)
	auth := NewRecordAuthView(world.net.log.State())
	if _, err := auth.At(world.PinAt(world.VaultAt)); !errors.Is(err, ErrRecordAuthNotRetained) {
		t.Fatalf("a pin before retention: %v", err)
	}
	for _, sidecarId := range []Id{world.MemberDevice, world.Revoked} {
		if endMillis, ended, err := auth.RightEnded(world.VaultId, sidecarId, world.VaultAt); ended || endMillis != 0 || !errors.Is(err, ErrRecordAuthNotRetained) {
			t.Fatalf("an interval before retention: %d, %v, %v", endMillis, ended, err)
		}
	}
	if !auth.Writes(world.VaultId, world.MemberDevice) {
		t.Fatal("the member's device no longer writes its vault")
	}
}

// A device that is revoked, and an enclave whose admission lapsed, sends nothing more: a body of its that never came reads
// dropped, and no redaction waits for it. The view still names whose it was. One that is suspended may come back.
func TestRecordWriterGoneOnceItsAdmissionEnded(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	state := world.net.log.State()
	lapsesMs := state.TimeMs() + time.Hour.Milliseconds()
	rows := state.Rows()
	for _, row := range rows.Sidecars {
		if bytes.Equal(row.GetSidecarId(), world.Enclave.Bytes()) {
			row.NotAfter = lapsesMs
		}
	}
	if verdict := world.net.pushBase(world.net.owner, rows, world.net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state = world.net.log.State()
	now, later := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs())), newConfigRecordAuth(state, time.UnixMilli(lapsesMs))
	if _, member := now.Member(world.Revoked); !member {
		t.Fatal("a revoked device lost the member its entries are of")
	}
	for name, c := range map[string]struct {
		auth     RecordAuthView
		writerId Id
		want     bool
	}{
		"a member's device":      {auth: now, writerId: world.MemberDevice},
		"a revoked device":       {auth: now, writerId: world.Revoked, want: true},
		"a suspended device":     {auth: now, writerId: world.Suspended},
		"before its time is up":  {auth: now, writerId: world.Enclave},
		"once its time is up":    {auth: later, writerId: world.Enclave, want: true},
		"a device never let in":  {auth: now, writerId: NewId(), want: true},
		"a removed member's one": {auth: now, writerId: world.LeftDevice, want: true},
	} {
		if gone := recordWriterGone(c.auth, c.writerId); gone != c.want {
			t.Errorf("%s: gone %t, want %t", name, gone, c.want)
		}
	}
}
