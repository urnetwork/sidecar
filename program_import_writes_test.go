//go:build !ios_extension && !sidecar_http && !js

// The host simulates a consumed local decision. No broker or setting
// supplied by the tool is allowed to provide authority.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

type importWriteFixture struct {
	active  ProgramImportExecution
	seen    []ProgramImportWrite
	expires time.Time
	refuse  string
	// nothing can leave the import's enclave now
	contained bool
}

func (self *importWriteFixture) CurrentImportRun(ctx context.Context) (*ProgramImportExecution, error) {
	active := self.active
	return &active, nil
}

func (self *importWriteFixture) ImportBranchProtected(ctx context.Context, repo Id, name string) (bool, error) {
	return name == "main" || name == "protected", nil
}

// Unless the test says that nothing can leave the enclave.
func (self *importWriteFixture) ImportReachesOut(ctx context.Context) bool {
	return !self.contained
}

func (self *importWriteFixture) ConsumeImportWrite(ctx context.Context, request ProgramImportWrite, digest ProgramSha256) (*ProgramImportWriteUse, error) {
	self.seen = append(self.seen, request)
	raw, err := programCanonicalJson(request)
	if err != nil || digest != sha256.Sum256(raw) {
		return nil, ErrProgramImportHeld
	}
	switch self.refuse {
	case "declined":
		return nil, ErrProgramImportHeld
	case "pending":
		return nil, nil
	case "digest":
		digest[0] ^= 1
	case "new run":
		self.active.RunId = NewId()
	case "expired":
		self.expires = self.expires.Add(-time.Minute)
	}
	return &ProgramImportWriteUse{RequestId: NewId(), Digest: digest, NotAfter: self.expires}, nil
}

// Each write is bound to the exact authenticated current run and installed pin.
func testImportWrites() (*ProgramImportWrites, *importWriteFixture) {
	active := ProgramImportExecution{MemberId: NewId(), AgentId: NewId(), EntryId: NewId(), RunId: NewId(), NetworkId: NewId(),
		ProgramId: NewId(), EnclaveId: NewId(), Incarnation: 1, Tainted: true}
	now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	host := &importWriteFixture{active: active, expires: now.Add(time.Minute)}
	return &ProgramImportWrites{name: "stackpack", entryId: active.EntryId, programId: active.ProgramId, enclaveId: active.EnclaveId,
		networkId: active.NetworkId, clock: fixedClock{at: now}, host: host}, host
}

func TestProgramImportWritePark(t *testing.T) {
	ctx := t.Context()
	for _, failure := range []string{"pending", "declined", "digest", "expired", "new run", ""} {
		gate, host := testImportWrites()
		host.refuse = failure
		active := host.active
		if err := gate.Tool(ctx, active.NetworkId, active.RunId, &active.AgentId, "mail_read", []byte("{}"), false); err != nil || len(host.seen) != 0 {
			t.Fatal("held a tainted read")
		}
		if err := gate.Tool(ctx, active.NetworkId, active.RunId, &active.AgentId, "enclave_list", []byte("{}"), false); err == nil {
			t.Fatal("let a container control an enclave")
		}
		args := []byte(`{"path":"notes","content":"first"}`)
		want := bytes.Clone(args)
		err := gate.Tool(ctx, active.NetworkId, active.RunId, &active.AgentId, "evs_write", args, true)
		args[0] = 0
		if (err != nil) != (failure != "") || len(host.seen) != 1 || !bytes.Equal(host.seen[0].Arguments, want) || host.seen[0].Name != "stackpack" {
			t.Fatalf("unexpected %s %v", failure, err)
		}
	}
	gate, host := testImportWrites()
	run := host.active
	if err := gate.Tool(ctx, run.NetworkId, run.RunId, &run.AgentId, "mail_send", []byte(`{"to":"example","to":"other"}`), true); err == nil {
		t.Fatal("ambiguous send")
	}
	host.active.Tainted = false
	if err := gate.Tool(ctx, run.NetworkId, run.RunId, &run.AgentId, "mail_send", []byte("{}"), true); err == nil || len(host.seen) != 0 {
		t.Fatal("untainted import")
	}
}

// A private read waits for the person where the import's enclave reaches out as the read is made, and for nobody where it
// doesn't (§43.8): one binding follows its enclave's reach as it changes (QD-2062).
func TestProgramImportPrivateRead(t *testing.T) {
	gate, host := testImportWrites()
	run := host.active
	for _, contained := range []bool{false, true, false} {
		host.contained = contained
		for _, private := range []bool{false, true} {
			host.seen, host.refuse = nil, "declined"
			_, err := gate.AdmitCall(t.Context(), run.NetworkId, run.RunId, &run.AgentId, "mail_read", []byte(`{"id":"202612/1"}`), false, private)
			if asked := private && !contained; asked != (err != nil) || asked != (len(host.seen) == 1) || asked && !host.seen[0].Private {
				t.Fatalf("contained %t, private %t: %v, asked %+v", contained, private, err, host.seen)
			}
		}
		if _, err := gate.AdmitCall(t.Context(), run.NetworkId, run.RunId, &run.AgentId, "mail_send", []byte(`{}`), true, false); err == nil || len(host.seen) == 0 || host.seen[len(host.seen)-1].Private {
			t.Fatalf("a send, contained %t: %v, asked %+v", contained, err, host.seen)
		}
	}
}

// The card of a private read says where the person's data goes, which its arguments do not. Another write's says nothing of it.
func TestProgramImportCardSaysWhereAPrivateReadGoes(t *testing.T) {
	for _, private := range []bool{false, true} {
		write := ProgramImportWrite{Execution: ProgramImportExecution{EnclaveId: NewId(), MemberId: NewId(), AgentId: NewId()}, Name: "Stackpack",
			Operation: "mail_read", Arguments: []byte(`{"id":"202612/1"}`), Private: private}
		raw, err := programCanonicalJson(write)
		if err != nil {
			t.Fatal(err)
		}
		card, err := write.card(sha256.Sum256(raw), testServiceSecrets{})
		if err != nil {
			t.Fatal(err)
		}
		text := card.Action.GetSend().GetText()
		if !strings.Contains(text, `{"id":"202612/1"}`) || strings.Contains(text, "your private data. It goes into Stackpack's container") != private {
			t.Errorf("a read that is private %t shows %q", private, text)
		}
	}
}

// The local gate adds no powers. Only the verified private ref skips a card.
func TestProgramImportGitWritePark(t *testing.T) {
	gate, host := testImportWrites()
	push := func(branch string) error {
		_, err := gate.push(t.Context(), NewId(), branch, nil, EvsGitOid{1}, 0, ProgramSha256{})
		return err
	}
	if err := push("ur/stackpack/fix"); err != nil || len(host.seen) != 0 {
		t.Fatal(err)
	}
	for _, branch := range []string{"main", "protected", "ur/stackpack/../main"} {
		if push(branch) == nil {
			t.Fatalf("accepted %s", branch)
		}
	}
	if len(host.seen) != 0 {
		t.Fatal("offered protected branch")
	}
	host.refuse = "pending"
	if push("ur/stackpack-other/fix") == nil || len(host.seen) != 1 {
		t.Fatal("another branch was not parked")
	}
	host.refuse = ""
	if err := push("work/fix"); err != nil || len(host.seen) != 2 || host.seen[1].NewHead != (EvsGitOid{1}).String() {
		t.Fatal("reviewed push", err)
	}
}

// An upload already in progress grants no POST after the deadline.
func TestProgramImportPushDeadline(t *testing.T) {
	gate, host := testImportWrites()
	check, err := gate.push(t.Context(), NewId(), "work/change", nil, EvsGitOid{1}, 0, ProgramSha256{})
	if err != nil || check == nil || check() != nil {
		t.Fatal(err)
	}
	gate.clock = fixedClock{at: host.expires}
	if check() == nil || len(host.seen) != 1 {
		t.Fatal("reused or renewed expired push")
	}
}
