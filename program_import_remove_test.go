//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// The fake consumes the action at the same interface as a local host. It
// has no operation on a repository or on the person's existing history.
type importRemoveFixture struct {
	*importUpdateFixture
	target    ProgramRemoveTarget
	reject    string
	approvals int
	deletes   int
}

// Return the current version only.
func (self *importRemoveFixture) ImportTarget(ctx context.Context, ref *ProgramImportReference) (*ProgramRemoveTarget, error) {
	if !self.matchesInstallation(ref) {
		return nil, ErrProgramImportChanged
	}
	return &self.target, nil
}

// An unavailable approval or an unrelated action cannot open this callback.
func (self *importRemoveFixture) ApproveImportRemoval(ctx context.Context, entryId Id, action *StoredCanonicalAction, use func(*StoredCanonicalAction) error) error {
	if entryId != self.target.EntryId || action.Action.GetKind() != uint32(SidecarActionEnclaveDelete) || action.Action.GetVersion() != canonicalActionVersionCompute {
		self.t.Fatal("wrong delete action")
	}
	self.approvals++
	switch self.reject {
	case "unapproved":
		return nil
	case "bytes":
		action.Bytes[0] ^= 1
	case "subject":
		action.Action.Subject[0] ^= 1
	}
	return use(action)
}

// The current snapshot and version must both match before recording removal.
func (self *importRemoveFixture) DeleteImport(ctx context.Context, entryId Id, before, removed *ProgramImportReference, action *StoredCanonicalAction) error {
	if self.reject == "snapshot" || !self.matchesInstallation(before) || entryId != self.target.EntryId || !removed.Removed ||
		removed.Enclave != "" || removed.Snapshot != "" || !proto.Equal(before.detail(), removed.detail()) ||
		!proto.Equal(action.Action.Enclave, self.target.Enclave) {
		return ErrProgramImportChanged
	}
	self.deletes++
	self.saved[0] = &ProgramImportProgress{Phase: "removed", Reference: removed}
	return nil
}

// Removal consumes an approval for exactly the reviewed enclave. Failed
// removals leave the installed history and snapshot reference undisturbed.
func TestProgramImportRemoval(t *testing.T) {
	ctx := t.Context()
	for _, failure := range []string{"version", "incarnation", "enclave", "unapproved", "bytes", "subject", "snapshot", "content", ""} {
		settings, base, name := testImportUpdate(t)
		action := testComputeActions(t)[SidecarActionEnclaveDelete]
		installed := base.saved[0].Reference
		id, err := ParseId(installed.Enclave)
		if err != nil {
			t.Fatal(err)
		}
		action.Enclave.EnclaveId = id.Bytes()
		host := &importRemoveFixture{importUpdateFixture: base, reject: failure, target: ProgramRemoveTarget{
			EntryId: NewId(), Subject: NewId(), Enclave: action.Enclave,
		}}
		settings.ImportHost = host
		review, err := settings.ReviewPackRemoval(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(review.Line, "deletes the enclave and its snapshot") || !strings.Contains(review.Line, "history, branches and open pull requests stay") {
			t.Fatalf("the review says %q", review.Line)
		}
		if err := settings.RemovePack(ctx, name, review.Digest, false); err == nil || host.approvals != 0 {
			t.Fatal("removed without confirmation")
		}
		switch failure {
		case "version":
			host.target.EntryId = NewId()
		case "content":
			installed.Fields.Commit = strings.Repeat("b", 40)
		case "incarnation":
			host.target.Enclave.Incarnation++
		case "enclave":
			host.target.Enclave.EnclaveId = NewId().Bytes()
		}
		err = settings.RemovePack(ctx, name, review.Digest, true)
		if failure == "content" && (!errors.Is(err, ErrProgramImportChanged) || host.approvals != 0) {
			t.Fatalf("changed content reached approval or escaped review: %v", err)
		}
		if failure != "" {
			if err == nil || host.deletes != 0 || host.saved[0].Reference != installed || installed.Removed {
				t.Errorf("accepted %s", failure)
			}
			continue
		}
		if err != nil || host.approvals != 1 || host.deletes != 1 || !host.saved[0].Reference.Removed || installed.Removed {
			t.Fatalf("missing removal %v", err)
		}
		if _, err := settings.ReviewPackRemoval(ctx, name); err == nil {
			t.Fatal("offered removal twice")
		}
	}
}
