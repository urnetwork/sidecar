//go:build !ios_extension && !sidecar_http && !js

// An import's archives in its person's vault (§43.7), through the store client the device writes everything else with.
package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// What a Get writes the vault reads back whole and within its bound, and a removed import answers nothing.
func TestProgramImportMemberVault(t *testing.T) {
	writer, enclaveId := newEvsTestWriter(t), NewId()
	vault := &programImportMemberVault{client: func() *EvsClient { return writer.test.client }}
	vaultId, snapshot, pack := writer.world.repoId, programImportSnapshotPath(enclaveId), programImportPackPath(enclaveId)
	files := map[string][]byte{snapshot: bytes.Repeat([]byte("snapshot "), 4096), pack: []byte("pack")}
	for path, content := range files {
		writer.server.know(path)
		if err := vault.write(t.Context(), vaultId, path, bytes.NewReader(content), int64(len(content))); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		read := &bytes.Buffer{}
		if err := vault.read(t.Context(), vaultId, path, int64(len(content)), read); err != nil || !bytes.Equal(read.Bytes(), content) {
			t.Fatalf("%s reads back as %d bytes, not %d: %v", path, read.Len(), len(content), err)
		}
	}
	if err := vault.read(t.Context(), vaultId, snapshot, 16, &bytes.Buffer{}); err == nil {
		t.Error("a snapshot past its bound was read")
	}
	if err := vault.read(t.Context(), vaultId, programImportSnapshotPath(NewId()), 16, &bytes.Buffer{}); !errors.Is(err, ErrEvsPathAbsent) {
		t.Errorf("another import's snapshot: %v", err)
	}

	missing := &programImportMemberVault{client: func() *EvsClient { return nil }}
	if err := missing.write(t.Context(), vaultId, pack, bytes.NewReader(nil), 0); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Errorf("a device with no store client wrote: %v", err)
	}
}

// The archives keep no versions where the network admits format 2, so evs purges what a removal replaces.
func TestProgramImportMemberVaultKeepsNoVersions(t *testing.T) {
	for admitted, kept := range map[bool]protocol.EvsVersioning{
		false: protocol.EvsVersioning_EVS_VERSIONING_KEPT, true: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS,
	} {
		writer, path := newEvsTestWriter(t), programImportSnapshotPath(NewId())
		writer.server.format2 = admitted
		writer.test.client.SetFormat2Source(func() bool { return admitted })
		if admitted {
			writer.test.client.EnableFormat2Reader()
		}
		writer.server.know(path)
		vault := &programImportMemberVault{client: func() *EvsClient { return writer.test.client }}
		if err := vault.write(t.Context(), writer.world.repoId, path, strings.NewReader("snapshot"), 8); err != nil {
			t.Fatalf("with format 2 admitted %t: %v", admitted, err)
		}
		if entry := writer.entry(t, path); entry.GetVersioning() != uint32(kept) {
			t.Fatalf("with format 2 admitted %t the snapshot was written at versioning %d", admitted, entry.GetVersioning())
		}
	}
}

// A device that does not administer the vault removes an import's archives and asks evs for no ERASE, which only the
// vault's administrator may sign. Nor does it list the keys one would name, which takes every version an update replaced.
func TestProgramImportMemberVaultErase(t *testing.T) {
	writer, enclaveId := newEvsTestWriter(t), NewId()
	vault := &programImportMemberVault{client: func() *EvsClient { return writer.test.client }}
	vaultId, snapshot, pack := writer.world.repoId, programImportSnapshotPath(enclaveId), programImportPackPath(enclaveId)
	for _, path := range []string{snapshot, pack} {
		writer.server.know(path)
		if err := vault.write(t.Context(), vaultId, path, strings.NewReader("archive"), 7); err != nil {
			t.Fatal(err)
		}
		replaced := writer.entry(t, path).GetVersion()
		if err := vault.write(t.Context(), vaultId, path, strings.NewReader("updated"), 7); err != nil {
			t.Fatal(err)
		}
		func() {
			writer.world.stateLock.Lock()
			defer writer.world.stateLock.Unlock()
			delete(writer.world.paths[path].versions, replaced)
		}()
	}
	if administers, err := vault.administers(writer.repo); err != nil || administers {
		t.Fatalf("a device with no admin row administers the vault: %t, %v", administers, err)
	}
	// evs answers a removal and refuses an ERASE that anyone else signs
	removals := 0
	writer.server.onPush = func(statement *EvsStatement) {
		if removals++; statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) != 0 {
			t.Error("a device that does not administer the vault asked evs for an ERASE")
		}
	}
	for range 2 {
		// again once they are gone
		if err := vault.erase(t.Context(), vaultId, snapshot, pack); err != nil {
			t.Fatal(err)
		}
	}
	if removals != 2 {
		t.Fatalf("%d removals of two archives", removals)
	}
	for _, path := range []string{snapshot, pack} {
		if err := vault.read(t.Context(), vaultId, path, 16, &bytes.Buffer{}); !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("%s still answers: %v", path, err)
		}
	}
	writer.world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: writer.world.signer.sidecarId.Bytes()}}
	if administers, err := vault.administers(writer.repo); err != nil || !administers {
		t.Fatalf("the vault's administrator: %t, %v", administers, err)
	}
	// one that is not a consented device of the vault's owner signs none, whatever row it has
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	if administers, err := vault.administers(writer.repo); err != nil || administers {
		t.Fatalf("another member's device administers the vault: %t, %v", administers, err)
	}
}
