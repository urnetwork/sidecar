//go:build !ios_extension && !sidecar_http && !js

// An import's archives in its person's vault (§43.7), through the store client the device writes everything else with.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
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
