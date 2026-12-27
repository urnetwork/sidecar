//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which networks a status is written to with its versions kept.

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A status is written versionless, so nobody reads what an agent did before (DESIGN-COMPUTE 20.6).
func TestAgentStatusKeepsNoVersions(t *testing.T) {
	writer := newEvsTestWriter(t)
	path := agentStatusPath("fix")
	writer.server.know(path)
	data := []byte(`{"state":"idle"}`)
	if _, err := writer.repo.Write(t.Context(), &EvsWriteArgs{Path: path, Content: bytes.NewReader(data), Size: int64(len(data)), Versioning: EvsVersioningOff}); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, path); entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Fatalf("a status was written at versioning %d", entry.GetVersioning())
	}
}
