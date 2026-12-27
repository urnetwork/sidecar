//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Which networks a status is written to with its versions kept.

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A status is versionless where its network admits format 2. Outside the gate, on a held store for one, a versionless
// write is refused, so the status is written with its versions kept (DESIGN-COMPUTE 20.6).
func TestAgentStatusVersioningFollowsTheFormatGate(t *testing.T) {
	for _, test := range []struct {
		admitted   bool
		versioning string
		kept       protocol.EvsVersioning
	}{
		{admitted: false, versioning: EvsVersioningKeepSetting, kept: protocol.EvsVersioning_EVS_VERSIONING_KEPT},
		{admitted: true, versioning: EvsVersioningOff, kept: protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS},
	} {
		writer := newEvsTestWriter(t)
		writer.server.format2 = test.admitted
		client := writer.test.client
		client.SetFormat2Source(func() bool { return test.admitted })
		if test.admitted {
			client.EnableFormat2Reader()
		}
		versioning := agentStatusVersioning(writer.repo)
		if versioning != test.versioning {
			t.Fatalf("a status asked for versioning %q with format 2 admitted %t", versioning, test.admitted)
		}
		path := agentStatusPath("fix")
		writer.server.know(path)
		data := []byte(`{"state":"idle"}`)
		if _, err := writer.repo.Write(t.Context(), &EvsWriteArgs{Path: path, Content: bytes.NewReader(data), Size: int64(len(data)), Versioning: versioning}); err != nil {
			t.Fatalf("write a status with format 2 admitted %t: %v", test.admitted, err)
		}
		if entry := writer.entry(t, path); entry.GetVersioning() != uint32(test.kept) {
			t.Fatalf("a status with format 2 admitted %t was written at versioning %d", test.admitted, entry.GetVersioning())
		}
	}
}
