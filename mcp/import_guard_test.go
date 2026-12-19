//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A dedicated import with no available authorization must stay locked.
type testMcpImportNetwork struct {
	*fakeMcpToolNetwork
}

func (self *testMcpImportNetwork) ProgramImportWrites() *sidecar.ProgramImportWrites {
	return &sidecar.ProgramImportWrites{}
}

// Exercise the actual registered catalogue and binder. The failure is
// independent of whether the catalogue classifies a tool W or O.
func TestProgramImportToolAdmission(t *testing.T) {
	env := newTestToolEnv(t)
	env.daemon.hostNetwork(env.networkId, &testMcpImportNetwork{fakeMcpToolNetwork: env.tools})
	version := "2026-07-28"
	conn := env.conn(version)
	for _, name := range []string{"test_write", "test_act"} {
		response := env.callTool(conn, version, name, map[string]any{"text": "private"})
		if response.Error == nil || response.Error.Code != McpCodeRefused {
			t.Fatalf("%s escaped unavailable import review %+v", name, response.Error)
		}
	}
}
