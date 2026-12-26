//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's word on an import's calls: each one asked is kept and declined.
type testImportReviews struct {
	run   sidecar.ProgramImportExecution
	asked []sidecar.ProgramImportWrite
}

func (self *testImportReviews) CurrentImportRun(ctx context.Context) (*sidecar.ProgramImportExecution, error) {
	run := self.run
	return &run, nil
}

func (self *testImportReviews) ImportBranchProtected(ctx context.Context, repoId sidecar.Id, branch string) (bool, error) {
	return true, nil
}

func (self *testImportReviews) ImportReachesOut(ctx context.Context) bool {
	return true
}

func (self *testImportReviews) ConsumeImportWrite(ctx context.Context, request sidecar.ProgramImportWrite, digest sidecar.ProgramSha256) (*sidecar.ProgramImportWriteUse, error) {
	self.asked = append(self.asked, request)
	return nil, sidecar.ErrProgramImportHeld
}

// The network of an import's room that holds its person's mail.
type testImportMailNetwork struct {
	*fakeMcpMailNetwork
	writes *sidecar.ProgramImportWrites
}

func (self *testImportMailNetwork) ProgramImportWrites() *sidecar.ProgramImportWrites {
	return self.writes
}

// An import's read of the person's mail waits for them, by a tool and by a resource alike, and is shown to them as a read
// of their private data, which no write is. Declined, it reaches no mail.
func TestImportsReadOfMailWaitsForThePerson(t *testing.T) {
	env := newTestMailToolEnv(t)
	address := testMailAddress("me")
	entry, read := env.message("buyer@outside.example", "an order", "ten crates", false)
	env.mail.setPage("", entry)
	env.mail.setPage(address, entry)
	agentId, err := env.tools.ResolveAgentId("builder")
	if err != nil {
		t.Fatal(err)
	}
	reviews := &testImportReviews{run: sidecar.ProgramImportExecution{
		NetworkId: env.networkId, EntryId: sidecar.NewId(), ProgramId: sidecar.NewId(), RunId: env.runId, MemberId: sidecar.NewId(), AgentId: agentId,
		EnclaveId: sidecar.NewId(), Incarnation: 1, Tainted: true,
	}}
	// an import's call is held only in the network its daemon is a member of
	env.tools.identity = &sidecar.SidecarIdentity{NetworkId: env.networkId, SidecarId: env.tools.identity.SidecarId}
	env.daemon.hostNetwork(env.networkId, &testImportMailNetwork{
		fakeMcpMailNetwork: env.mailNetwork, writes: sidecar.NewProgramImportWritesForTest(t, reviews.run, reviews, env.clock),
	})
	conn := env.conn("2025-11-25")
	for _, c := range []struct {
		what    string
		call    func() *testMcpResponse
		private bool
	}{
		{what: "mail_list", call: func() *testMcpResponse { return env.callTool(conn, "2025-11-25", "mail_list", map[string]any{}) }, private: true},
		{what: "mail_read", call: func() *testMcpResponse {
			return env.callTool(conn, "2025-11-25", "mail_read", map[string]any{"id": testMailIdOf(read)})
		}, private: true},
		{what: "a mailbox's resource", call: func() *testMcpResponse {
			return conn.call("resources/read", map[string]any{"uri": McpMailUri(address)})
		}, private: true},
		{what: "a write", call: func() *testMcpResponse {
			return env.callTool(conn, "2025-11-25", "test_write", map[string]any{"text": "a note"})
		}},
	} {
		reviews.asked = nil
		if response := c.call(); response.Error == nil || response.Error.Code != McpCodeRefused {
			t.Errorf("%s, declined, answered %+v", c.what, response.Error)
		}
		if len(reviews.asked) != 1 || reviews.asked[0].Private != c.private {
			t.Errorf("the person was asked of %s: %+v", c.what, reviews.asked)
		}
	}
	env.mail.stateLock.Lock()
	defer env.mail.stateLock.Unlock()
	if len(env.mail.listed) != 0 || len(env.mail.reads) != 0 {
		t.Errorf("a declined read reached the mail: %d lists, %d reads", len(env.mail.listed), len(env.mail.reads))
	}
}

// The daemon of an import's room serves its person's mail over MCP, each read held for their word, where the daemon of any
// other enclave of theirs refuses it.
func TestImportsDaemonServesMailOverMcp(t *testing.T) {
	networkId := sidecar.NewId()
	row := &bridge.SidecarRow{
		SidecarId: sidecar.NewId().Bytes(), MemberId: sidecar.NewId().Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE),
		TagIds: [][]byte{sidecar.EnclaveTagAtom().Bytes(), sidecar.EnclaveIdTagAtom(sidecar.NewId()).Bytes()},
	}
	for _, imported := range []bool{true, false} {
		err := mcpMailCalendarHostCheck(sidecar.DaemonOfRowForTest(t, networkId, row, imported))
		if imported && err != nil || !imported && !errors.Is(err, errMcpMailCalendarEnclave) {
			t.Errorf("an enclave's daemon, an import's %t, answered %v", imported, err)
		}
	}
}
