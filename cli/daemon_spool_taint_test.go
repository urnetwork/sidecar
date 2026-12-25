package main

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The daemon has each network's record apply the taints its hooks spooled while the network was Locked, for a network it
// hosted before its MCP server stood and for one enrolled later: a record that stops at one seals nothing after it.
func TestDaemonRecordsTakeLockedTaints(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	instance, err := net.StartInstance("spooled taint", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	host := func() *sidecar.Sidecar {
		t.Helper()
		running, err := instance.AddSidecarIn(sidecar.NewId(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return running
	}
	earlier, later := host(), host()
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		hosted := &urDaemonNetwork{daemon: daemon}
		if err := hosted.addSidecar(*earlier.NetworkId(), earlier); err != nil {
			t.Fatal(err)
		}
		hosted.serveMcp(mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)))
		if err := hosted.addSidecar(*later.NetworkId(), later); err != nil {
			t.Fatal(err)
		}
	})
	for name, running := range map[string]*sidecar.Sidecar{"hosted before the server": earlier, "hosted after it": later} {
		runId := sidecar.NewId()
		spool, err := running.Spool()
		if err != nil {
			t.Fatal(err)
		}
		// as the hooks' binder spools a web tool's taint
		if err := spool.Append(&sidecar.SpoolRecord{
			Kind: sidecar.SpoolRecordTaint, RunId: runId,
			Bytes: []byte(`{"version":1,"harness":"claude","session_id":"s1","ancestors":[],"reason":"web_tool"}`),
		}); err != nil {
			t.Fatal(err)
		}
		record, err := running.Record()
		if err != nil {
			t.Fatal(err)
		}
		if err := record.DrainSpool(ctx); err != nil {
			t.Errorf("%s: the record's drain stopped: %s", name, err)
		}
		if runs, err := running.Runs(); err != nil || !runs.TaintRecorded(runId) {
			t.Errorf("%s: the run's taint is not recorded: %v", name, err)
		}
	}
}
