//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"errors"
	"runtime"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A page can contain many small entries followed by a base whose rows
// are unavailable. Preflight must neither apply that prefix nor keep a
// second decoded copy of the page while it waits for the rows.
func TestConfigApplyRunWithheldRowsWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	net := newTestConfigNet(t)
	reader := net.newReader()
	pin := reader.Pin()
	first := len(net.entries)
	// The opaque tick extension is part of each chain digest. Keep the
	// existing input page alive across both collections and the entire run.
	body := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), make([]byte, 48*1024))
	for range 128 {
		net.push(net.makeEntry(bridge.AuthEntryKindTick, body))
	}
	base := net.makeBase(net.owner, net.log.State().Rows(), net.n, 2, 0)
	page := append(net.entries[first:], base)
	requests := 0
	source := ConfigRowsOnlySource(func(networkId Id, digest []byte) ([]byte, error) {
		requests++
		runtime.GC()
		return nil, ErrConfigRowsUnavailable
	})
	var verdicts []ConfigVerdict
	var err error
	growth := evsHeapGrowthWhile(t, func() { verdicts, err = reader.ApplyRun(page, source) })
	if requests != 1 || !errors.Is(err, ErrConfigRowsUnavailable) || len(verdicts) != 0 || !proto.Equal(reader.Pin(), pin) {
		t.Fatalf("withheld rows after %d requests yielded %d verdicts at %v with %v", requests, len(verdicts), reader.Pin(), err)
	}
	runtime.KeepAlive(net)
	runtime.KeepAlive(page)
	runtime.KeepAlive(reader)
	t.Logf("preflight grew by %d bytes", growth)
	if growth > evsTestWorkingSetByteCount {
		t.Errorf("preflight exceeded %d bytes", evsTestWorkingSetByteCount)
	}
}

// A full reader checks an incoming head spanning many individually small
// folds. The expected records and the immutable files are previous inputs.
func TestConfigHeadFoldComparisonWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	net := newTestConfigNet(t)
	registerTestConfigAclCompiler(t)
	body := protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), make([]byte, 48*1024))
	records := make([]ConfigFoldRecord, 192)
	folds := make([][]ConfigFoldRecord, len(records))
	for i := range records {
		records[i] = testConfigFoldRecord(uint64(i+1), bridge.AuthEntryKindTick)
		records[i].Body = body
		folds[i] = records[i : i+1]
	}
	head := testConfigHead(t, net, folds...)
	compileRows := &ConfigCompileRows{
		Members: []*bridge.MemberRow{{MemberId: net.ownerMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}},
	}
	rows, err := CompileProjectionRows(head, compileRows)
	if err != nil {
		t.Fatal(err)
	}
	check := &ConfigHeadCheck{
		Previous:    net.statesAt[0],
		Header:      &bridge.ProjectionHeader{FoldedThrough: uint64(len(records))},
		FoldedKnown: true,
		Folded:      records,
		Rows:        rows,
	}
	growth := evsHeapGrowthWhile(t, func() { _, err = CheckConfigBase(head, check, compileRows) })
	if err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(head)
	runtime.KeepAlive(net)
	runtime.KeepAlive(check)
	runtime.KeepAlive(compileRows)
	t.Logf("comparing %d folds grew by %d bytes", len(records), growth)
	if growth > evsTestWorkingSetByteCount {
		t.Errorf("comparison exceeded %d bytes", evsTestWorkingSetByteCount)
	}
}
