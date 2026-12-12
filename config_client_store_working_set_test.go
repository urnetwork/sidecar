//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"runtime"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The previous base can contribute over 4 MiB of JSON to a legal restart.
// The newest base has a small policy. Restoring it checks the earlier base's
// header and chain without ever needing to open that base's older rows.
func TestConfigClientStorePreviousBaseWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	net := newTestConfigNet(t)
	state := net.log.State()
	rows, err := proto.Marshal(state.Rows())
	if err != nil {
		t.Fatal(err)
	}
	rows = protowire.AppendBytes(protowire.AppendTag(rows, 100, protowire.BytesType), make([]byte, 3*1024*1024))
	if verdict := net.push(net.baseOverRows(net.owner, rows, net.n, 2, state.threshold)); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if verdict := net.fold(net.owner, net.n, 3); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if len(net.log.baseRows) != 2 || net.log.RetainedByteCount() < 3*1024*1024 || net.log.keptFrom != 2 {
		t.Fatal("fixture does not retain the large previous base")
	}
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, net.networkId)
	store := storeOf(t, instance, net.networkId, sidecarAuthlogClass)
	args := &ConfigClientArgs{
		NetworkId:    net.networkId,
		GenesisChain: bridge.GenesisChain(net.signedGenesis),
		Joiner:       newTestConfigJoiner(false),
		Store:        store,
	}
	writer := &ConfigClient{args: args, settings: DefaultConfigClientSettings()}
	writer.settings.RetainFullTail = true
	writer.configLog.Store(net.log)
	saved := evsHeapGrowthWhile(t, func() { err = writer.save(nil, 0) })
	if err != nil {
		t.Fatal(err)
	}
	restart := &ConfigClient{args: args, logSettings: testConfigLogSettings()}
	restored := evsHeapGrowthWhile(t, func() { err = restart.restoreFromStore() })
	if err != nil {
		t.Fatal(err)
	}
	log := restart.unconfirmed.Load()
	if log == nil || !proto.Equal(log.Pin(), net.log.Pin()) || !proto.Equal(restart.floorPin(), net.log.Pin()) {
		t.Fatal("restart did not restore the saved chain and floor")
	}
	runtime.KeepAlive(writer)
	runtime.KeepAlive(net)
	runtime.KeepAlive(instance)
	t.Logf("authlog grew by %d bytes on save and %d bytes on restart", saved, restored)
	if saved > evsTestWorkingSetByteCount || restored > evsTestWorkingSetByteCount {
		t.Errorf("authlog exceeded %d bytes", evsTestWorkingSetByteCount)
	}
}
