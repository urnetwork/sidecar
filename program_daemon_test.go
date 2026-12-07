//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Only an ordinary control call can read the selected member's Favorites, and the write method is absent.
func TestDaemonProgramListRequiresMemberControl(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	methods := ProgramDaemonMethods(daemon)
	if len(methods) != 1 || methods[0].Name != DaemonMethodProgramList || methods[0].Network || methods[0].Confirm {
		t.Fatalf("program methods = %+v", methods)
	}
	if err := daemon.RegisterMethod(methods[0]); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		mode   string
		method string
		params string
		code   int
		text   string
	}{
		{mode: DaemonModeHook, method: DaemonMethodProgramList, params: `{"favorites":true}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramList, params: `{"favorites":true}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":false}`, code: DaemonRpcFailed, text: "takes favorites=true"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true,"member":"other"}`, code: DaemonRpcFailed, text: "takes favorites=true"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true}`, code: DaemonRpcFailed, text: "no network"},
		{mode: DaemonModeControl, method: "program.favorite", params: `{}`, code: daemonRpcMethodNotFound, text: "method not found"},
	} {
		line := `{"jsonrpc":"2.0","id":1,"method":"` + row.method + `","params":` + row.params + `}`
		response := dispatchTest(daemon, row.mode, line)
		if response == nil || response.Error == nil || response.Error.Code != row.code ||
			!strings.Contains(response.Error.Message, row.text) || len(response.Result) != 0 {
			t.Fatalf("%s %s %s returned %+v, want error %d with %q", row.mode, row.method, row.params, response, row.code, row.text)
		}
	}
}

// An already projected view becomes unavailable when its version, member, generation, or hosted Sidecar changes.
func TestDaemonProgramFavoritesRejectsChangedPublicationScope(t *testing.T) {
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	networkId, sidecarId, clientId, connectId, vaultId := NewId(), NewId(), NewId(), NewId(), NewId()
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed: testConfigDeviceKey("favorites device").Seed(), clientKeySeed: testConfigDeviceKey("favorites client").Seed(),
	}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: sidecarId, ClientId: clientId, Generation: 1, IssuedAt: newTestClock().now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := persistSidecarIdentity(instance.secrets(networkId, sidecarCoreSecretsNamespace), keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: networkId, SidecarId: sidecarId, ClientId: clientId, ConnectInstanceId: connectId, Generation: 1,
	}); err != nil {
		t.Fatal(err)
	}
	memberId := NewId()
	auth := &testRecordVaultAuth{
		fuzzRecordAuth: &fuzzRecordAuth{writerId: sidecarId, logId: vaultId, publicKey: identity.IdentityPublicKey}, memberId: memberId,
	}
	var consent atomic.Bool
	consent.Store(true)
	var sampled chan struct{}
	log := &recordReadLog{logId: vaultId, searchRevision: 1, complete: true}
	record := &SidecarRecord{
		writer: &recordWriter{
			sidecarId: sidecarId, identityPublicKey: identity.IdentityPublicKey,
			authFunc: func() RecordAuthView {
				var current RecordAuthView = RecordAuthUnavailable{}
				if consent.Load() {
					current = auth
				}
				select {
				case sampled <- struct{}{}:
				default:
				}
				return current
			},
		},
		reader: &RecordReader{logs: map[Id]*recordReadLog{vaultId: log}},
	}
	running := &Sidecar{
		ctx: t.Context(), instance: instance, networkId: &networkId, identity: identity,
		lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1},
		records:   sidecarRecords{networkId: &networkId, record: record},
	}
	newGeneration := func() *sidecarGeneration {
		return &sidecarGeneration{
			sidecar: running, ctx: t.Context(), generation: 1, networkId: networkId, identity: identity.clone(), connectInstanceId: connectId,
		}
	}
	running.generation = newGeneration()
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	if err := daemon.AddSidecar(networkId, running); err != nil {
		t.Fatal(err)
	}
	store, err := NewProgramStore(record, nil)
	if err != nil {
		t.Fatal(err)
	}
	cursor := ProgramDefinitionCursor{
		storeId: store.definitionStoreId, scope: programVaultScope{memberId: memberId, vaultId: vaultId}, revision: 1,
	}
	host, ok := daemon.programFavoriteHost(networkId)
	if !ok || !daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("the current enrolled host and member revision were refused")
	}

	// Park the reader's state while an unchanged state revision loses its independent vault consent.
	wait, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
	defer cancel()
	sampled = make(chan struct{}, 1)
	record.reader.stateLock.Lock()
	result := make(chan bool, 1)
	go func() { result <- daemon.programFavoritesCurrent(networkId, host, store, cursor) }()
	var published bool
	select {
	case <-sampled:
		consent.Store(false)
		record.reader.stateLock.Unlock()
		select {
		case published = <-result:
		case <-wait.Done():
			t.Fatal("the read did not return after releasing the reader")
		}
	case published = <-result:
		consent.Store(false)
		record.reader.stateLock.Unlock()
	case <-wait.Done():
		record.reader.stateLock.Unlock()
		t.Fatal("the read neither refused the parked reader nor sampled consent")
	}
	sampled = nil
	if published || daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("a withdrawn consent could publish rows at the previous reader revision")
	}
	consent.Store(true)

	log.searchRevision += 1
	if daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("the older definition revision could publish")
	}
	log.searchRevision = cursor.revision
	auth.memberId = NewId()
	if daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("a different member of the same test vault could publish the old view")
	}
	auth.memberId = memberId

	running.generation = newGeneration()
	if current, ok := daemon.programFavoriteHost(networkId); !ok || current.generation == host.generation || current.enrollment != host.enrollment {
		t.Fatalf("the replacement must be active on the same recorded enrollment: %+v, %t", current, ok)
	}
	if daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("a different client generation with the same generation number could publish the old view")
	}
	running.generation = host.generation
	if removed := daemon.RemoveSidecar(networkId); removed != running {
		t.Fatal("the selected Sidecar was not removed")
	}
	if daemon.programFavoritesCurrent(networkId, host, store, cursor) {
		t.Fatal("the former host could publish after removal")
	}
}
