//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every program method runs from a local control session alone, decodes only its own params, and acts on a network the
// daemon hosts; a person's act from a caller the daemon cannot name is refused, whatever it confirms.
func TestDaemonProgramListRequiresMemberControl(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	methods := ProgramDaemonMethods(daemon)
	names := []string{}
	for _, method := range methods {
		if method.Network || method.Confirm {
			t.Fatalf("program method %s resolves through dispatch: %+v", method.Name, method)
		}
		names = append(names, method.Name)
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(names, []string{DaemonMethodProgramList, DaemonMethodProgramShow, DaemonMethodProgramPick, DaemonMethodProgramSingleAttempt, DaemonMethodProgramFavorite,
		DaemonMethodProgramStop, DaemonMethodProgramKeep, DaemonMethodProgramRun, DaemonMethodProgramRefine, DaemonMethodProgramStatus, DaemonMethodProgramItems}) {
		t.Fatalf("program methods = %v", names)
	}
	program := NewId().String()
	for _, row := range []struct {
		mode    string
		method  string
		params  string
		confirm bool
		// the system names no process for the caller
		unnamed bool
		code    int
		text    string
	}{
		{mode: DaemonModeMcp, method: DaemonMethodProgramRefine, params: `{"program":"` + program + `","on":true,"review":"x"}`, confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRefine, params: `{"program":"` + program + `","on":true,"review":"x"}`, confirm: true, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRefine, params: `{"program":"` + program + `","on":true,"review":"x"}`, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeHook, method: DaemonMethodProgramList, params: `{"favorites":true}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramList, params: `{}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramShow, params: `{"program":"` + program + `"}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramSingleAttempt, params: "{}", confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramPick, params: "{}", confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramFavorite, params: `{"program":"` + program + `","favorite":true}`, confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeHook, method: DaemonMethodProgramStop, params: `{"program":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramKeep, params: `{"program":"` + program + `","version":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeControl, method: DaemonMethodProgramKeep, params: `{"program":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "no valid program id"},
		{mode: DaemonModeControl, method: DaemonMethodProgramKeep, params: `{"program":"` + program + `","version":"` + program + `"}`, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramKeep, params: `{"program":"` + program + `","version":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true,"part":"running"}`, code: DaemonRpcFailed, text: "favorites=true alone"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true,"member":"other"}`, code: DaemonRpcFailed, text: "do not decode"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"part":"other"}`, code: DaemonRpcFailed, text: "a part is"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true}`, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{}`, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramShow, params: `{"program":"synthetic"}`, code: DaemonRpcFailed, text: "no valid program id"},
		{mode: DaemonModeControl, method: DaemonMethodProgramFavorite, params: `{"program":"` + program + `"}`, code: DaemonRpcFailed, text: "takes a program and favorite"},
		{mode: DaemonModeControl, method: DaemonMethodProgramFavorite, params: `{"program":"` + program + `","favorite":true}`, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStop, params: `{"program":"` + program + `"}`, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramFavorite, params: `{"program":"` + program + `","favorite":true}`, confirm: true, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStop, params: `{"program":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramRun, params: `{"program":"` + program + `"}`, confirm: true, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRun, params: `{"program":"` + program + `","trusted":true}`, confirm: true, code: DaemonRpcFailed, text: "do not decode"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRun, params: `{"program":"synthetic"}`, confirm: true, code: DaemonRpcFailed, text: "no valid program id"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRun, params: `{"program":"` + program + `","inputs":{"goal":"a draft"}}`, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRun, params: `{"program":"` + program + `","inputs":{"goal":"a draft"}}`, confirm: true, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramFavorite, params: `{"program":"` + program + `","favorite":true}`, confirm: true, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStop, params: `{"program":"` + program + `"}`, confirm: true, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeControl, method: DaemonMethodProgramRun, params: `{"program":"` + program + `","inputs":{"goal":"a draft"}}`, confirm: true, unnamed: true, code: DaemonRpcFailed, text: "person_act"},
		{mode: DaemonModeMcp, method: DaemonMethodProgramStatus, params: `{}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeHook, method: DaemonMethodProgramItems, params: `{"program":"` + program + `","step":"a"}`, code: DaemonRpcFailed, text: "local control session"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStatus, params: `{"program":"synthetic"}`, code: DaemonRpcFailed, text: "no valid program id"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStatus, params: `{"programs":[]}`, code: DaemonRpcFailed, text: "do not decode"},
		{mode: DaemonModeControl, method: DaemonMethodProgramStatus, params: `{}`, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramItems, params: `{"program":"` + program + `","step":"a","run":"synthetic"}`, code: DaemonRpcFailed, text: "no valid run id"},
		{mode: DaemonModeControl, method: DaemonMethodProgramItems, params: `{"program":"` + program + `","step":"a"}`, code: DaemonRpcFailed, text: "nobody is signed in"},
		{mode: DaemonModeControl, method: DaemonMethodProgramList, params: `{"favorites":true,"status":true}`, code: DaemonRpcFailed, text: "favorites=true alone"},
	} {
		line := `{"jsonrpc":"2.0","id":1,"method":"` + row.method + `","params":` + row.params
		if row.confirm {
			line += `,"ur_confirmed":true`
		}
		pid := os.Getpid()
		if row.unnamed {
			pid = 0
		}
		response := dispatchTestFrom(daemon, row.mode, line+`}`, pid)
		if response == nil || response.Error == nil || response.Error.Code != row.code ||
			!strings.Contains(response.Error.Message, row.text) || len(response.Result) != 0 {
			t.Fatalf("%s %s %s returned %+v, want error %d with %q", row.mode, row.method, row.params, response, row.code, row.text)
		}
	}
}

// The person's acts at the handler: refused to an unconfirmed caller under a harness process, before the list is reached;
// taken from one under none, and from a confirmed one, which the dispatch lets through for a person alone, as while a
// network's keys are lost and its runs don't read (TestAnAgentsConfirmationCountsForNothing). The reads take neither rule.
func TestProgramFavoriteIsPersonsAct(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Starred", "entry")
	world.local = []*ProgramLocalAgent{{AgentId: NewId(), Name: "entry", Program: program.Id, Running: true, Abort: func() {}}}
	underHarness, reached := true, 0
	daemon := newDispatchTestDaemon(t)
	t.Cleanup(daemon.cancel)
	for _, method := range programDaemonMethods(daemon, &programDaemonSource{
		list: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
			reached += 1
			return world.list(t), nil
		},
		underHarness: func(ctx context.Context, call *DaemonCall) bool { return underHarness },
	}) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	call := func(method string, params string, confirmed bool) *daemonRpcResponse {
		line := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params
		if confirmed {
			line += `,"ur_confirmed":true`
		}
		return dispatchTest(daemon, DaemonModeControl, line+`}`)
	}
	favorite := `{"program":"` + program.Id.String() + `","favorite":true}`
	stop := `{"program":"` + program.Id.String() + `"}`
	for _, params := range []struct{ method, params string }{
		{method: DaemonMethodProgramFavorite, params: favorite}, {method: DaemonMethodProgramStop, params: stop},
	} {
		response := call(params.method, params.params, false)
		if response.Error == nil || response.Error.Message != ErrProgramPersonAct.Error() || reached != 0 || 0 < len(world.puts) {
			t.Fatalf("%s under a harness, unconfirmed: %+v, reached %d", params.method, response, reached)
		}
	}
	for _, read := range []struct{ method, params string }{
		{method: DaemonMethodProgramList, params: `{}`}, {method: DaemonMethodProgramShow, params: stop},
	} {
		if response := call(read.method, read.params, false); response.Error != nil {
			t.Fatalf("%s under a harness: %+v", read.method, response.Error)
		}
	}
	response := call(DaemonMethodProgramFavorite, favorite, true)
	reply := &DaemonProgramFavoriteReply{}
	if response.Error != nil || json.Unmarshal(response.Result, reply) != nil || !reply.Favorite || !reply.Changed || len(world.puts) != 1 {
		t.Fatalf("a confirmed star under a harness: %+v", response)
	}
	underHarness = false
	world.versions[0].Program = world.puts[0].Program
	response = call(DaemonMethodProgramFavorite, favorite, false)
	if response.Error != nil || json.Unmarshal(response.Result, reply) != nil || reply.Changed || len(world.puts) != 1 {
		t.Fatalf("a star already standing, from a terminal under no harness: %+v", response)
	}
	response = call(DaemonMethodProgramStop, stop, false)
	result := &ProgramStopResult{}
	if response.Error != nil || json.Unmarshal(response.Result, result) != nil || !slices.Equal(result.Stopped, []string{"entry"}) {
		t.Fatalf("a stop from a terminal under no harness: %+v", response)
	}
}

// An already projected view becomes unavailable when its member, generation, or hosted Sidecar changes, or an
// enrollment or instance operation is in progress; one a sync moved, or a state lock other work held for a moment,
// is a crossed read, read again once that work ends, never published and never answered unavailable.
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
	host, err := daemon.programFavoriteHost(networkId)
	if err != nil || daemon.programFavoritesCurrent(networkId, host, store, cursor) != nil {
		t.Fatalf("the current enrolled host and member revision were refused: %v", err)
	}
	crossedOn := func(err error, lock *sync.Mutex) bool {
		var crossed *programReadCrossed
		return errors.As(err, &crossed) && crossed.lock == lock && errors.Is(err, ErrProgramVaultUnavailable)
	}
	refused := func(err error) bool {
		var crossed *programReadCrossed
		return errors.Is(err, ErrProgramVaultUnavailable) && !errors.As(err, &crossed)
	}
	// A state lock other work holds for a moment names itself, to wait out with nothing held (listProgramFavorites).
	for _, lock := range []*sync.Mutex{&daemon.stateLock, &running.records.stateLock, &running.stateLock} {
		lock.Lock()
		_, hostErr := daemon.programFavoriteHost(networkId)
		currentErr := daemon.programFavoritesCurrent(networkId, host, store, cursor)
		lock.Unlock()
		if !crossedOn(hostErr, lock) || !crossedOn(currentErr, lock) {
			t.Fatalf("a state lock held for a moment: %v, %v", hostErr, currentErr)
		}
	}
	record.reader.stateLock.Lock()
	err = daemon.programFavoritesCurrent(networkId, host, store, cursor)
	record.reader.stateLock.Unlock()
	if !crossedOn(err, &record.reader.stateLock) {
		t.Fatalf("the reader's state held for a moment: %v", err)
	}
	// A sync marks the log incomplete as it reads: the rows are read again, and that read's sync waits it out.
	log.complete = false
	err = daemon.programFavoritesCurrent(networkId, host, store, cursor)
	log.complete = true
	if !crossedOn(err, nil) {
		t.Fatalf("a sync reading the log: %v", err)
	}
	// An enrollment or an instance operation in progress is not waited on.
	for _, lock := range []*sync.Mutex{&running.enrollLock, &instance.operationLock} {
		lock.Lock()
		_, hostErr := daemon.programFavoriteHost(networkId)
		lock.Unlock()
		if !refused(hostErr) {
			t.Fatalf("an operation in progress: %v", hostErr)
		}
	}
	if daemon.programFavoritesCurrent(networkId, host, store, cursor) != nil {
		t.Fatal("the view was refused once the other work ended")
	}

	// Park the reader's state while an unchanged state revision loses its independent vault consent.
	wait, cancel := context.WithTimeout(t.Context(), testScaled(10*time.Second))
	defer cancel()
	sampled = make(chan struct{}, 1)
	record.reader.stateLock.Lock()
	result := make(chan bool, 1)
	go func() { result <- daemon.programFavoritesCurrent(networkId, host, store, cursor) == nil }()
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
	if published || !refused(daemon.programFavoritesCurrent(networkId, host, store, cursor)) {
		t.Fatal("a withdrawn consent could publish rows at the previous reader revision")
	}
	consent.Store(true)

	log.searchRevision += 1
	if !crossedOn(daemon.programFavoritesCurrent(networkId, host, store, cursor), nil) {
		t.Fatal("the older definition revision could publish, or was not read again")
	}
	log.searchRevision = cursor.revision
	auth.memberId = NewId()
	if !refused(daemon.programFavoritesCurrent(networkId, host, store, cursor)) {
		t.Fatal("a different member of the same test vault could publish the old view")
	}
	auth.memberId = memberId

	running.generation = newGeneration()
	if current, err := daemon.programFavoriteHost(networkId); err != nil || current.generation == host.generation || current.enrollment != host.enrollment {
		t.Fatalf("the replacement must be active on the same recorded enrollment: %+v, %v", current, err)
	}
	if !refused(daemon.programFavoritesCurrent(networkId, host, store, cursor)) {
		t.Fatal("a different client generation with the same generation number could publish the old view")
	}
	running.generation = host.generation
	if removed := daemon.RemoveSidecar(networkId); removed != running {
		t.Fatal("the selected Sidecar was not removed")
	}
	if !refused(daemon.programFavoritesCurrent(networkId, host, store, cursor)) {
		t.Fatal("the former host could publish after removal")
	}
}

// The methods built outside ur daemon: none without a list; with no harness reading, a caller reads as under a harness,
// so an unconfirmed star is refused and a confirmed one taken; and the saved Favorites read, ur daemon's own, is
// refused.
func TestDaemonProgramMethodsOutsideTheDaemon(t *testing.T) {
	if methods := NewDaemonProgramMethods(nil); methods != nil {
		t.Fatalf("no args built %d methods", len(methods))
	}
	if methods := NewDaemonProgramMethods(&DaemonProgramArgs{}); methods != nil {
		t.Fatalf("no list built %d methods", len(methods))
	}
	world := newTestProgramListWorld()
	program := world.program("Starred", "entry")
	methods := map[string]*DaemonMethod{}
	for _, method := range NewDaemonProgramMethods(&DaemonProgramArgs{
		List: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
			return world.list(t), nil
		},
	}) {
		methods[method.Name] = method
	}
	call := func(method string, params string, confirmed bool) (any, error) {
		return methods[method].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl},
			Params: json.RawMessage(params), Confirmed: confirmed})
	}
	favorite := `{"program":"` + program.Id.String() + `","favorite":true}`
	if _, err := call(DaemonMethodProgramFavorite, favorite, false); !errors.Is(err, ErrProgramPersonAct) || 0 < len(world.puts) {
		t.Fatalf("an unconfirmed star with no harness reading: %v, %d puts", err, len(world.puts))
	}
	if _, err := call(DaemonMethodProgramFavorite, favorite, true); err != nil || len(world.puts) != 1 {
		t.Fatalf("a confirmed star: %v, %d puts", err, len(world.puts))
	}
	if _, err := call(DaemonMethodProgramList, `{"favorites":true}`, false); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("the saved Favorites read outside ur daemon: %v", err)
	}
	if answer, err := call(DaemonMethodProgramList, `{"part":"all"}`, false); err != nil || len(answer.(*ProgramListView).All) != 1 {
		t.Fatalf("the list outside ur daemon: %v, %v", answer, err)
	}
	// the reads of a program's status take no confirmation either, a row's status only where asked
	if answer, err := call(DaemonMethodProgramList, `{"part":"all","status":true}`, false); err != nil ||
		answer.(*ProgramListView).All[0].Status == nil {
		t.Fatalf("the list with statuses: %v, %v", answer, err)
	}
	world.card("entry", program.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	if answer, err := call(DaemonMethodProgramStatus, `{"program":"`+program.Id.String()+`"}`, false); err != nil ||
		answer.(*ProgramStatus).Busy != AgentStateWorking || answer.(*ProgramStatus).RunsRunning != 1 {
		t.Fatalf("one status: %v, %v", answer, err)
	}
	if answer, err := call(DaemonMethodProgramStatus, `{}`, false); err != nil || len(answer.(*ProgramStatusView).Programs) != 1 {
		t.Fatalf("every status: %v, %v", answer, err)
	}
	if _, err := call(DaemonMethodProgramItems, `{"program":"`+program.Id.String()+`","step":"a"}`, false); !errors.Is(err, ErrProgramItemsElsewhere) {
		t.Fatalf("items of a run on another device: %v", err)
	}
	if _, err := call(DaemonMethodProgramItems, `{"program":"`+NewId().String()+`","step":"a"}`, false); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("items of an unknown program: %v", err)
	}
}

// A harness cannot attach a confirmed bit and change the next run's pairing.
func TestProgramPickerConfirmedPersonOnly(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Reports", "writer")
	list := world.list(t)
	list.sources.ValidatePick = func(context.Context, *InferModelsChange) error { return nil }
	under := true
	methods := NewDaemonProgramMethods(&DaemonProgramArgs{
		List:            func(context.Context, *DaemonCall, string) (*ProgramList, error) { return list, nil },
		HarnessAncestor: func(context.Context, *DaemonCall) bool { return under },
	})
	params, err := json.Marshal(&DaemonProgramPickParams{Program: program.Id.String(), Pick: &ProgramPick{Version: world.versions[0].EntryId, Task: "files", Id: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range methods {
		if method.Name != DaemonMethodProgramPick {
			continue
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true, Params: params}
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrProgramPersonAct) {
			t.Fatal("harness ancestor accepted")
		}
		under = false
		call.Confirmed = false
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrProgramPersonAct) || len(world.puts) != 0 {
			t.Fatal("unconfirmed edit accepted")
		}
		call.Confirmed = true
		if _, err := method.Handler(t.Context(), call); err != nil || len(world.puts) != 1 {
			t.Fatalf("confirmed edit: %v", err)
		}
		return
	}
	t.Fatal("no program picker")
}

// Only a person on the named network can change an explicit reviewed switch.
func TestProgramPickerAttemptsRequirePerson(t *testing.T) {
	under := true
	world := newTestProgramListWorld()
	program := world.program("Example", "entry")
	list := world.list(t)
	requests := 0
	methods := NewDaemonProgramMethods(&DaemonProgramArgs{
		List: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
			requests += 1
			if network != "paired" {
				t.Fatalf("wrong network %s", network)
			}
			return list, nil
		},
		HarnessAncestor: func(context.Context, *DaemonCall) bool { return under },
	})
	for _, method := range methods {
		if method.Name != DaemonMethodProgramSingleAttempt {
			continue
		}
		single := false
		params := DaemonProgramSingleAttemptParams{Network: "paired", Program: program.Id.String(), Version: world.versions[0].EntryId.String(), SingleAttempt: &single}
		check := func(confirmed bool, target error) {
			t.Helper()
			data, err := json.Marshal(&params)
			if err != nil {
				t.Fatal(err)
			}
			call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: confirmed, Params: data}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, target) {
				t.Fatalf("bad refusal: %v, want %v", err, target)
			}
		}
		check(true, ErrProgramPersonAct)
		under = false
		check(false, ErrProgramPersonAct)
		params.SingleAttempt = nil
		check(true, ErrProgramInvalid)
		params.SingleAttempt = &single
		params.Network = ""
		check(true, ErrProgramInvalid)
		params.Network = "paired"
		check(true, ErrProgramVaultUnavailable)
		if requests != 1 || len(world.puts) != 0 {
			t.Fatal("unauthorized request reached the writer")
		}
		return
	}
	t.Fatal("missing program.single_attempt")
}
