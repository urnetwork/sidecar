//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// An agents' enclave's read of its sponsor's Harness file, beside the vault's other writers.
package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stand-in evs of a vault with writers faster than its reader: each of the next left reads is answered at a head
// above the one it asked at, and by the time the answer arrives the reader's client has pinned a later one, which a push
// of its own told it of. Nothing places the answer's head on that history, so the read is stale.
type testOvertakingVault struct {
	t      *testing.T
	world  *evsTestWorld
	client *EvsClient

	stateLock sync.Mutex
	left      int
	overtaken int
}

// The next count reads are overtaken, and none was yet.
func (self *testOvertakingVault) overtake(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.left, self.overtaken = count, 0
}

// How many were.
func (self *testOvertakingVault) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.overtaken
}

// Overtakes a read that is due to be: one push lands before its answer and one after it, which the client's pin has
// seen by the time the answer comes.
func (self *testOvertakingVault) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	overtakes := evsTestIsRead(request) && func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.left == 0 {
			return false
		}
		self.left, self.overtaken = self.left-1, self.overtaken+1
		return true
	}()
	if !overtakes {
		self.world.ServeHTTP(writer, request)
		return
	}
	claim := func() {
		version, _ := self.world.head()
		self.world.push(&evsTestChange{path: fmt.Sprint("claim", version), content: []byte("claim")})
	}
	claim()
	answer := httptest.NewRecorder()
	self.world.ServeHTTP(answer, request)
	claim()
	version, chain := self.world.head()
	if err := self.client.pins.Raise(&EvsPin{RepoId: self.world.repoId, RefId: self.world.refId, Version: version, Chain: chain}); err != nil {
		self.t.Errorf("the client did not take its own push's head: %v", err)
	}
	for key, values := range answer.Header() {
		writer.Header()[key] = values
	}
	writer.WriteHeader(answer.Code)
	writer.Write(answer.Body.Bytes())
}

// A read of the sponsor's file that the vault's other writers overtook is made again, so no agent's model is refused for
// it. One overtaken every time ends with the read's own error, which is not the refusal of an enclave that no longer
// stands for its sponsor, and that refusal stays: for a vault that names no enclave, and for a suspended incarnation.
func TestModelEnclaveConfigReadsAgainWhatWasOvertaken(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	core, incarnationId := world.core, world.incarnation.sidecarId
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)
	vault := &testOvertakingVault{t: t, world: world.vault, client: world.evs}
	world.evs.args.Transport.(*evsTestTransport).handler = vault
	// the client's own reads again, which a busy enough vault uses up, are not what is under test
	world.evs.settings.ReadStaleRetryCount = 0

	world.vault.push(
		&evsTestChange{path: path.Dir(MemberHarnessConfigPath), children: []string{path.Base(MemberHarnessConfigPath)}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"default":"local-example-off"}}`)},
	)
	if config, err := core.modelEnclaveConfig(ctx); config != nil || !errors.Is(err, ErrPlanEnclave) {
		t.Fatalf("a vault that names no enclave gives %+v: %v", config, err)
	}

	running := world.file.Incarnations[0]
	running.Step, running.SidecarId = EnclaveStepRunning, &incarnationId
	data, err := MarshalEnclaveSettingsFile(world.file, core.settings.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	settingsPath := EnclaveSettingsPath(world.file.EnclaveId)
	world.vault.push(
		&evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}},
		&evsTestChange{path: settingsPath, content: data, segment: true},
	)
	reads := func(what string) {
		t.Helper()
		config, err := core.modelEnclaveConfig(ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if model, _ := config.Key("models", "default"); string(model) != `"local-example-off"` {
			t.Fatalf("%s: the sponsor's model reads as %s", what, model)
		}
	}
	reads("a quiet vault")

	vault.overtake(1)
	if reads("a read overtaken once"); vault.count() != 1 {
		t.Fatalf("%d reads were overtaken", vault.count())
	}

	attempts := core.settings.ModelsKey.ConfigReadAttemptCount
	vault.overtake(100 * attempts)
	if config, err := core.modelEnclaveConfig(ctx); config != nil || !errors.Is(err, ErrEvsReadStale) || errors.Is(err, ErrPlanEnclave) {
		t.Fatalf("a read overtaken every time gives %+v: %v", config, err)
	}
	if count := vault.count(); count < attempts || 100*attempts <= count {
		t.Errorf("it was overtaken %d times in %d attempts", count, attempts)
	}
	vault.overtake(0)
	reads("a vault that is quiet again")

	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: world.net.header(), Subject: incarnationId.Bytes(), SuspendId: aclTestSuspendId("overtaken reader suspension"),
	})
	if config, err := core.modelEnclaveConfig(ctx); config != nil || !errors.Is(err, ErrPlanEnclave) {
		t.Fatalf("a suspended incarnation reads %+v: %v", config, err)
	}
}

// The stand-in evs of a vault, which counts the reads it answers.
type testCountingVault struct {
	world *evsTestWorld

	stateLock sync.Mutex
	readCount int
}

// See http.Handler.
func (self *testCountingVault) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if evsTestIsRead(request) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.readCount += 1
		}()
	}
	self.world.ServeHTTP(writer, request)
}

// How many it answered since the last call.
func (self *testCountingVault) take() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := self.readCount
	self.readCount = 0
	return count
}

// Every step of an agent's run on an enclave asks for the sponsor's settings, so only the first look lists the vault and
// reads both files' content. Each one after it still sees what the sponsor changed: their settings, an enclave that runs
// as another incarnation now, and one whose file is gone.
func TestModelEnclaveConfigListsTheVaultOnce(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	core, incarnationId := world.core, world.incarnation.sidecarId
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)
	vault := &testCountingVault{world: world.vault}
	world.evs.args.Transport.(*evsTestTransport).handler = vault

	settingsPath := EnclaveSettingsPath(world.file.EnclaveId)
	running := world.file.Incarnations[0]
	running.Step = EnclaveStepRunning
	runsAs := func(id Id) []byte {
		t.Helper()
		running.SidecarId = &id
		data, err := MarshalEnclaveSettingsFile(world.file, core.settings.Enclave)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	reads := func(what string, want string) int {
		t.Helper()
		vault.take()
		config, err := core.modelEnclaveConfig(ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if model, _ := config.Key("models", "default"); string(model) != want {
			t.Fatalf("%s: the sponsor's model reads as %s, not %s", what, model, want)
		}
		return vault.take()
	}
	refuses := func(what string) {
		t.Helper()
		if config, err := core.modelEnclaveConfig(ctx); config != nil || !errors.Is(err, ErrPlanEnclave) {
			t.Fatalf("%s reads %+v: %v", what, config, err)
		}
	}
	world.vault.push(
		&evsTestChange{path: path.Dir(MemberHarnessConfigPath), children: []string{path.Base(MemberHarnessConfigPath)}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"default":"first"}}`)},
	)
	world.vault.push(
		&evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}},
		&evsTestChange{path: settingsPath, content: runsAs(incarnationId), segment: true},
	)

	first := reads("the first look", `"first"`)
	if next := reads("the next look", `"first"`); next == 0 || first < 2*next {
		t.Errorf("the next look sent %d reads, the first one %d", next, first)
	}
	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"default":"second"}}`)})
	reads("a look after the sponsor's change", `"second"`)

	world.vault.push(&evsTestChange{path: settingsPath, content: runsAs(NewId()), segment: true})
	refuses("an enclave that runs as another incarnation")
	world.vault.push(&evsTestChange{path: settingsPath, content: runsAs(incarnationId), segment: true})
	reads("an enclave that runs as this one again", `"second"`)

	world.vault.push(&evsTestChange{path: settingsPath})
	refuses("an enclave whose file is gone")
}

// The sponsor's settings as the agents' role reads them before each step of a run, its files, its instructions and its
// models with them: a read that the vault's other writers overtook is made again there too, as often and no more, and one
// overtaken every time ends with its own error, which is no word on the enclave's standing.
func TestEnclaveSponsorReaderReadsAgainWhatWasOvertaken(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	vault := &testOvertakingVault{t: t, world: world.vault, client: world.evs}
	world.evs.args.Transport.(*evsTestTransport).handler = vault
	world.evs.settings.ReadStaleRetryCount = 0
	// the store of the enclave's settings makes its own reads again; the reader's tries, which cover the Harness file too,
	// are what stands here
	world.core.settings.Enclave.SettingsReadAttemptCount = 1
	data, err := MarshalEnclaveSettingsFile(world.file, world.core.settings.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	settingsPath := EnclaveSettingsPath(world.file.EnclaveId)
	world.vault.push(
		&evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}},
		&evsTestChange{path: settingsPath, content: data, segment: true},
	)
	read, err := world.core.EnclaveDaemonSponsorReader(world.file.EnclaveId, world.incarnation.sidecarId)
	if err != nil {
		t.Fatal(err)
	}

	for _, overtaken := range []int{0, 1} {
		vault.overtake(overtaken)
		settings, err := read(ctx)
		if err != nil || settings.Enclave.EnclaveId != world.file.EnclaveId || vault.count() != overtaken {
			t.Fatalf("a read overtaken %d times, %d of them met: %+v, %v", overtaken, vault.count(), settings, err)
		}
	}
	attempts := world.core.settings.ModelsKey.ConfigReadAttemptCount
	vault.overtake(100 * attempts)
	if settings, err := read(ctx); settings != nil || !errors.Is(err, ErrEvsReadStale) || errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Fatalf("a read overtaken every time gives %+v: %v", settings, err)
	}
	if count := vault.count(); count < attempts || 100*attempts <= count {
		t.Errorf("it was overtaken %d times in %d attempts", count, attempts)
	}
}
