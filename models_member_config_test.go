//go:build !ios_extension && !sidecar_http

// The member's harness config store (CACL-M11-01) on a vault and an authority of the test's own: the file's bytes kept
// through a change, the defaults where nothing reads, the gap where the file does not, the cap, the person's act
// alone, versions from writers the store takes nothing from passed over and alarmed, and a write that another landed
// before applied again.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One version of the test vault's file.
type testMemberConfigVersion struct {
	version uint64
	pushId  Id
	signer  Id
	removed bool
	data    []byte
	// the authorization pin it was signed at, 0 for one nobody can tell
	authVersion uint64
	time        time.Time
}

// A vault holding harness/config.json's versions, oldest first, as an EvsRepo serves them: History newest first, a
// round with evs for each version, as far as its caller's bound and on from the last one, ReadHead by version, WritePaths
// held to its base version.
type testMemberConfigVault struct {
	versions []*testMemberConfigVersion
	// the pin the next versions are signed at, and when
	authVersion uint64
	now         time.Time
	// the rounds History and ReadHead took; reads of a walk come side by side
	roundLock  sync.Mutex
	roundCount int
	// what a read of a version answers in place of its bytes
	gone map[uint64]error
	// the sidecar each write is signed by
	writer Id
	// runs once, before the next write lands: another device's write in between
	beforeWrite func()
	writeCount  int
	historyErr  error
	// History says nothing below the version asked from
	isBelowUnknown bool
	// the versions History gave and the contents ReadHead was asked for, each a round or more of evs
	versionReads atomic.Int64
	contentReads atomic.Int64
}

// The newest version's number, 0 for none.
func (self *testMemberConfigVault) newest() uint64 {
	if len(self.versions) == 0 {
		return 0
	}
	return self.versions[len(self.versions)-1].version
}

// Appends a version written by signer: data, or a removal for nil.
func (self *testMemberConfigVault) put(signer Id, data []byte) uint64 {
	version := self.newest() + 1
	self.versions = append(self.versions, &testMemberConfigVersion{
		version: version, pushId: testConfigId(fmt.Sprintf("push %d", version)), signer: signer, removed: data == nil, data: bytes.Clone(data),
		authVersion: self.authVersion, time: self.now,
	})
	return version
}

// The path's versions, newest first.
func (self *testMemberConfigVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.historyErr != nil {
		return nil, self.historyErr
	}
	if args.Path != MemberHarnessConfigPath {
		return nil, ErrEvsPathAbsent
	}
	if len(self.versions) == 0 {
		return nil, ErrEvsPathAbsent
	}
	if self.isBelowUnknown && args.After != nil {
		return &EvsHistory{Path: args.Path, HeadVersion: self.newest(), BelowUnknown: true}, nil
	}
	versions := []*EvsHistoryVersion{}
	for _, version := range self.versions {
		versions = append(versions, &EvsHistoryVersion{
			Version: version.version, PushId: version.pushId, SignerSidecarId: version.signer, Removed: version.removed,
			AuthVersion: version.authVersion, Time: version.time,
		})
	}
	history := testVaultHistory(versions, args)
	self.roundCount += len(history.Versions)
	self.versionReads.Add(int64(len(history.Versions)))
	return history, nil
}

// The history an EvsRepo answers args with over a path's versions, oldest first and numbered from 1 with none missing.
func testVaultHistory(versions []*EvsHistoryVersion, args *EvsReadArgs) *EvsHistory {
	history := &EvsHistory{Path: args.Path, HeadVersion: uint64(len(versions))}
	next := len(versions)
	switch {
	case args.After != nil:
		next = int(args.After.next.version)
	case args.Version != 0:
		next = min(next, int(args.Version))
	}
	for ; 0 < next; next -= 1 {
		if 0 < args.VersionCount && args.VersionCount <= len(history.Versions) {
			history.next = &evsHistoryStep{version: uint64(next), newer: history.Versions[len(history.Versions)-1]}
			return history
		}
		history.Versions = append(history.Versions, versions[next-1])
	}
	history.Whole = true
	return history
}

// One version's content.
func (self *testMemberConfigVault) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.contentReads.Add(1)
	for _, version := range self.versions {
		if version.version == args.Version && !version.removed {
			self.roundLock.Lock()
			self.roundCount += 1
			self.roundLock.Unlock()
			if err := self.gone[version.version]; err != nil {
				return nil, err
			}
			if _, err := out.Write(version.data); err != nil {
				return nil, err
			}
			return &EvsFileInfo{Path: args.Path, Version: version.version, SignerSidecarId: version.signer, Size: uint64(len(version.data))}, nil
		}
	}
	return nil, ErrEvsPathAbsent
}

// One write of the file, refused ErrEvsPathMoved where its base is not the newest version.
func (self *testMemberConfigVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if before := self.beforeWrite; before != nil {
		self.beforeWrite = nil
		before()
	}
	if len(args.Writes) != 1 || args.Writes[0].Path != MemberHarnessConfigPath {
		return nil, errors.New("one write of the harness config")
	}
	write := args.Writes[0]
	if write.IfBaseVersion == nil || *write.IfBaseVersion != self.newest() {
		return nil, ErrEvsPathMoved
	}
	data := make([]byte, write.Content.Size())
	if _, err := write.Content.ReadAt(data, 0); err != nil && err != io.EOF {
		return nil, err
	}
	self.writeCount += 1
	version := self.put(self.writer, data)
	return &EvsWritePathsResult{Version: version, PathVersions: []uint64{version}}, nil
}

// The judgments of a test network: each device's member, the consented and approval-capable ones, the enclaves, and
// each member's vault.
type testMemberConfigAuthority struct {
	members         map[Id]Id
	consented       map[Id]bool
	approvalCapable map[Id]bool
	enclaves        map[Id]bool
	vaults          map[Id]Id
	// where each was admitted; none where no test asks
	admittedAt map[Id]uint64
	// the log position each device since removed was revoked at
	removedAt map[Id]uint64
	// the devices their member has yet to consent to
	unconsented map[Id]bool
	// the browsers, the presence keys and the network, where a test asks
	browsers     map[Id]bool
	presenceKeys []*bridge.KeyRow
	networkId    Id
}

func (self *testMemberConfigAuthority) Browser(sidecarId Id) bool {
	return self.browsers[sidecarId]
}

func (self *testMemberConfigAuthority) PresenceKey(keyId []byte, sidecarId Id, memberId Id, at time.Time) *bridge.KeyRow {
	for _, key := range self.presenceKeys {
		if bytes.Equal(key.GetKeyId(), keyId) && bytes.Equal(key.GetSigner(), sidecarId.Bytes()) && bytes.Equal(key.GetMemberId(), memberId.Bytes()) &&
			key.GetRevokedAt() == 0 && at.UnixMilli() < key.GetNotAfter() {
			return key
		}
	}
	return nil
}

func (self *testMemberConfigAuthority) NetworkId() Id {
	return self.networkId
}

// The earliest admission among memberId's devices whose versions count, 0 where one's is not known.
func (self *testMemberConfigAuthority) ConfigWritersSince(memberId Id) uint64 {
	since := uint64(0)
	for sidecarId := range self.members {
		if self.ConfigWriter(sidecarId, memberId) && (since == 0 || self.admittedAt[sidecarId] < since) {
			since = self.admittedAt[sidecarId]
			if since == 0 {
				return 0
			}
		}
	}
	return since
}

func (self *testMemberConfigAuthority) Member(sidecarId Id) (Id, bool) {
	memberId, found := self.members[sidecarId]
	return memberId, found
}

func (self *testMemberConfigAuthority) Vault(memberId Id) (Id, bool) {
	vaultId, found := self.vaults[memberId]
	return vaultId, found
}

func (self *testMemberConfigAuthority) ConfigWriter(sidecarId Id, memberId Id) bool {
	owner, found := self.members[sidecarId]
	return found && owner == memberId && self.consented[sidecarId] && !self.enclaves[sidecarId]
}

// Whether or not it still counts.
func (self *testMemberConfigAuthority) OwnDevice(sidecarId Id, memberId Id) bool {
	owner, found := self.members[sidecarId]
	return found && owner == memberId && !self.enclaves[sidecarId]
}

// Whether the device wrote the member's config until after authPosition.
func (self *testMemberConfigAuthority) FormerConfigWriter(sidecarId Id, memberId Id, authPosition uint64) bool {
	owner, found := self.members[sidecarId]
	return found && owner == memberId && !self.consented[sidecarId] && !self.enclaves[sidecarId] && authPosition < self.removedAt[sidecarId]
}

// Whether the device was removed.
func (self *testMemberConfigAuthority) Removed(sidecarId Id) bool {
	return self.removedAt[sidecarId] != 0
}

func (self *testMemberConfigAuthority) ApprovalCapable(sidecarId Id) bool {
	return self.approvalCapable[sidecarId] && !self.enclaves[sidecarId]
}

// Whether the device is this member's and has not consented yet.
func (self *testMemberConfigAuthority) Unconsented(sidecarId Id, memberId Id) bool {
	return self.unconsented[sidecarId] && self.members[sidecarId] == memberId
}

// A member with a vault, its phone (this device), its laptop, a read-only device of it, a tagged sidecar it sponsors
// and an enclave of it, the store as the phone reads it, and every alarm the store raised.
type testMemberConfigWorld struct {
	member   Id
	vaultId  Id
	phone    Id
	laptop   Id
	readOnly Id
	tagged   Id
	enclave  Id

	authority *testMemberConfigAuthority
	vault     *testMemberConfigVault
	store     *MemberHarnessConfig
	settings  *ModelsKeySettings
	infer     *InferSettings
	alarms    []*RecordAlarm
	// who confirms what the stores save, nil where the build asks nobody
	person *Sidecar
}

// A Sidecar whose person confirms every save with their key, for the builds that save in a browser. The key and its
// member are another test network's: a store asks its device for the answer alone. Nil elsewhere: an app and ur have the
// person confirm a save before it reaches the store.
func newTestMemberConfigPerson(t *testing.T) *Sidecar {
	t.Helper()
	if !harnessSavesInBrowser {
		return nil
	}
	world := newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	world.saver(t)
	return world.core
}

func newTestMemberConfigWorld(t *testing.T) *testMemberConfigWorld {
	t.Helper()
	return newTestMemberConfigWorldOf(t, newTestMemberConfigPerson(t))
}

// A world whose saves person confirms, for a test that makes many of them.
func newTestMemberConfigWorldOf(t *testing.T, person *Sidecar) *testMemberConfigWorld {
	t.Helper()
	world := &testMemberConfigWorld{
		person:   person,
		member:   testConfigId("harness member"),
		vaultId:  testConfigId("harness vault"),
		phone:    testConfigId("harness phone"),
		laptop:   testConfigId("harness laptop"),
		readOnly: testConfigId("harness read-only"),
		tagged:   testConfigId("harness tagged"),
		enclave:  testConfigId("harness enclave"),
		settings: DefaultModelsKeySettings(),
		infer:    DefaultInferSettings(),
	}
	world.authority = &testMemberConfigAuthority{
		members:         map[Id]Id{world.phone: world.member, world.laptop: world.member, world.readOnly: world.member, world.enclave: world.member},
		consented:       map[Id]bool{world.phone: true, world.laptop: true, world.readOnly: true, world.enclave: true},
		approvalCapable: map[Id]bool{world.phone: true, world.laptop: true},
		enclaves:        map[Id]bool{world.enclave: true},
		vaults:          map[Id]Id{world.member: world.vaultId},
	}
	world.vault = &testMemberConfigVault{writer: world.phone}
	world.store = world.storeOf(t, world.phone)
	return world
}

// A store reading as sidecarId.
func (self *testMemberConfigWorld) storeOf(t *testing.T, sidecarId Id) *MemberHarnessConfig {
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self:      func() (Id, error) { return sidecarId, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return self.authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != self.vaultId {
				return nil
			}
			return self.vault
		},
		Alarm:    func(alarm *RecordAlarm) { self.alarms = append(self.alarms, alarm) },
		Settings: self.settings,
		Saver:    self.person,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// The person's act on the phone.
var testMemberConfigConfirmed = &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}

// The same act with what it saves declared, and what the person is shown of it, which a browser refuses to write without.
var testMemberConfigDeclared = testMemberConfigConfirmed.of(&harnessSaving{save: HarnessSaveModels, facts: harnessSaveFact(func(facts *harnessSaveFacts) {
	facts.setTo("models", []byte(`{"tee_only":true}`))
})})

func TestHarnessConfigUnknownKeysKept(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	original := "{\n" +
		"  \"version\": 1,\n" +
		"  \"claims\": {\"default\": \"auto\", \"projects\": {\"example.com/app\": \"off\"}},\n" +
		"  \"zz_later\": [1, 2.50, {\"nested\": true}, \"\\u00e9\"],\n" +
		"  \"models\": {\"future_field\": \"kept\",   \"tee_only\": false},\n" +
		"  \"record\": {\"redact\": {\"pii\": \"hash\"}}\n" +
		"}\n"
	world.vault.put(world.laptop, []byte(original))

	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
		key.TeeOnly = true
		key.Default = "local-gemma-4-e4b-off"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !written.TeeOnly || written.Default != "local-gemma-4-e4b-off" {
		t.Fatalf("written %+v", written)
	}
	want := "{\n" +
		"  \"version\": 1,\n" +
		"  \"claims\": {\"default\": \"auto\", \"projects\": {\"example.com/app\": \"off\"}},\n" +
		"  \"zz_later\": [1, 2.50, {\"nested\": true}, \"\\u00e9\"],\n" +
		"  \"models\": {\"future_field\": \"kept\",   \"tee_only\": true,\"default\":\"local-gemma-4-e4b-off\"},\n" +
		"  \"record\": {\"redact\": {\"pii\": \"hash\"}}\n" +
		"}\n"
	got := string(world.vault.versions[len(world.vault.versions)-1].data)
	if got != want {
		t.Fatalf("the file became\n%s\nwant\n%s", got, want)
	}

	// and read back, the unknown field is named and passed over
	read, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
	if err != nil {
		t.Fatal(err)
	}
	if read.Unreadable || !read.Key.TeeOnly || len(read.Warnings) != 1 || !strings.Contains(read.Warnings[0], "future_field") {
		t.Fatalf("read %+v", read)
	}
	if raw, found := read.Config.Key("record", "redact", "pii"); !found || string(raw) != `"hash"` {
		t.Fatalf("a nested key reads %q, %v", raw, found)
	}
}

func TestHarnessConfigEditsKeepBytes(t *testing.T) {
	file := "{ \"version\":1 , \"a\" : 1,\n \"b\":{ },\"c\":[3] }"
	cases := []struct {
		edit *MemberHarnessConfigEdit
		want string
	}{
		{edit: &MemberHarnessConfigEdit{Path: []string{"a"}, Value: []byte(`"x"`)}, want: "{ \"version\":1 , \"a\" : \"x\",\n \"b\":{ },\"c\":[3] }"},
		{edit: &MemberHarnessConfigEdit{Path: []string{"a"}}, want: "{ \"version\":1 , \"b\":{ },\"c\":[3] }"},
		{edit: &MemberHarnessConfigEdit{Path: []string{"c"}}, want: "{ \"version\":1 , \"a\" : 1,\n \"b\":{ } }"},
		{edit: &MemberHarnessConfigEdit{Path: []string{"b", "x"}, Value: []byte(`true`)}, want: "{ \"version\":1 , \"a\" : 1,\n \"b\":{\"x\":true },\"c\":[3] }"},
		{edit: &MemberHarnessConfigEdit{Path: []string{"d", "e", "f"}, Value: []byte(`2`)}, want: "{ \"version\":1 , \"a\" : 1,\n \"b\":{ },\"c\":[3],\"d\":{\"e\":{\"f\":2}} }"},
		{edit: &MemberHarnessConfigEdit{Path: []string{"absent"}}, want: file},
	}
	for _, c := range cases {
		got, err := applyHarnessConfigEdit([]byte(file), c.edit)
		if err != nil || string(got) != c.want {
			t.Errorf("%v: %q, %v; want %q", c.edit.Path, got, err, c.want)
		}
	}
	// the only member of an object, removed
	got, err := applyHarnessConfigEdit([]byte(`{"version":1,"m":{"x":1}}`), &MemberHarnessConfigEdit{Path: []string{"m", "x"}})
	if err != nil || string(got) != `{"version":1,"m":{}}` {
		t.Errorf("the only member: %q, %v", got, err)
	}
	refused := []*MemberHarnessConfigEdit{
		{Path: []string{"c", "x"}, Value: []byte(`1`)},
		{Path: []string{"a"}, Value: []byte(`{`)},
		{Path: []string{"version"}, Value: []byte(`2`)},
		{Path: nil, Value: []byte(`1`)},
	}
	for _, edit := range refused {
		if _, err := applyHarnessConfigEdit([]byte(file), edit); err == nil {
			t.Errorf("%v: %q made", edit.Path, edit.Value)
		}
	}
}

// A member with no vault yet gets one filed for the first change they confirm, and for nothing else.
func TestHarnessConfigFirstChangeFilesTheVault(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	delete(world.authority.vaults, world.member)
	filed, refused := 0, errors.New("the log is away")
	allow := func(key *HarnessModelsKey) error { key.TeeOnly = true; return nil }
	for _, row := range []struct {
		name      string
		sidecarId Id
		act       *MemberHarnessConfigUpdateArgs
		file      func(ctx context.Context) error
		filed     int
		want      error
	}{
		{name: "no person", sidecarId: world.phone, act: &MemberHarnessConfigUpdateArgs{}, want: ErrHarnessConfigRefused},
		{name: "read-only", sidecarId: world.readOnly, act: testMemberConfigConfirmed, want: ErrHarnessConfigRefused},
		{name: "enclave", sidecarId: world.enclave, act: testMemberConfigConfirmed, want: ErrHarnessConfigRefused},
		{name: "refused", sidecarId: world.phone, act: testMemberConfigDeclared, file: func(context.Context) error { return refused }, filed: 1, want: refused},
		{name: "phone", sidecarId: world.phone, act: testMemberConfigDeclared, filed: 1},
		{name: "laptop", sidecarId: world.laptop, act: testMemberConfigDeclared},
	} {
		filed = 0
		store := world.storeOf(t, row.sidecarId)
		store.args.FileVault = func(ctx context.Context) error {
			filed += 1
			if row.file != nil {
				return row.file(ctx)
			}
			world.authority.vaults[world.member] = world.vaultId
			return nil
		}
		written, err := SetHarnessModelsKey(t.Context(), store, world.settings, world.infer, row.act, allow)
		if !errors.Is(err, row.want) || filed != row.filed || err == nil && !written.TeeOnly {
			t.Errorf("%s: %+v, %v, with %d vaults filed", row.name, written, err, filed)
		}
	}
	if world.vault.writeCount != 1 {
		t.Errorf("%d writes for one change made twice", world.vault.writeCount)
	}
}

func TestHarnessConfigMissingTakesDefaults(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	check := func(label string, store *MemberHarnessConfig, source MemberHarnessConfigSource) {
		t.Helper()
		read, err := ReadHarnessModelsKey(t.Context(), store, world.settings, world.infer)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		key := read.Key
		if read.Config.Source != source || read.Unreadable || read.Gap != "" || key.Allow != nil || key.TeeOnly ||
			key.SignInMailMode() != HarnessSignInMailWithhold || key.Default != "" {
			t.Fatalf("%s: %+v, %+v", label, read, key)
		}
		gate := NewComputeModelGate(nil, read, world.infer)
		if err := gate.Allows("chutes-qwen3.8-27b-tee-high", ComputeLabelNone); err != nil {
			t.Fatalf("%s: the defaults refuse a none model: %v", label, err)
		}
	}
	// no file in the vault
	check("no file", world.store, MemberHarnessConfigSourceMissing)
	// a removal as the newest version
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	world.vault.put(world.laptop, nil)
	check("removed", world.store, MemberHarnessConfigSourceMissing)
	// a file with no models key
	world.vault.put(world.laptop, []byte(`{"version":1}`))
	check("no models key", world.store, MemberHarnessConfigSourceFile)
	// no vault for the member
	delete(world.authority.vaults, world.member)
	check("no vault", world.store, MemberHarnessConfigSourceMissing)
	// a tagged sidecar reads none
	check("tagged", world.storeOf(t, world.tagged), MemberHarnessConfigSourceNoVault)
	if world.vault.writeCount != 0 || len(world.alarms) != 0 {
		t.Fatalf("%d writes, %d alarms", world.vault.writeCount, len(world.alarms))
	}
}

func TestHarnessConfigUnreadableGap(t *testing.T) {
	files := []string{
		`not json`,
		`[1, 2]`,
		`{"version": 2}`,
		`{"models": {}}`,
		`{"version": 1.5}`,
		`{"version": "1"}`,
		`{"version": 1, "a": 1, "a": 2}`,
		`{"version": 1} {}`,
		"{\"version\": 1, \"a\": \"\xff\"}",
		`{"version": 1, "models": {"tee_only": "yes"}}`,
		`{"version": 1, "models": {"allow": ["Chutes-*"]}}`,
		`{"version": 1, "models": []}`,
	}
	person := newTestMemberConfigPerson(t)
	for i, file := range files {
		world := newTestMemberConfigWorldOf(t, person)
		world.vault.put(world.laptop, []byte(file))
		read, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
		if err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
		if !read.Unreadable || read.Gap != MemberHarnessConfigGapUnreadable || read.Reason == "" {
			t.Errorf("file %d reads %+v", i, read)
			continue
		}
		// the closed reading: every model refused under rule allow, a local one included
		gate := NewComputeModelGate(nil, read, world.infer)
		refused := &ComputeModelRefusedError{}
		if err := gate.Allows("local-gemma-4-e4b-off", ComputeLabelLocal); !errors.As(err, &refused) || refused.Rule != ComputeModelRuleAllow {
			t.Errorf("file %d: the gate answers %v", i, err)
		}
		// whose bytes a write never goes over, unless only the models key is what does not read
		_, err = SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
			key.TeeOnly = true
			return nil
		})
		if read.Config.Source == MemberHarnessConfigSourceUnreadable {
			if !errors.Is(err, ErrHarnessConfigUnreadable) || world.vault.writeCount != 0 {
				t.Errorf("file %d: a write over it answered %v after %d writes", i, err, world.vault.writeCount)
			}
			continue
		}
		// a models key that does not read in a file that does is replaced whole by the person's act
		if err != nil || world.vault.writeCount != 1 {
			t.Errorf("file %d: replacing its models key answered %v after %d writes", i, err, world.vault.writeCount)
		}
	}
}

func TestHarnessConfigOversizeRefused(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.settings.ConfigMaxByteCount = 128
	world.store = world.storeOf(t, world.phone)
	// a version past the cap reads as unreadable, defaults and the gap
	world.vault.put(world.laptop, []byte(`{"version":1,"pad":"`+strings.Repeat("x", 200)+`"}`))
	read, err := world.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceUnreadable || read.Gap != MemberHarnessConfigGapUnreadable {
		t.Fatalf("an oversize version read %+v, %v", read, err)
	}
	// a change that would pass the cap is refused, nothing written
	world.vault.put(world.laptop, []byte(`{"version":1}`))
	_, err = SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
		key.Allow = []string{"local-*", "chutes-*", "saygm-*", "engy-*", "targon-*", "lium-*", "hippius-*", "cathedral-*"}
		return nil
	})
	if !errors.Is(err, ErrHarnessConfigTooLarge) || world.vault.writeCount != 0 {
		t.Fatalf("an oversize change answered %v after %d writes", err, world.vault.writeCount)
	}
}

func TestHarnessConfigWriteRefusedToOtherOrigins(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.laptop, []byte(`{"version":1}`))
	change := func(key *HarnessModelsKey) error {
		key.TeeOnly = false
		key.Allow = []string{"*"}
		return nil
	}
	refused := []struct {
		label string
		store *MemberHarnessConfig
		args  *MemberHarnessConfigUpdateArgs
	}{
		{label: "mcp", store: world.store, args: &MemberHarnessConfigUpdateArgs{Origin: SidecarActMcp}},
		{label: "hook", store: world.store, args: &MemberHarnessConfigUpdateArgs{Origin: SidecarActHook}},
		{label: "unconfirmed", store: world.store, args: &MemberHarnessConfigUpdateArgs{Origin: SidecarActUnconfirmed}},
		{label: "no args", store: world.store, args: nil},
		{label: "harness ancestor", store: world.store, args: &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, HarnessAncestor: true}},
		{label: "read-only device", store: world.storeOf(t, world.readOnly), args: testMemberConfigDeclared},
		{label: "tagged sidecar", store: world.storeOf(t, world.tagged), args: testMemberConfigDeclared},
		{label: "enclave", store: world.storeOf(t, world.enclave), args: testMemberConfigDeclared},
	}
	for _, c := range refused {
		if _, err := SetHarnessModelsKey(t.Context(), c.store, world.settings, world.infer, c.args, change); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Errorf("%s: %v", c.label, err)
		}
	}
	if world.vault.writeCount != 0 {
		t.Fatalf("%d writes", world.vault.writeCount)
	}
	// and the person's act writes
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, change); err != nil || world.vault.writeCount != 1 {
		t.Fatalf("the person's act: %v, %d writes", err, world.vault.writeCount)
	}
}

func TestHarnessConfigTaggedWriterIgnored(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	first := world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	tagged := world.vault.put(world.tagged, []byte(`{"version":1,"models":{"tee_only":false}}`))
	enclave := world.vault.put(world.enclave, []byte(`{"version":1,"models":{"tee_only":false,"allow":["*"]}}`))
	for range 2 {
		read, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
		if err != nil {
			t.Fatal(err)
		}
		if read.Config.Version != first || read.Config.WriterSidecarId != world.laptop || !read.Key.TeeOnly ||
			!slices.Equal(read.Config.PassedOver, []uint64{enclave, tagged}) {
			t.Fatalf("read %+v, %+v", read.Config, read.Key)
		}
	}
	// each version alarmed once, naming its writer and the vault
	if len(world.alarms) != 2 {
		t.Fatalf("%d alarms", len(world.alarms))
	}
	writers := []Id{}
	for _, alarm := range world.alarms {
		if alarm.Reason != SidecarRecordAlarmPathRule || alarm.LogId != world.vaultId || alarm.SidecarId == nil {
			t.Fatalf("alarm %+v", alarm)
		}
		writers = append(writers, *alarm.SidecarId)
	}
	if !slices.Contains(writers, world.tagged) || !slices.Contains(writers, world.enclave) {
		t.Fatalf("alarms named %v", writers)
	}
	// a write goes on the newest version, the enclave's, with the content taken from the laptop's
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
		key.SignInMail = HarnessSignInMailAllow
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	newest := world.vault.versions[len(world.vault.versions)-1]
	if newest.version != enclave+1 || string(newest.data) != `{"version":1,"models":{"tee_only":true,"sign_in_mail":"allow"}}` {
		t.Fatalf("the write made version %d: %s", newest.version, newest.data)
	}
	// a member's device that is consented no more writes nothing the store takes
	world.authority.consented[world.laptop] = false
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":false}}`))
	read, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
	if err != nil || read.Config.Version != newest.version || !read.Key.TeeOnly {
		t.Fatalf("after the laptop's consent ended: %+v, %v", read, err)
	}
}

func TestHarnessConfigPassesOverAtMostItsBound(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.settings.ConfigReadVersionMaxCount = 2
	world.store = world.storeOf(t, world.phone)
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	for range 2 {
		world.vault.put(world.tagged, []byte(`{"version":1}`))
	}
	read, err := world.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceNotReadToEnd || read.OlderBelow != 2 || read.Bytes() != nil {
		t.Fatalf("past the bound: %+v, %v", read, err)
	}
	// the next read goes on below them
	read, err = world.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceFile || read.Version != 1 || read.OlderBelow != 0 {
		t.Fatalf("the next read: %+v, %v", read, err)
	}
	// nothing at all from a member's device: the defaults
	only := newTestMemberConfigWorld(t)
	only.vault.put(only.tagged, []byte(`{"version":1,"models":{"tee_only":false}}`))
	read, err = only.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceMissing || len(read.PassedOver) != 1 {
		t.Fatalf("no member version: %+v, %v", read, err)
	}
}

func TestHarnessConfigConflictReapplies(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.laptop, []byte(`{"version":1}`))
	// the laptop writes the approvals key between the phone's read and its write
	world.vault.beforeWrite = func() {
		world.vault.put(world.laptop, []byte(`{"version":1,"approvals":{"mode":"ask"}}`))
	}
	changeCount := 0
	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
		changeCount += 1
		key.TeeOnly = true
		return nil
	})
	if err != nil || !written.TeeOnly {
		t.Fatal(err)
	}
	if changeCount != 2 {
		t.Fatalf("the change ran %d times", changeCount)
	}
	newest := world.vault.versions[len(world.vault.versions)-1]
	if string(newest.data) != `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true}}` {
		t.Fatalf("the file became %s", newest.data)
	}
	// a write that never finds the file still: the tries run out, nothing written
	attempts := 0
	var keepMoving func()
	keepMoving = func() {
		attempts += 1
		world.vault.put(world.laptop, []byte(fmt.Sprintf(`{"version":1,"n":%d}`, attempts)))
		world.vault.beforeWrite = keepMoving
	}
	world.vault.beforeWrite = keepMoving
	writeCount := world.vault.writeCount
	_, err = SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigDeclared, func(key *HarnessModelsKey) error {
		key.TeeOnly = false
		return nil
	})
	if !errors.Is(err, ErrHarnessConfigConflict) || world.vault.writeCount != writeCount || attempts != world.settings.ConfigWriteAttemptCount {
		t.Fatalf("a write that kept losing: %v after %d tries", err, attempts)
	}
}

// The store's judgments at a verified state: a member's untagged consented device writes what the store takes, a tagged
// sidecar does not and reads no vault, and a row carrying capability bit 3 never does, whatever else it holds.
func TestMemberHarnessConfigAuthorityJudgesRows(t *testing.T) {
	net := newTestConfigNet(t)
	tagId := testConfigId("ci tag")
	net.withTagOwner(tagId, net.ownerMemberId)
	agent := net.device("tagged agent", Id{})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
	authority, err := NewMemberHarnessConfigAuthority(net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if memberId, member := authority.Member(net.owner.sidecarId); !member || memberId != net.ownerMemberId {
		t.Fatalf("the owner's device: %s, %v", memberId, member)
	}
	if !authority.ConfigWriter(net.owner.sidecarId, net.ownerMemberId) || !authority.ApprovalCapable(net.owner.sidecarId) {
		t.Fatal("the owner's consented device writes nothing the store takes")
	}
	if _, member := authority.Member(agent.sidecarId); member || authority.ConfigWriter(agent.sidecarId, net.ownerMemberId) || authority.ApprovalCapable(agent.sidecarId) {
		t.Fatal("a tagged sidecar reads or writes as a member's device")
	}
	if authority.ConfigWriter(net.owner.sidecarId, testConfigId("another member")) {
		t.Fatal("a device writes another member's config")
	}
	if _, err := NewMemberHarnessConfigAuthority(nil); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("no state: %v", err)
	}
	// bit 3, which no admission carries before the enclaves feature, refuses a row however it is admitted
	row := &bridge.SidecarRow{MemberId: net.ownerMemberId.Bytes(), Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)}
	if !configRowEnclave(row) || configRowEnclave(&bridge.SidecarRow{Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)}) {
		t.Fatal("bit 3 misread")
	}
}

// What a device signed before the member removed or lost it is known from what it signed after, and from a compromised
// device's: only the first is still the member's (FormerConfigWriter). The device's settings end with it all the same.
func TestMemberHarnessConfigAuthorityFormerWriter(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	judge := func() MemberHarnessConfigAuthority {
		authority, err := NewMemberHarnessConfigAuthority(net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return authority
	}
	for _, reason := range []bridge.SidecarRevokeReason{
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	} {
		phone := net.device("m phone "+reason.String(), member)
		net.admitDevice(first, phone, 0)
		admittedAt := net.n
		if judge().FormerConfigWriter(phone.sidecarId, member, admittedAt) {
			t.Fatalf("%s: a standing device is a former one", reason)
		}
		net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, reason))
		authority := judge()
		if authority.ConfigWriter(phone.sidecarId, member) {
			t.Fatalf("%s: the device's settings outlast it", reason)
		}
		for _, c := range []struct {
			memberId     Id
			authPosition uint64
			want         bool
		}{
			{memberId: member, authPosition: admittedAt - 1},
			{memberId: member, authPosition: admittedAt, want: true},
			{memberId: member, authPosition: net.n},
			{memberId: net.ownerMemberId, authPosition: admittedAt},
		} {
			if got := authority.FormerConfigWriter(phone.sidecarId, c.memberId, c.authPosition); got != c.want {
				t.Errorf("%s: signed at %d for %s, removed at %d: %v, want %v", reason, c.authPosition, c.memberId, net.n, got, c.want)
			}
		}
		compromise := net.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE)
		compromise.SinceN = net.n
		net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_REVOKE, compromise)
		if judge().FormerConfigWriter(phone.sidecarId, member, admittedAt) {
			t.Errorf("%s: a compromised device's word still counts", reason)
		}
	}
}

// The log alone says that a device is out of it: not that it is suspended, nor that this copy of the log doesn't know it.
// One that the store indexer left on an island of its own reads as removed (DESIGN §7.9, SidecarRevokeReason) until the
// store admits it again, and a member's removal takes each of their devices along.
func TestMemberHarnessConfigAuthorityRemoved(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	check := func(when string, device testConfigDevice, want bool) {
		t.Helper()
		authority, err := NewMemberHarnessConfigAuthority(net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		if authority.Removed(device.sidecarId) != want {
			t.Errorf("%s: removed is %t", when, !want)
		}
	}
	desktop := net.device("m desktop", member)
	check("before the log names it", desktop, false)
	net.admitDevice(first, desktop, 0)
	check("admitted", desktop, false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("m desktop"),
	})
	check("suspended", desktop, false)
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(desktop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	check("removed", desktop, true)
	check("the member's other device", first, false)

	laptop := net.device("laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(laptop))
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, testReasonUnpaired))
	check("left by the store", first, true)
	net.admitDevice(laptop, first, 0)
	check("admitted again", first, false)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
	check("with its member removed", first, true)
	check("removed before its member", desktop, true)
}

// A vault whose histories each wait for an answer, or for their caller to end.
type testMemberConfigSlowVault struct {
	*testMemberConfigVault
	// nil answers at once
	answers  chan struct{}
	asked    chan struct{}
	askCount atomic.Int32
}

// Counts the history, and waits for its answer where the test gives them.
func (self *testMemberConfigSlowVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	self.askCount.Add(1)
	if self.answers == nil {
		return self.testMemberConfigVault.History(ctx, args)
	}
	self.asked <- struct{}{}
	select {
	case <-self.answers:
		return self.testMemberConfigVault.History(ctx, args)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// DUE-18. An agent's start reads the file a dozen times. A read asks which version is newest and no more, however many
// there are and unless it is a new one, and still judges that version's writer each time.
func TestHarnessConfigReadsOnlyWhatMoved(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	text := func(name string) []byte { return []byte(`{"version":1,"models":{"default":"` + name + `"}}`) }
	for i := range 40 {
		world.vault.put(world.laptop, text(fmt.Sprintf("model-%d", i+1)))
	}
	check := func(what string, version uint64, model string, passedOver []uint64, versionReads, contentReads int64) {
		t.Helper()
		world.vault.versionReads.Store(0)
		world.vault.contentReads.Store(0)
		read, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		value, _ := read.Key("models", "default")
		if read.Version != version || string(value) != `"`+model+`"` || !slices.Equal(read.PassedOver, passedOver) {
			t.Fatalf("%s: version %d, model %s, passed over %v", what, read.Version, value, read.PassedOver)
		}
		if versions, contents := world.vault.versionReads.Load(), world.vault.contentReads.Load(); versions != versionReads || contents != contentReads {
			t.Fatalf("%s: %d versions and %d contents read, want %d and %d", what, versions, contents, versionReads, contentReads)
		}
	}
	check("the first read", 40, "model-40", nil, 1, 1)
	check("the same file again", 40, "model-40", nil, 1, 0)
	world.vault.put(world.phone, text("newer"))
	check("a new version", 41, "newer", nil, 1, 1)
	world.vault.put(world.enclave, text("forged"))
	// the walk goes on where the last read ended, so of the older versions the next one alone is asked for
	check("a version of an enclave's above it", 41, "newer", []uint64{42}, 1+1, 0)
	world.authority.consented[world.phone] = false
	// what the revoked device's version says still limits the settings, so its bytes are read beside the taken one's
	check("its writer revoked", 40, "model-40", []uint64{42, 41}, 1+1, 2)
	world.vault.put(world.laptop, nil)
	if read, err := world.store.Read(t.Context()); err != nil || read.Source != MemberHarnessConfigSourceMissing || read.Version != 43 {
		t.Fatalf("a removed file: %+v, %v", read, err)
	}
}

// While the store is away a run goes on with the file as this device last read it (R-HARN-13), and nothing else does: a
// plain read, a store that never read the file, an error of the vault's own and a file whose writer was revoked fail.
func TestHarnessConfigReadKeptWhileStoreAway(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"default":"first"}}`))
	if read, err := world.store.ReadKept(t.Context()); err != nil || read.Version != 1 {
		t.Fatalf("the first read: %+v, %v", read, err)
	}
	away := storeTransportFailure{error: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	world.vault.historyErr = away
	read, err := world.store.ReadKept(t.Context())
	if err != nil || read.Version != 1 || read.WriterSidecarId != world.laptop || read.Source != MemberHarnessConfigSourceFile {
		t.Fatalf("the store away: %+v, %v", read, err)
	}
	if _, err := world.store.Read(t.Context()); !errors.Is(err, away.error) {
		t.Fatalf("a plain read answered with the store away: %v", err)
	}
	if _, err := world.storeOf(t, world.phone).ReadKept(t.Context()); !errors.Is(err, away.error) {
		t.Fatalf("a store that never read the file answered: %v", err)
	}
	world.vault.historyErr = errors.New("the vault refused")
	if _, err := world.store.ReadKept(t.Context()); !errors.Is(err, world.vault.historyErr) {
		t.Fatalf("a refusal answered with the kept file: %v", err)
	}
	world.vault.historyErr = away
	world.authority.consented[world.laptop] = false
	if _, err := world.store.ReadKept(t.Context()); !errors.Is(err, away.error) {
		t.Fatalf("a revoked writer's file still answers: %v", err)
	}
	world.authority.consented[world.laptop] = true
	world.vault.historyErr = nil
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"default":"second"}}`))
	if read, err := world.store.ReadKept(t.Context()); err != nil || read.Version != 2 {
		t.Fatalf("the store back: %+v, %v", read, err)
	}
}

// A slow store costs a run one wait: the read goes on beside it, each call meanwhile answers at once and asks nothing,
// and the file it brings is used from then on. A file this device wrote meanwhile is not replaced by the older read.
func TestHarnessConfigReadKeptWhileStoreSlow(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	// the test moves the time, so how fast this machine reads decides nothing
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	slow := &testMemberConfigSlowVault{testMemberConfigVault: world.vault, asked: make(chan struct{}, 8)}
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self:      func() (Id, error) { return world.phone, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return world.authority, nil },
		Vault:     func(Id) MemberHarnessConfigVault { return slow },
		Lifetime:  t.Context(),
		Settings:  world.settings,
		Clock:     clock,
		Saver:     world.person,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"default":"first"}}`))
	if read, err := store.ReadKept(t.Context()); err != nil || read.Version != 1 {
		t.Fatalf("the first read: %+v, %v", read, err)
	}

	slow.answers = make(chan struct{})
	passed := make(chan struct{})
	go func() {
		defer close(passed)
		<-slow.asked
		clock.awaitWaitCount(1)
		clock.Advance(world.settings.ConfigReadWaitTimeout)
	}()
	callCtx, endCall := context.WithCancel(t.Context())
	if read, err := store.ReadKept(callCtx); err != nil || read.Version != 1 {
		t.Fatalf("the slow read: %+v, %v", read, err)
	}
	// the caller's end does not end the read it left
	endCall()
	<-passed
	for range 5 {
		if read, err := store.ReadKept(t.Context()); err != nil || read.Version != 1 {
			t.Fatalf("a call beside the slow read: %+v, %v", read, err)
		}
	}
	if asks := slow.askCount.Load(); asks != 2 {
		t.Fatalf("the store was asked %d times, want the first read and the slow one", asks)
	}
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"default":"second"}}`))
	close(slow.answers)
	awaitTestState(t, "the file that the read beside the calls brings", func() bool {
		read, err := store.ReadKept(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// the store answers in time again, so no read is left beside the calls
		return read.Version == 2 && !store.isSlow()
	})

	file := memberHarnessConfigFile{memberId: world.member, vaultId: world.vaultId, path: MemberHarnessConfigPath}
	place, _, err := store.place()
	if err != nil {
		t.Fatal(err)
	}
	older, _, writeCount := store.keptFile(place, file)
	written, err := store.Update(t.Context(), testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return []*MemberHarnessConfigEdit{{Path: []string{"harness"}, Value: json.RawMessage(`{}`)}}, nil
	})
	if err != nil || written.Version != 3 {
		t.Fatalf("the write: %+v, %v", written, err)
	}
	store.keepFile(file, older, writeCount)
	if kept, _, _ := store.keptFile(place, file); kept.Version != 3 {
		t.Fatalf("a read begun before the write replaced it: %+v", kept)
	}
}

// A file a run goes on without, its memory, holds a prompt no longer than a kept file's read does where this device has
// never read it (D-PAR-10): the read goes on beside the prompt and a later one has the file. Once the store has answered
// one file late, no call waits for another until it answers in time.
func TestHarnessConfigOptionalFileWhileStoreSlow(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	newStore := func(slow *testMemberConfigSlowVault, wait time.Duration) (*MemberHarnessConfig, *memberHarnessConfigPlace) {
		settings := *world.settings
		settings.ConfigReadWaitTimeout = wait
		store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
			Self:      func() (Id, error) { return world.phone, nil },
			Authority: func() (MemberHarnessConfigAuthority, error) { return world.authority, nil },
			Vault:     func(Id) MemberHarnessConfigVault { return slow },
			Lifetime:  t.Context(),
			Settings:  &settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		place, _, err := store.place()
		if err != nil {
			t.Fatal(err)
		}
		return store, place
	}

	slow := &testMemberConfigSlowVault{testMemberConfigVault: world.vault, answers: make(chan struct{}), asked: make(chan struct{}, 8)}
	store, place := newStore(slow, time.Millisecond)
	for range 5 {
		if read, err := store.readKeptFileAt(t.Context(), place, harnessMemoryPath, true); !errors.Is(err, errHarnessConfigLate) || read != nil {
			t.Fatalf("a memory the store has not given: %+v, %v", read, err)
		}
	}
	if asks := slow.askCount.Load(); asks != 1 || !store.isSlow() {
		t.Fatalf("the store was asked %d times for one file, known slow: %t", asks, store.isSlow())
	}
	close(slow.answers)
	awaitTestState(t, "the memory that the read beside the prompt brings", func() bool {
		read, err := store.readKeptFileAt(t.Context(), place, harnessMemoryPath, true)
		if errors.Is(err, errHarnessConfigLate) {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
		if read.Source != MemberHarnessConfigSourceMissing {
			t.Fatalf("the memory read beside the prompt: %+v", read)
		}
		return true
	})

	// an hour's wait would show: a store known slow is waited for by no call
	world.vault.put(world.laptop, []byte(`{"version":1,"models":{"default":"first"}}`))
	slow = &testMemberConfigSlowVault{testMemberConfigVault: world.vault, asked: make(chan struct{}, 8)}
	store, place = newStore(slow, time.Hour)
	if read, err := store.ReadKept(t.Context()); err != nil || read.Version != 1 {
		t.Fatalf("the first read: %+v, %v", read, err)
	}
	slow.answers = make(chan struct{})
	func() {
		store.stateLock.Lock()
		defer store.stateLock.Unlock()
		store.slow = true
	}()
	if read, err := store.ReadKept(t.Context()); err != nil || read.Version != 1 {
		t.Fatalf("a kept file of a store known slow: %+v, %v", read, err)
	}
	if _, err := store.readKeptFileAt(t.Context(), place, harnessMemoryPath, true); !errors.Is(err, errHarnessConfigLate) {
		t.Fatalf("a memory of a store known slow: %v", err)
	}
}
