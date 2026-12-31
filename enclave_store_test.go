//go:build !ios_extension && !sidecar_http

// The sponsor's enclave settings file (ENC-M14-02) on a vault and an authority of the test's own: the settings'
// defaults and tiers, the file's round trip and refusals, versions from writers the store takes nothing from passed
// over and alarmed, the compare-and-set by which two resuming devices advance a step once, and a secret that reaches the
// vault's one write alone.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One version of a test vault's path.
type testEnclaveVaultVersion struct {
	version uint64
	pushId  Id
	signer  Id
	removed bool
	data    []byte
	// the log position its push names
	authPosition uint64
}

// A vault of paths, each with its versions oldest first, as an EvsRepo serves them: History newest first, ReadHead by
// version, WritePaths held to its base version and signed by writer. Every byte a write carries is kept,
// for the spy.
type testEnclaveVault struct {
	paths  map[string][]*testEnclaveVaultVersion
	writer Id
	// every write's content, in order
	written [][]byte
	// what a listing and the next write answer instead
	listErr  error
	writeErr error
	// how many versions each History asked for, 0 for all, and how many they were answered in all
	asked    []int
	answered int
	// how many versions' bytes were read
	readCount int
}

func newTestEnclaveVault() *testEnclaveVault {
	return &testEnclaveVault{paths: map[string][]*testEnclaveVaultVersion{}}
}

// The path's newest version, 0 for none.
func (self *testEnclaveVault) newest(path string) uint64 {
	versions := self.paths[path]
	if len(versions) == 0 {
		return 0
	}
	return versions[len(versions)-1].version
}

// Appends a version of path written by signer: data, or a removal for nil.
func (self *testEnclaveVault) put(path string, signer Id, data []byte) uint64 {
	version := self.newest(path) + 1
	self.paths[path] = append(self.paths[path], &testEnclaveVaultVersion{
		version: version, pushId: testConfigId(fmt.Sprintf("%s push %d", path, version)), signer: signer, removed: data == nil,
		data: bytes.Clone(data),
	})
	return version
}

func (self *testEnclaveVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	versions := self.paths[args.Path]
	if len(versions) == 0 {
		return nil, ErrEvsPathAbsent
	}
	self.asked = append(self.asked, args.VersionCount)
	listed := []*EvsHistoryVersion{}
	for _, version := range versions {
		listed = append(listed, &EvsHistoryVersion{
			Version: version.version, PushId: version.pushId, SignerSidecarId: version.signer, Removed: version.removed, AuthPosition: version.authPosition,
		})
	}
	history := testVaultHistory(listed, args)
	self.answered += len(history.Versions)
	return history, nil
}

// The files directly under a directory whose newest version is no removal, in the order of their names.
func (self *testEnclaveVault) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if self.listErr != nil {
		return nil, self.listErr
	}
	listing := &EvsListing{Path: args.Path}
	for _, path := range slices.Sorted(maps.Keys(self.paths)) {
		name, found := strings.CutPrefix(path, args.Path+"/")
		if versions := self.paths[path]; found && !strings.Contains(name, "/") && !versions[len(versions)-1].removed {
			listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
		}
	}
	if len(listing.Entries) == 0 {
		return nil, ErrEvsPathAbsent
	}
	return listing, nil
}

func (self *testEnclaveVault) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.readCount++
	for _, version := range self.paths[args.Path] {
		if version.version == args.Version && !version.removed {
			if _, err := out.Write(version.data); err != nil {
				return nil, err
			}
			return &EvsFileInfo{Path: args.Path, Version: version.version, SignerSidecarId: version.signer, Size: uint64(len(version.data))}, nil
		}
	}
	return nil, ErrEvsPathAbsent
}

func (self *testEnclaveVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if len(args.Writes) != 1 {
		return nil, errors.New("one write of an enclave's settings")
	}
	if err := self.writeErr; err != nil {
		self.writeErr = nil
		return nil, err
	}
	write := args.Writes[0]
	if write.IfBaseVersion == nil || *write.IfBaseVersion != self.newest(write.Path) {
		return nil, ErrEvsPathMoved
	}
	if versions := self.paths[write.Path]; write.IfPushId != nil && 0 < len(versions) && *write.IfPushId != versions[len(versions)-1].pushId {
		return nil, ErrEvsPathMoved
	}
	var data []byte
	if !write.Remove {
		data = make([]byte, write.Content.Size())
		if _, err := write.Content.ReadAt(data, 0); err != nil && err != io.EOF {
			return nil, err
		}
		self.written = append(self.written, bytes.Clone(data))
	}
	version := self.put(write.Path, self.writer, data)
	versions := self.paths[write.Path]
	return &EvsWritePathsResult{PushId: versions[len(versions)-1].pushId, Version: version, PathVersions: []uint64{version}}, nil
}

// Gives path's newest version to another push, as a store brought back may hold another device's version of a number.
func (self *testEnclaveVault) anotherPush(path string) {
	versions := self.paths[path]
	versions[len(versions)-1].pushId = testConfigId(path + " by another device's push")
}

// A sponsor with a vault, their phone and laptop, an enclave of theirs, another member's device and a tagged sidecar,
// and every alarm a store raised.
type testEnclaveStoreWorld struct {
	member  Id
	vaultId Id
	phone   Id
	laptop  Id
	enclave Id
	other   Id
	tagged  Id

	authority *testMemberConfigAuthority
	vault     *testEnclaveVault
	settings  *EnclaveSettings
	alarms    []*RecordAlarm
}

func newTestEnclaveStoreWorld() *testEnclaveStoreWorld {
	world := &testEnclaveStoreWorld{
		member:   testConfigId("enclave sponsor"),
		vaultId:  testConfigId("enclave sponsor's vault"),
		phone:    testConfigId("enclave sponsor's phone"),
		laptop:   testConfigId("enclave sponsor's laptop"),
		enclave:  testConfigId("enclave incarnation"),
		other:    testConfigId("another member's device"),
		tagged:   testConfigId("a tagged sidecar"),
		settings: DefaultEnclaveSettings(),
	}
	otherMember := testConfigId("another member")
	world.authority = &testMemberConfigAuthority{
		members:         map[Id]Id{world.phone: world.member, world.laptop: world.member, world.enclave: world.member, world.other: otherMember},
		consented:       map[Id]bool{world.phone: true, world.laptop: true, world.enclave: true, world.other: true},
		approvalCapable: map[Id]bool{world.phone: true, world.laptop: true, world.other: true},
		enclaves:        map[Id]bool{world.enclave: true},
		vaults:          map[Id]Id{world.member: world.vaultId},
	}
	world.vault = newTestEnclaveVault()
	return world
}

// A store as sidecarId reads and writes.
func (self *testEnclaveStoreWorld) storeOf(t *testing.T, sidecarId Id) *EnclaveSettingsStore {
	t.Helper()
	store, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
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
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A file for an agents' enclave with one incarnation at step, its secret and B in the vault's file alone.
func testEnclaveSettingsFile(t *testing.T, step int) (*EnclaveSettingsFile, []byte, []byte) {
	t.Helper()
	bootstrap, args := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	keysBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AttestationResult{Provider: "reference", Label: "AP", Cpu: "tdx"})
	if err != nil {
		t.Fatal(err)
	}
	secret := sha256.Sum256([]byte("the setup session's secret s"))
	nonce := sha256.Sum256([]byte("step 5's nonce"))
	keeper := testConfigId("enclave sponsor's desktop")
	file := &EnclaveSettingsFile{
		Version:   1,
		EnclaveId: args.EnclaveId,
		Name:      "build",
		Shape:     "cpu-4",
		Role:      "agents",
		Provider:  "reference",
		Label:     "AP",
		Egress:    "auto",
		Harness:   []byte(`{"agents":2}`),
		Keeper:    &keeper,
		ChipIds:   []string{"0a1b2c3d"},
		Released:  []*EnclaveReleasedVersion{{RepoId: testConfigId("a repo"), Path: "notes/a.md", Version: 3, EffectKey: "release-1"}},
		Incarnations: []*EnclaveProvisionState{{
			Incarnation: args.Incarnation, Step: step, Tries: 1, EffectKey: "create-1", Bootstrap: bootstrap,
			Nonce: nonce[:], SetupSecret: secret[:], Keys: keysBytes, Attestation: attestation, StepMs: 1_800_000_000_000,
		}},
	}
	return file, secret[:], bootstrap
}

// Each field's default, the timeouts by state, and what a non-positive setting means: a timeout of at once, no try, a
// limit admitting none.
func TestEnclaveSettingsDefaults(t *testing.T) {
	settings := DefaultEnclaveSettings()
	durations := map[string][2]time.Duration{
		"RequestedTimeout":          {settings.RequestedTimeout, 15 * time.Minute},
		"CreatingTimeout":           {settings.CreatingTimeout, 15 * time.Minute},
		"AttestingTimeout":          {settings.AttestingTimeout, 10 * time.Minute},
		"ProvisionedTimeout":        {settings.ProvisionedTimeout, 10 * time.Minute},
		"JoiningTimeout":            {settings.JoiningTimeout, 10 * time.Minute},
		"UnreachableAfter":          {settings.UnreachableAfter, 5 * time.Minute},
		"RunningRecordWait":         {settings.RunningRecordWait, 10 * time.Minute},
		"ProfileExpiryNotice":       {settings.ProfileExpiryNotice, 7 * 24 * time.Hour},
		"IndexerReceiveTimeout":     {settings.IndexerReceiveTimeout, 30 * time.Minute},
		"IndexerTeamReceptionDelay": {settings.IndexerTeamReceptionDelay, 24 * time.Hour},
		"IndexerReseatTurn":         {settings.IndexerReseatTurn, 5 * time.Second},
		"IndexerReseatMinWait":      {settings.IndexerReseatMinWait, 15 * time.Second},
		"IndexerReseatMaxWait":      {settings.IndexerReseatMaxWait, 10 * time.Minute},
		"ReadinessPollInterval":     {settings.ReadinessPollInterval, 5 * time.Second},
		"ReadinessPollTimeout":      {settings.ReadinessPollTimeout, 30 * time.Second},
		"EvidencePollTimeout":       {settings.EvidencePollTimeout, 25 * time.Second},
		"ReplacedEndTimeout":        {settings.ReplacedEndTimeout, 5 * time.Minute},
		"KeeperEndTimeout":          {settings.KeeperEndTimeout, 10 * time.Second},
		"AuthKeyDuration":           {settings.AuthKeyDuration, 15 * time.Minute},
	}
	for name, pair := range durations {
		if pair[0] != pair[1] {
			t.Errorf("%s is %v, want %v", name, pair[0], pair[1])
		}
	}
	counts := map[string][2]int{
		"TryMaxCount":                 {settings.TryMaxCount, 3},
		"KeeperNewMachineMaxPerWeek":  {settings.KeeperNewMachineMaxPerWeek, 2},
		"KeeperEndTryCount":           {settings.KeeperEndTryCount, 5},
		"SettingsFileMaxByteCount":    {settings.SettingsFileMaxByteCount, 256 * 1024},
		"SettingsReadVersionMaxCount": {settings.SettingsReadVersionMaxCount, 256},
		"SettingsReadAttemptCount":    {settings.SettingsReadAttemptCount, 4},
		"SettingsWalkMaxCount":        {settings.SettingsWalkMaxCount, 5},
		"SettingsRemovedNameMaxCount": {settings.SettingsRemovedNameMaxCount, 64},
		"SettingsIncarnationMaxCount": {settings.SettingsIncarnationMaxCount, 16},
		"SettingsChipIdMaxCount":      {settings.SettingsChipIdMaxCount, 64},
		"SettingsReleasedMaxCount":    {settings.SettingsReleasedMaxCount, 1024},
	}
	for name, pair := range counts {
		if pair[0] != pair[1] {
			t.Errorf("%s is %d, want %d", name, pair[0], pair[1])
		}
	}
	if settings.Container == nil || settings.Formats == nil || settings.Tiers == nil {
		t.Fatal("a nested settings object is unset")
	}

	stateTimeouts := map[protocol.EnclaveState]time.Duration{
		protocol.EnclaveState_ENCLAVE_STATE_REQUESTED:   15 * time.Minute,
		protocol.EnclaveState_ENCLAVE_STATE_CREATING:    15 * time.Minute,
		protocol.EnclaveState_ENCLAVE_STATE_ATTESTING:   10 * time.Minute,
		protocol.EnclaveState_ENCLAVE_STATE_PROVISIONED: 10 * time.Minute,
		protocol.EnclaveState_ENCLAVE_STATE_JOINING:     10 * time.Minute,
	}
	for state, want := range stateTimeouts {
		if timeout, ok := settings.StateTimeout(state); !ok || timeout != want {
			t.Errorf("%s times out after %v, %v", state, timeout, ok)
		}
	}
	for _, state := range []protocol.EnclaveState{protocol.EnclaveState_ENCLAVE_STATE_RUNNING, protocol.EnclaveState_ENCLAVE_STATE_STOPPED,
		protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED} {
		if _, ok := settings.StateTimeout(state); ok {
			t.Errorf("%s has a timeout", state)
		}
	}
	for tries, allowed := range []bool{true, true, true, false} {
		if settings.TryAllowed(tries) != allowed {
			t.Errorf("after %d tries allowed %v", tries, !allowed)
		}
	}
	if settings.TryAllowed(-1) {
		t.Errorf("a negative try count allowed")
	}

	// NewSidecar's check takes every default, Community's GPU limit of zero among them, and refuses a non-positive one
	if err := checkSettingsNumbers("EnclaveSettings", reflect.ValueOf(settings).Elem(), false); err != nil {
		t.Fatalf("the defaults: %v", err)
	}
	for name, mutate := range map[string]func(settings *EnclaveSettings){
		"a negative GPU limit": func(settings *EnclaveSettings) { settings.Tiers.Pro.GpuEnclaveMaxCount = -1 },
		"no try":               func(settings *EnclaveSettings) { settings.TryMaxCount = 0 },
		"a zero timeout":       func(settings *EnclaveSettings) { settings.AttestingTimeout = 0 },
	} {
		mutated := DefaultEnclaveSettings()
		mutate(mutated)
		if err := checkSettingsNumbers("EnclaveSettings", reflect.ValueOf(mutated).Elem(), false); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}

	misset := DefaultEnclaveSettings()
	misset.JoiningTimeout, misset.TryMaxCount = -time.Minute, 0
	if timeout, ok := misset.StateTimeout(protocol.EnclaveState_ENCLAVE_STATE_JOINING); !ok || timeout != 0 {
		t.Errorf("a negative timeout is %v, not at once", timeout)
	}
	if misset.TryAllowed(0) {
		t.Errorf("a try count of 0 allowed a try")
	}
}

// §11.13's table by tier, Community's for a tier this build does not know.
func TestEnclaveTierLimitsTable(t *testing.T) {
	tiers := DefaultEnclaveTierLimits()
	cases := []struct {
		tier string
		want EnclaveTierLimit
	}{
		{tier: "free", want: EnclaveTierLimit{EnclaveMaxCount: 2, GpuEnclaveMaxCount: 0, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 5}},
		{tier: "pro", want: EnclaveTierLimit{EnclaveMaxCount: 5, GpuEnclaveMaxCount: 1, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 10}},
		{tier: "team", want: EnclaveTierLimit{EnclaveMaxCount: 50, GpuEnclaveMaxCount: 10, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 50}},
		{tier: "", want: EnclaveTierLimit{EnclaveMaxCount: 2, GpuEnclaveMaxCount: 0, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 5}},
		{tier: "enterprise", want: EnclaveTierLimit{EnclaveMaxCount: 2, GpuEnclaveMaxCount: 0, IncarnationMaxCountPerDay: 10, FailedTryMaxCountPerDay: 5}},
	}
	for _, c := range cases {
		if got := tiers.For(c.tier); got == nil || *got != c.want {
			t.Errorf("%q: %+v, want %+v", c.tier, got, c.want)
		}
	}
}

// The file's bytes parse back to the same file, its golden reads, and a file not in its form does not.
func TestEnclaveSettingsFileRoundTrip(t *testing.T) {
	settings := DefaultEnclaveSettings()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepVerified)
	data, err := MarshalEnclaveSettingsFile(file, settings)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEnclaveSettingsFile(data, file.EnclaveId, settings)
	if err != nil {
		t.Fatal(err)
	}
	again, err := MarshalEnclaveSettingsFile(parsed, settings)
	if err != nil || !bytes.Equal(again, data) {
		t.Fatalf("the file did not round trip: %v", err)
	}
	if state := parsed.Incarnation(1); state == nil || state.Step != EnclaveStepVerified || !bytes.Equal(state.Bootstrap, file.Incarnations[0].Bootstrap) {
		t.Fatalf("incarnation 1: %+v", state)
	}
	keys, err := parsed.Incarnation(1).PublicKeys()
	if err != nil || keys == nil {
		t.Fatalf("keys: %v", err)
	}
	if !parsed.UsedChipId([]byte{0x0a, 0x1b, 0x2c, 0x3d}) || parsed.UsedChipId([]byte{1}) {
		t.Errorf("the chip identities read wrong")
	}

	golden, err := os.ReadFile("testdata/enclave/settings/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	goldenFile, err := ParseEnclaveSettingsFile(golden, testEnclaveVectorId(t, "8f0c2a4e6b1d3f5a7c9e0b2d4f6a8c1e"), settings)
	if err != nil {
		t.Fatal(err)
	}
	if goldenFile.Name != "build" || goldenFile.Incarnation(1) == nil || goldenFile.Incarnation(1).Step != EnclaveStepCreate {
		t.Errorf("the golden read as %+v", goldenFile)
	}

	otherIncarnation := testEnclaveBootstrapVectorFields()[0].args(t)
	otherIncarnation.Incarnation = 2
	otherBootstrap, err := NewEnclaveBootstrap(otherIncarnation, settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	refusals := map[string]func(file *EnclaveSettingsFile){
		"version 2":           func(file *EnclaveSettingsFile) { file.Version = 2 },
		"no role":             func(file *EnclaveSettingsFile) { file.Role = "" },
		"step 1":              func(file *EnclaveSettingsFile) { file.Incarnations[0].Step = 1 },
		"step 10":             func(file *EnclaveSettingsFile) { file.Incarnations[0].Step = 10 },
		"no try":              func(file *EnclaveSettingsFile) { file.Incarnations[0].Tries = 0 },
		"another incarnation": func(file *EnclaveSettingsFile) { file.Incarnations[0].Bootstrap = otherBootstrap },
		"a short nonce":       func(file *EnclaveSettingsFile) { file.Incarnations[0].Nonce = []byte{1} },
		"an upper-case chip":  func(file *EnclaveSettingsFile) { file.ChipIds = []string{"0A"} },
		"incarnations repeated": func(file *EnclaveSettingsFile) {
			file.Incarnations = append(file.Incarnations, file.Incarnations[0])
		},
	}
	for name, mutate := range refusals {
		mutated, _, _ := testEnclaveSettingsFile(t, EnclaveStepVerified)
		mutate(mutated)
		if _, err := MarshalEnclaveSettingsFile(mutated, settings); !errors.Is(err, ErrEnclaveSettingsInvalid) {
			t.Errorf("%s: written %v", name, err)
		}
	}
	unreadable := map[string][]byte{
		"an unknown field":  append(bytes.TrimSuffix(data, []byte("}")), []byte(`,"later":1}`)...),
		"bytes after":       append(bytes.Clone(data), []byte(` {}`)...),
		"not UTF-8":         append(bytes.Clone(data[:len(data)-1]), 0xff, '}'),
		"another enclave's": data,
	}
	for name, bad := range unreadable {
		enclaveId := file.EnclaveId
		if name == "another enclave's" {
			enclaveId = NewEnclaveId()
		}
		if _, err := ParseEnclaveSettingsFile(bad, enclaveId, settings); !errors.Is(err, ErrEnclaveSettingsUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A version a bit-3 incarnation, another member's device or a tagged sidecar wrote is passed over with one alarm a push,
// naming its writer and no byte of it, and the last good version is read.
func TestEnclaveSettingsIgnoresEnclaveWriter(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepCreate)
	path := EnclaveSettingsPath(file.EnclaveId)
	good, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(path, world.phone, good)
	forged, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	forged.Keeper = nil
	forgedData, err := MarshalEnclaveSettingsFile(forged, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(path, world.enclave, forgedData)
	world.vault.put(path, world.other, forgedData)
	world.vault.put(path, world.tagged, forgedData)

	store := world.storeOf(t, world.laptop)
	read, err := store.Read(context.Background(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if read.Version != 1 || read.WriterSidecarId != world.phone || read.File == nil || read.File.Keeper == nil ||
		read.File.Incarnation(1).Step != EnclaveStepCreate {
		t.Fatalf("read version %d by %v: %+v", read.Version, read.WriterSidecarId, read.File)
	}
	if fmt.Sprint(read.PassedOver) != "[4 3 2]" {
		t.Errorf("passed over %v", read.PassedOver)
	}
	if len(world.alarms) != 3 {
		t.Fatalf("%d alarms", len(world.alarms))
	}
	writers := map[Id]bool{}
	for _, alarm := range world.alarms {
		if alarm.Reason != SidecarRecordAlarmPathRule || alarm.LogId != world.vaultId || alarm.SidecarId == nil {
			t.Errorf("alarm %+v", alarm)
			continue
		}
		writers[*alarm.SidecarId] = true
	}
	if !writers[world.enclave] || !writers[world.other] || !writers[world.tagged] {
		t.Errorf("alarmed writers %v", writers)
	}
	// once a push
	if _, err := store.Read(context.Background(), file.EnclaveId); err != nil || len(world.alarms) != 3 {
		t.Errorf("a second read alarmed again: %d, %v", len(world.alarms), err)
	}

	// an enclave, a tagged sidecar and another member's device write nothing, before anything is read
	for _, writer := range []Id{world.enclave, world.tagged} {
		if _, err := world.storeOf(t, writer).Write(context.Background(), read, file); !errors.Is(err, ErrEnclaveSettingsWriter) {
			t.Errorf("%v wrote: %v", writer, err)
		}
	}
	if _, err := world.storeOf(t, world.other).Write(context.Background(), read, file); err == nil {
		t.Errorf("another member's device wrote the sponsor's settings")
	}
}

// An enclave's file under more versions of a removed phone than one read passes over reads as unreadable, never as no
// file, until the reads after it reach the laptop's version.
func TestEnclaveSettingsAreReadPastARemovedDevicesVersions(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepCreate)
	path := EnclaveSettingsPath(file.EnclaveId)
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.put(path, world.laptop, data)
	for range 300 {
		world.vault.put(path, world.phone, data)
	}
	world.authority.consented[world.phone] = false
	store := world.storeOf(t, world.laptop)
	if read, err := store.Read(t.Context(), file.EnclaveId); !errors.Is(err, ErrEnclaveSettingsUnreadable) {
		t.Fatalf("the first read: %+v, %v", read, err)
	}
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil || read.Version != 1 || read.File == nil || len(read.PassedOver) != 300 {
		t.Fatalf("the second read: %+v, %v", read, err)
	}
	if len(world.alarms) != 1 {
		t.Errorf("%d alarms", len(world.alarms))
	}
}

// A read asks for the newest version alone, whatever number of steps the enclave has written, and for the older ones
// only where the newest is one the store passes over: it then takes the newest below it that a member's device wrote.
func TestEnclaveSettingsReadAsksForTheNewestVersionAlone(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store := world.storeOf(t, world.phone)
	file, _, _ := testEnclaveSettingsFile(t, 3)
	data, err := MarshalEnclaveSettingsFile(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	for range 6 {
		world.vault.put(path, world.laptop, data)
	}
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil || read.File == nil || read.Version != 6 || read.base != 6 || len(read.PassedOver) != 0 {
		t.Fatalf("a read of six versions: %+v, %v", read, err)
	}
	if !slices.Equal(world.vault.asked, []int{1}) || world.vault.answered != 1 {
		t.Fatalf("it asked for %v versions and was answered %d", world.vault.asked, world.vault.answered)
	}
	world.vault.put(path, world.other, data)
	world.vault.asked, world.vault.answered = nil, 0
	read, err = store.Read(t.Context(), file.EnclaveId)
	if err != nil || read.File == nil || read.Version != 6 || read.base != 7 || !slices.Equal(read.PassedOver, []uint64{7}) || len(world.alarms) != 1 {
		t.Fatalf("a read past another member's version: %+v, %d alarms, %v", read, len(world.alarms), err)
	}
	// the older ones only down to where the read before stood
	if !slices.Equal(world.vault.asked, []int{1, 1}) || world.vault.answered != 2 {
		t.Fatalf("it asked for %v versions and was answered %d", world.vault.asked, world.vault.answered)
	}
}

// A check that looks at an enclave many times reads a version's bytes once, asks for the newest version at each look, and
// gives each look a file of its own.
func TestEnclaveSettingsReadAVersionOnceInACheck(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store := world.storeOf(t, world.phone)
	file, _, _ := testEnclaveSettingsFile(t, 3)
	path := EnclaveSettingsPath(file.EnclaveId)
	put := func(name string) {
		t.Helper()
		file.Name = name
		data, err := MarshalEnclaveSettingsFile(file, world.settings)
		if err != nil {
			t.Fatal(err)
		}
		world.vault.put(path, world.laptop, data)
	}
	look := func(ctx context.Context, name string, version uint64, readCount int) *EnclaveSettingsFile {
		t.Helper()
		world.vault.asked = nil
		read, err := store.Read(ctx, file.EnclaveId)
		if err != nil || read.File == nil || read.File.Name != name || read.Version != version {
			t.Fatalf("the look at %s: %+v, %v", name, read, err)
		}
		if world.vault.readCount != readCount || !slices.Equal(world.vault.asked, []int{1}) {
			t.Fatalf("the look at %s: %d versions' bytes were read, not %d, and it asked for %v versions", name, world.vault.readCount, readCount, world.vault.asked)
		}
		return read.File
	}
	put("build")
	check, end := withRecordSyncOnce(t.Context())
	look(check, "build", 1, 1).Name = "changed by its caller"
	look(check, "build", 1, 1)
	put("build-2")
	look(check, "build-2", 2, 2)
	look(check, "build-2", 2, 2)
	world.vault.anotherPush(path)
	look(check, "build-2", 2, 3)
	look(t.Context(), "build-2", 2, 4)
	look(t.Context(), "build-2", 2, 5)
	end()
	look(check, "build-2", 2, 6)
	look(check, "build-2", 2, 7)
}

// Two devices resuming at one step: both read the same version, the first write lands, the second is refused
// ErrEnclaveSettingsConflict, and its read again shows the step the first advanced, which it then builds on.
func TestEnclaveSettingsCompareAndSet(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepNonce)
	phone, laptop := world.storeOf(t, world.phone), world.storeOf(t, world.laptop)
	ctx := context.Background()

	first, err := phone.Read(ctx, file.EnclaveId)
	if err != nil || first.File != nil {
		t.Fatalf("a new enclave read %+v, %v", first, err)
	}
	world.vault.writer = world.phone
	created, err := phone.Write(ctx, first, file)
	if err != nil || created.Version != 1 {
		t.Fatalf("created %+v, %v", created, err)
	}

	phoneRead, err := phone.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	laptopRead, err := laptop.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	// the barrier between read and write: both hold version 1 at step 5, and each verified step 6 itself
	phoneFile, laptopFile := phoneRead.File, laptopRead.File
	phoneFile.Incarnations[0].Step, laptopFile.Incarnations[0].Step = EnclaveStepVerified, EnclaveStepVerified
	world.vault.writer = world.phone
	if _, err := phone.Write(ctx, phoneRead, phoneFile); err != nil {
		t.Fatal(err)
	}
	world.vault.writer = world.laptop
	if _, err := laptop.Write(ctx, laptopRead, laptopFile); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("the second write: %v", err)
	}
	reread, err := laptop.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if reread.Version != 2 || reread.WriterSidecarId != world.phone || reread.File.Incarnation(1).Step != EnclaveStepVerified {
		t.Fatalf("the reread: version %d by %v at step %d", reread.Version, reread.WriterSidecarId, reread.File.Incarnation(1).Step)
	}
	reread.File.Incarnations[0].Step = EnclaveStepAdmitted
	if _, err := laptop.Write(ctx, reread, reread.File); err != nil {
		t.Fatalf("the next step on the reread: %v", err)
	}
	if got := world.vault.newest(EnclaveSettingsPath(file.EnclaveId)); got != 3 {
		t.Errorf("%d versions, want 3: each step advanced once", got)
	}
	// another push's version of the same number is not the one the step was read at
	held, err := laptop.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.anotherPush(EnclaveSettingsPath(file.EnclaveId))
	if _, err := laptop.Write(ctx, held, held.File); !errors.Is(err, ErrEnclaveSettingsConflict) || world.vault.newest(EnclaveSettingsPath(file.EnclaveId)) != 3 {
		t.Fatalf("a write over another push's version: %v", err)
	}

	removed, err := laptop.Remove(ctx, func() *EnclaveSettingsRead {
		read, err := laptop.Read(ctx, file.EnclaveId)
		if err != nil {
			t.Fatal(err)
		}
		return read
	}())
	if err != nil || removed.File != nil {
		t.Fatalf("removed %+v, %v", removed, err)
	}
	if read, err := phone.Read(ctx, file.EnclaveId); err != nil || read.File != nil || read.Version != 4 {
		t.Fatalf("after removal %+v, %v", read, err)
	}
}

// s and B reach the vault's one write alone: no alarm, error or other sink of the store carries them, in any of the
// forms a log would print them in.
func TestEnclaveSettingsNoSecretOutsideVault(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	file, secret, bootstrap := testEnclaveSettingsFile(t, EnclaveStepVerified)
	phone := world.storeOf(t, world.phone)
	ctx := context.Background()
	sinks := []string{}

	read, err := phone.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	world.vault.writer = world.phone
	if _, err := phone.Write(ctx, read, file); err != nil {
		t.Fatal(err)
	}
	// a stale write, a write by an enclave and an unreadable version, each an error a caller may log
	if _, err := phone.Write(ctx, read, file); err != nil {
		sinks = append(sinks, err.Error())
	}
	if _, err := world.storeOf(t, world.enclave).Write(ctx, read, file); err != nil {
		sinks = append(sinks, err.Error())
	}
	world.vault.put(EnclaveSettingsPath(file.EnclaveId), world.enclave, []byte("not the file"))
	world.vault.put(EnclaveSettingsPath(file.EnclaveId), world.phone, append([]byte("{"), bootstrap...))
	if _, err := phone.Read(ctx, file.EnclaveId); err != nil {
		sinks = append(sinks, err.Error())
	}
	for _, alarm := range world.alarms {
		sinks = append(sinks, fmt.Sprintf("%+v %v %v", alarm, alarm.LogId, alarm.SidecarId))
	}
	if len(sinks) < 3 {
		t.Fatalf("%d sinks: the refusals did not happen", len(sinks))
	}
	forms := [][]byte{secret, bootstrap}
	for _, form := range [][]byte{secret, bootstrap} {
		forms = append(forms, []byte(hex.EncodeToString(form)), []byte(base64.StdEncoding.EncodeToString(form)))
	}
	for _, sink := range sinks {
		for _, form := range forms {
			if strings.Contains(sink, string(form)) {
				t.Errorf("a sink carries a secret: %q", sink)
			}
		}
	}
	// the vault's write carried them, as the file the vault seals
	if len(world.vault.written) != 1 || !bytes.Contains(world.vault.written[0], []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Errorf("the vault's one write does not hold the file")
	}
	// and the store kept nothing between calls but the pushes it alarmed on
	for pushId := range phone.alarmedPushIds {
		if bytes.Contains(secret, pushId[:]) {
			t.Errorf("the store kept a secret")
		}
	}
}
