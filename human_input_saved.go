//go:build !ios_extension && !sidecar_http

// Saved human-only inputs (§37.18) share the device seal keeper with
// connections. Each gets its own unnamed owner-bound secret repo. Nothing
// in the config repo names the input. DeviceSeal entries bind the label,
// original destination and kind as well as the repo id and ReaderKey.
// A keeper may change the set of holders, but cannot retarget a value.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// A private file of the secret repo, written versionless.
const humanSecretFile = "human-input.json"

// The complete public result of listing one saved value. There is no
// operation for displaying its contents, even to the member who saved it.
type HumanSecret struct {
	Name         string           `json:"name"`
	Kind         string           `json:"kind"`
	Destination  HumanDestination `json:"destination"`
	SavedAtMs    int64            `json:"saved_at_ms"`
	LastUsedAtMs int64            `json:"last_used_at_ms,omitempty"`
}

// The keeper handles the inner seal. The outer repo holds the metadata
// and the ciphertext needed to maintain entries on the owner's devices.
type humanSecretRecord struct {
	Format int                `json:"format"`
	Info   HumanSecret        `json:"info"`
	Value  DeviceSealedSecret `json:"value"`
}

// Bind every immutable field. The last use may advance on any device.
func (self HumanSecret) purpose() string {
	self.LastUsedAtMs = 0
	data, err := json.Marshal(self)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(data)
	return "human-input/v1/" + hex.EncodeToString(digest[:])
}

// Accept only the two types of destination a daemon may have verified.
// Matching a saved form later compares every field without normalization.
func (self HumanDestination) bound() bool {
	if self.EnclaveId != (Id{}) {
		return self.ConnectionId == (Id{}) && self.IncarnationId != (Id{}) &&
			self.Provider != "" && self.Label != "" && self.Egress != "" && self.Origin != ""
	}
	origin, err := url.Parse(self.Origin)
	return err == nil && self.ConnectionId != (Id{}) && self.IncarnationId == (Id{}) &&
		origin.Scheme == "https" && origin.Hostname() != "" && origin.Port() == "443" &&
		origin.User == nil && self.Origin == "https://"+origin.Host
}

// One-time codes must never acquire standing entries.
func (self HumanSecret) valid() bool {
	return DefaultHumanInputSettings().labelValid(self.Name) && self.Destination.bound() &&
		(self.Kind == "text" || self.Kind == "password" || self.Kind == "token") &&
		self.SavedAtMs > 0 && (self.LastUsedAtMs == 0 || self.LastUsedAtMs >= self.SavedAtMs)
}

// Expose only the one inner seal to the keeper.
func (self *humanSecretRecord) SealedSecrets() []*DeviceSealedSecret {
	return []*DeviceSealedSecret{&self.Value}
}

// The keeper must preserve all fields, including the authenticated metadata.
func (self *humanSecretRecord) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// Only canonical v1 can be rewritten by this build. Comparing a round trip
// rejects duplicate fields and unrecognized additions at every depth.
func parseHumanSecret(content []byte) (*humanSecretRecord, error) {
	record := &humanSecretRecord{}
	if json.Unmarshal(content, record) != nil || record.Format != 1 || !record.Info.valid() ||
		record.Value.Platform != DeviceSealPlatformAny || record.Value.Purpose != record.Info.purpose() ||
		record.Value.check(DefaultDeviceSealSettings()) != nil {
		return nil, ErrHumanInputUnavailable
	}
	again, err := record.Marshal()
	if err != nil || !bytes.Equal(again, content) {
		return nil, ErrHumanInputUnavailable
	}
	return record, nil
}

// Keep saved inputs through ReaderKey rotation and device enrollment. Tell
// the runs that hold one of each entry of the log, since it may say that
// another device erased it, or that this one may use none any more.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if store, err := sidecar.ConnectionStore(); err == nil {
			store.savedUses.tell()
		}
	})
	registerDeviceSealRecordKind(&DeviceSealRecordKind{
		FileName: humanSecretFile,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseHumanSecret(content)
		},
	})
}

// Who holds saved values open on this device, and what it erased itself.
// The lock is held across no call.
type humanSavedUses struct {
	// each told that an entry may have ended
	watches *CallbackList[func()]

	stateLock sync.Mutex
	// The device's own state may hear of these later. No id comes twice.
	erased map[Id]bool
}

// An empty record of saved inputs that were erased, with its watchers.
func newHumanSavedUses() *humanSavedUses {
	return &humanSavedUses{watches: NewCallbackList[func()](), erased: map[Id]bool{}}
}

// Has every holder look again at what it holds.
func (self *humanSavedUses) tell() {
	for _, changed := range self.watches.Get() {
		changed()
	}
}

// Ends the entry on this device at once, and answers when no holder has it.
func (self *humanSavedUses) end(entry Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.erased[entry] = true
	}()
	self.tell()
}

// Whether this saved input has been erased since the record was made.
func (self *humanSavedUses) isErased(entry Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.erased[entry]
}

// The broker alone receives the adapter that can open a value. The member
// and consent checks and the save lock are shared with the connection store.
type humanSecretStore struct {
	store *ConnectionStore
	list  *RedactionList
	// the owner's openHarnessSave, nil for one whose saves the person confirmed before they reach the core
	gate func(saving *harnessSaving) (*harnessSaveGate, error)
}

// Bind a host's broker to this device. A host caches the result on this
// Sidecar's lifetime. No RPC lets the agent choose its own authenticator.
func (self *Sidecar) NewHumanInput(host HumanInputHost) (*HumanInput, error) {
	vault, err := self.humanSecretStore()
	if err != nil {
		return nil, err
	}
	me, memberId, err := vault.store.member(false)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	settings := DefaultHumanInputSettings()
	settings.Host = host
	settings.DeviceId, settings.MemberId = me.SidecarId, memberId
	settings.DeviceName = self.humanInputOwnName
	settings.Clock = vault.store.clock
	if harness := self.settings.Harness; harness != nil && harness.clock != nil {
		// a prompt lasts by the time of the run that asks (SetClockForTest)
		settings.Clock = harness.clock
	}
	settings.Vault = vault
	settings.Count, settings.Record = self.countPrivate, self.recordHeldHumanInput
	return NewHumanInput(settings)
}

// Resolve both stores on the same Sidecar. A missing permanent redaction
// list prevents either creating or using a saved value.
func (self *Sidecar) humanSecretStore() (*humanSecretStore, error) {
	store, err := self.ConnectionStore()
	if err != nil || store == nil {
		return nil, ErrHumanInputUnavailable
	}
	list, err := self.Redactions()
	if err != nil || list == nil {
		return nil, ErrHumanInputUnavailable
	}
	return &humanSecretStore{store: store, list: list, gate: self.openHarnessSave}, nil
}

// Keep the exact EVS read beside the record for the last-use write.
type humanSecretEntry struct {
	id     Id
	file   *deviceSealFile
	record *humanSecretRecord
}

// The one entry of a name. Two devices that saved it at the same moment
// each made one: neither is used, nor is the name saved again, until the
// person erased one of them.
func humanSecretNamed(entries []*humanSecretEntry, name string) (entry *humanSecretEntry, count int) {
	for _, candidate := range entries {
		if candidate.record.Info.Name == name {
			entry, count = candidate, count+1
		}
	}
	if count != 1 {
		return nil, count
	}
	return entry, count
}

// Every saved value of member. An incomplete scan cannot establish that a
// name is unique, so it is refused. A repo that another of the member's
// devices is still making is read again for a time first (listSettledRepos):
// a refusal drops all that the person typed for the call.
func (self *humanSecretStore) entries(ctx context.Context, member Id) ([]*humanSecretEntry, error) {
	store := self.store
	found, err := listSettledRepos(ctx, store.clock, store.settings.ListRepoWait, store.settings.ListRepoWaitCount, func() ([]*humanSecretEntry, error) {
		return self.entriesNow(ctx, member)
	})
	if err != nil {
		return nil, errHumanInputUnread
	}
	return found, nil
}

// One reading of entries'. A repo that can hold no value yet, or no longer,
// is passed over: another device may be making any secret repo. An unread
// one answers its own error, which says whether it is still settling.
func (self *humanSecretStore) entriesNow(ctx context.Context, member Id) ([]*humanSecretEntry, error) {
	store := self.store
	ids, err := store.repos.secretRepos(member)
	if err != nil || len(ids) > store.settings.Seal.RepoScanMaxCount {
		return nil, ErrHumanInputUnavailable
	}
	found := []*humanSecretEntry{}
	for _, id := range ids {
		if ctx.Err() != nil || store.ownRepo(id, member) != nil {
			return nil, ErrHumanInputUnavailable
		}
		file, err := store.repos.readFile(ctx, id, humanSecretFile, store.settings.Seal.RecordMaxByteCount)
		if connectionRepoHoldsNone(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if file == nil {
			continue
		}
		record, err := parseHumanSecret(file.Content)
		if err != nil {
			return nil, ErrHumanInputUnavailable
		}
		found = append(found, &humanSecretEntry{id: id, file: file, record: record})
	}
	return found, nil
}

// A conflicting write never retries with an earlier holder set.
func (self *humanSecretStore) write(ctx context.Context, entry *humanSecretEntry) error {
	content, err := entry.record.Marshal()
	if err != nil || len(content) > self.store.settings.Seal.RecordMaxByteCount {
		return ErrHumanInputUnavailable
	}
	write := &deviceSealWrite{Path: humanSecretFile, Content: content, Versionless: true}
	var head *evsSecretWriteHead
	if entry.file != nil {
		write.IfVersion = entry.file.Version
		head = &entry.file.head
	}
	if ctx.Err() != nil || self.store.repos.write(ctx, entry.id, []*deviceSealWrite{write}, head) != nil {
		return ErrHumanInputUnavailable
	}
	if self.store.poke != nil {
		self.store.poke()
	}
	return nil
}

// Called only after presence approved this device, name and destination.
// Commit permanent masking before writing the new ciphertext. An interrupted
// save may leave a protective redaction but never an unmasked saved value.
func (self *humanSecretStore) Save(ctx context.Context, destination HumanDestination, field HumanInputField, value []byte) error {
	store := self.store
	_, member, err := store.member(true)
	info := HumanSecret{Name: field.Label, Kind: field.Kind, Destination: destination, SavedAtMs: store.clock.Now().UnixMilli()}
	if err != nil || field.Saved || !info.valid() ||
		len(value) == 0 || len(value) > store.settings.Seal.ValueMaxByteCount || !utf8.Valid(value) {
		return ErrHumanInputUnavailable
	}
	store.saveLock.Lock()
	defer store.saveLock.Unlock()
	entries, err := self.entries(ctx, member)
	if err != nil {
		return ErrHumanInputUnavailable
	}
	if _, count := humanSecretNamed(entries, info.Name); count != 0 {
		return ErrHumanInputUnavailable
	}
	if _, err := self.list.Redact(value); err != nil || ctx.Err() != nil {
		return ErrHumanInputUnavailable
	}
	id, err := store.repos.createRepo(ctx, member, true)
	if err != nil {
		return ErrHumanInputUnavailable
	}
	record := &humanSecretRecord{Format: 1, Info: info, Value: DeviceSealedSecret{Purpose: info.purpose(), Platform: DeviceSealPlatformAny}}
	if store.ownRepo(id, member) != nil {
		return ErrHumanInputUnavailable
	}
	if record.Value.Seal(ctx, store.sealer, id, value) != nil ||
		self.write(ctx, &humanSecretEntry{id: id, record: record}) != nil {
		_ = store.repos.deleteRepo(ctx, id)
		return ErrHumanInputUnavailable
	}
	return nil
}

// See HumanInputBinding. Reads the public metadata alone, and moves no
// value and no last use. Unavailable for a name this member has not saved,
// errHumanInputUnread where the saved values do not read, and
// ErrHumanInputSavedTwice for a name that two of their devices saved.
func (self *humanSecretStore) Binding(ctx context.Context, name string) (*HumanSecret, error) {
	_, member, err := self.store.member(true)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	entries, err := self.entries(ctx, member)
	if err != nil {
		return nil, err
	}
	entry, count := humanSecretNamed(entries, name)
	if 1 < count {
		return nil, ErrHumanInputSavedTwice
	}
	if entry == nil {
		return nil, ErrHumanInputUnavailable
	}
	info := entry.record.Info
	return &info, nil
}

// Release a value only to the broker approving its exact destination.
// Extend permanent masking on the opening device before returning bytes,
// including when another device saved them. The broker clears its copy.
func (self *humanSecretStore) Open(ctx context.Context, destination HumanDestination, name string) ([]byte, Id, error) {
	store := self.store
	_, member, err := store.member(true)
	if err != nil {
		return nil, Id{}, ErrHumanInputUnavailable
	}
	entries, err := self.entries(ctx, member)
	entry, _ := humanSecretNamed(entries, name)
	if err != nil || entry == nil || entry.record.Info.Destination != destination {
		return nil, Id{}, ErrHumanInputUnavailable
	}
	value, _, err := entry.record.Value.Open(ctx, store.sealer, entry.id)
	if err != nil {
		clear(value)
		return nil, Id{}, ErrHumanInputUnavailable
	}
	info := &entry.record.Info
	info.LastUsedAtMs = max(info.SavedAtMs, info.LastUsedAtMs, store.clock.Now().UnixMilli())
	if _, err := self.list.Redact(value); err != nil || self.write(ctx, entry) != nil {
		clear(value)
		return nil, Id{}, ErrHumanInputUnavailable
	}
	return value, entry.id, nil
}

// See HumanInputVault: the entry's repo stands in the state that this device
// holds, and the device still keeps its member's secrets.
func (self *humanSecretStore) Stands(entry Id) bool {
	_, member, err := self.store.member(true)
	return err == nil && !self.store.savedUses.isErased(entry) && self.store.ownRepo(entry, member) == nil
}

// See HumanInputVault.
func (self *humanSecretStore) Watch(changed func()) (stop func()) {
	watches := self.store.savedUses.watches
	watchId := watches.Add(changed)
	return func() { watches.Remove(watchId) }
}

// A management view in stable name order. No ciphertext or repo is
// returned. Permission to list never doubles as permission to use.
func (self *humanSecretStore) listSaved(ctx context.Context) ([]HumanSecret, error) {
	_, member, err := self.store.member(false)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	entries, err := self.entries(ctx, member)
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	result := []HumanSecret{}
	for _, entry := range entries {
		result = append(result, entry.record.Info)
	}
	slices.SortFunc(result, func(a, b HumanSecret) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), cmp.Compare(a.SavedAtMs, b.SavedAtMs), strings.Compare(a.Destination.Origin, b.Destination.Origin))
	})
	return result, nil
}

// Forget only the currently displayed binding, in the runs that hold it too.
// Do not undo a permanent redaction on deletion. History and later echoes
// still need protection.
func (self *humanSecretStore) erase(ctx context.Context, shown HumanSecret) error {
	store := self.store
	store.saveLock.Lock()
	defer store.saveLock.Unlock()
	_, member, err := store.member(true)
	if err != nil {
		return ErrHumanInputUnavailable
	}
	entries, err := self.entries(ctx, member)
	i := slices.IndexFunc(entries, func(entry *humanSecretEntry) bool { return entry.record.Info == shown })
	if err != nil || i < 0 || ctx.Err() != nil {
		return ErrHumanInputUnavailable
	}
	entry := entries[i]
	if store.ownRepo(entry.id, member) != nil || store.repos.deleteRepo(ctx, entry.id) != nil {
		return ErrHumanInputUnavailable
	}
	store.savedUses.end(entry.id)
	return nil
}
