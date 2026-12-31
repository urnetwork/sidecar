//go:build !ios_extension && !sidecar_http

// The person's redaction key on every device of theirs (DESIGN-COMPUTE §37.6's key and epochs rows; D-SCRUB-2, D-SCRUB-4,
// QD-1937): K_r in one owner-bound `secret` repo of the member's, sealed again inside it to the ReaderKey of each of
// their consented devices, their agents' enclaves among them (oauth_seal.go), so a value decided on one is matched on all.
//
//	record    redaction-key.json: {format, current, epochs: [{epoch, value}]}, each epoch's 32 bytes one
//	          DeviceSealedSecret under the purpose redaction-key/v1/<epoch>, which its seals bind with the repo, versionless
//	          as a connection's record is; an epoch's number is taken from its key (redactionEpochNumber), so no two
//	          devices give one key two numbers or two keys one, and a value that is not its number's key is refused
//	made      by the first device whose person decides about a value: only that confirmed act files the repo, so a
//	          device whose person decided nothing keeps its list and key to itself, and nothing is filed unasked
//	joined    each other device opens every epoch into its own list and adds its own earlier epochs that it made
//	          entries under to the record, to match those entries; the record's current epoch is what every device makes entries under
//	          from then on, and a Rotate on one device becomes the record's current
//	raced     where two devices filed a repo at once, the one with the lower id is the record, and the devices that hold
//	          the other's epochs add them to it; the other repo stays, holding nothing the first does not
//	asked     a device with no seal of an epoch asks for one as soon as it reads the record, and any that holds it answers
//	          (oauth_seal_ask.go)
//	written   held to the version read, read again where another device's write landed between; never by a read_only
//	          device or an enclave of the member's agents, and never while a repo of the member's could not be read, since it may be the record
//
// K_r is in no error, log line or clear field here. Safe for concurrent use: syncLock makes one sync at a time, held
// across its I/O; the list's own lock is never held across it.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
)

// The record's one file in its repo, its format, and what each epoch's purpose starts with. Format values.
const (
	redactionKeyFile          = "redaction-key.json"
	redactionKeyFormat        = 1
	redactionKeyPurposePrefix = "redaction-key/v1/"
)

var (
	// The member's redaction key could not be read, kept or shared now: the list stays this device's.
	ErrRedactionKeyUnavailable = errors.New("the redaction key is not shared with this device's peers now")
	// A record that does not hold to its format, or an epoch whose value is not its number's key.
	errRedactionKeyFormat = errors.New("a redaction key record refused")
)

// One epoch of the record.
type redactionKeyEpoch struct {
	Epoch int64              `json:"epoch"`
	Value DeviceSealedSecret `json:"value"`
}

// The record (the file's comment).
type redactionKeyRecord struct {
	Format  int                  `json:"format"`
	Current int64                `json:"current"`
	Epochs  []*redactionKeyEpoch `json:"epochs"`
}

// The purpose the seals of an epoch's key bind.
func redactionKeyPurpose(epoch int64) string {
	return redactionKeyPurposePrefix + strconv.FormatInt(epoch, 10)
}

// See DeviceSealRecord: every epoch's value.
func (self *redactionKeyRecord) SealedSecrets() []*DeviceSealedSecret {
	secrets := []*DeviceSealedSecret{}
	for _, epoch := range self.Epochs {
		secrets = append(secrets, &epoch.Value)
	}
	return secrets
}

// See DeviceSealRecord.
func (self *redactionKeyRecord) Marshal() ([]byte, error) {
	return json.Marshal(self)
}

// Whether the record holds epoch.
func (self *redactionKeyRecord) holds(epoch int64) bool {
	return slices.ContainsFunc(self.Epochs, func(held *redactionKeyEpoch) bool { return held.Epoch == epoch })
}

// The record in content. Only a canonical one of this format is read, so no keeper drops a field a later build added.
func parseRedactionKeyRecord(content []byte) (*redactionKeyRecord, error) {
	record := &redactionKeyRecord{}
	if json.Unmarshal(content, record) != nil || record.Format != redactionKeyFormat || len(record.Epochs) == 0 {
		return nil, errRedactionKeyFormat
	}
	last := int64(0)
	for _, epoch := range record.Epochs {
		if epoch == nil || epoch.Epoch <= last || epoch.Value.Platform != DeviceSealPlatformAny ||
			epoch.Value.Purpose != redactionKeyPurpose(epoch.Epoch) || epoch.Value.check(DefaultDeviceSealSettings()) != nil {
			return nil, errRedactionKeyFormat
		}
		last = epoch.Epoch
	}
	if !record.holds(record.Current) {
		return nil, errRedactionKeyFormat
	}
	again, err := record.Marshal()
	if err != nil || !bytes.Equal(again, content) {
		return nil, errRedactionKeyFormat
	}
	return record, nil
}

// The keeper keeps the record's seals through a ReaderKey's rotation, and answers a new device's ask.
func init() {
	kind := &DeviceSealRecordKind{
		FileName: redactionKeyFile,
		Parse: func(content []byte) (DeviceSealRecord, error) {
			return parseRedactionKeyRecord(content)
		},
	}
	if sidecarEnrolledPageLeg {
		// ur.io's page alone holds it by a host of its own (scrub_key_page.go)
		kind.Scope = redactionKeySealer
	}
	registerDeviceSealRecordKind(kind)
}

// The record as one read found it.
type redactionKeyEntry struct {
	repoId Id
	// nil for a repo just made
	file   *deviceSealFile
	record *redactionKeyRecord
}

// The member's shared redaction key on one device (the file's comment). store lends its membership, repos and settings,
// as it does the saved human inputs'.
type redactionKeyStore struct {
	store *ConnectionStore
	// opens and seals the key, and says which device this is for it
	sealer *DeviceSealer
	list   *RedactionList
	// Makes the member's secret repo as part of an act the person confirmed. An id beside an error is of a repo that may
	// stand half made, which a later read finishes (finishRepo).
	create func(ctx context.Context, memberId Id) (Id, error)

	syncLock sync.Mutex
	// a repo this device made whose record was not written yet
	madeId *Id
	// the epochs this device found no seal of its own for, and had its keeper ask for
	asked map[int64]bool
}

// The shared key of list's person on store's device.
func newRedactionKeyStore(store *ConnectionStore, list *RedactionList, create func(ctx context.Context, memberId Id) (Id, error)) *redactionKeyStore {
	return &redactionKeyStore{store: store, sealer: redactionKeySealer(store.sealer), list: list, create: create}
}

// Brings this device's list and the record together. confirmed says that a person's confirmed act about their
// redactions asks for it, which alone makes the repo. Answers whether every epoch this device made entries under is in
// the record, so another device can match them.
func (self *redactionKeyStore) sync(ctx context.Context, confirmed bool) (bool, error) {
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	for conflicts := 0; ; conflicts += 1 {
		shared, err := self.syncOnce(ctx, confirmed)
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.store.settings.Seal.WriteRetryCount) <= conflicts {
			return shared, err
		}
	}
}

// Every record of the member's repos, the lowest id's first, and whether each repo could be read.
func (self *redactionKeyStore) records(ctx context.Context, memberId Id) ([]*redactionKeyEntry, bool, error) {
	store := self.store
	repoIds, err := store.repos.secretRepos(memberId)
	if err != nil {
		return nil, false, err
	}
	complete := len(repoIds) <= max(0, store.settings.Seal.RepoScanMaxCount)
	repoIds = repoIds[:min(len(repoIds), max(0, store.settings.Seal.RepoScanMaxCount))]
	entries := []*redactionKeyEntry{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if err := store.ownRepo(repoId, memberId); err != nil {
			complete = false
			continue
		}
		file, err := store.repos.readFile(ctx, repoId, redactionKeyFile, store.settings.Seal.RecordMaxByteCount)
		if connectionRepoHoldsNone(err) {
			continue
		}
		if err != nil {
			// another device's new repo, or one that does not answer now: it may hold the record
			complete = false
			continue
		}
		if file == nil {
			continue
		}
		record, err := parseRedactionKeyRecord(file.Content)
		if err != nil {
			return nil, false, err
		}
		entries = append(entries, &redactionKeyEntry{repoId: repoId, file: file, record: record})
	}
	return entries, complete, nil
}

// One try of sync, with syncLock held: errDeviceSealConflict where another device's write landed first.
func (self *redactionKeyStore) syncOnce(ctx context.Context, confirmed bool) (bool, error) {
	store, sealer := self.store, self.sealer
	me, memberId, err := store.memberBy(sealer, false)
	if err != nil {
		return false, err
	}
	entries, complete, err := self.records(ctx, memberId)
	if err != nil {
		return false, err
	}
	// an enclave of the member's agents joins the key and never makes or writes its record
	writes := complete && !me.ReadOnly && !self.list.following.Load()
	if len(entries) == 0 {
		if !complete {
			return false, ErrRedactionKeyUnavailable
		}
		if err := self.list.joinKeys(nil, 0, nil); err != nil {
			return false, err
		}
		if !confirmed || !writes {
			return false, nil
		}
		// a seal needs a ReaderKey of this device's, so a repo is made only once there is one
		if _, ownKey, err := sealer.ownKeys(store.clock.Now()); err != nil {
			return false, err
		} else if ownKey == nil {
			return false, ErrDeviceSealNoReaderKey
		}
		if self.madeId == nil || store.ownRepo(*self.madeId, memberId) != nil {
			repoId, err := self.create(ctx, memberId)
			if repoId != (Id{}) {
				self.madeId = &repoId
			}
			if err != nil {
				return false, err
			}
		}
		entries = append(entries, &redactionKeyEntry{repoId: *self.madeId, record: &redactionKeyRecord{Format: redactionKeyFormat}})
	}
	canonical := entries[0]
	keys := []*redactionKey{}
	defer func() {
		for _, key := range keys {
			clear(key.value)
		}
	}()
	for _, entry := range entries {
		for _, epoch := range entry.record.Epochs {
			if slices.ContainsFunc(keys, func(key *redactionKey) bool { return key.epoch == epoch.Epoch }) {
				continue
			}
			value, _, err := epoch.Value.Open(ctx, sealer, entry.repoId)
			if errors.Is(err, ErrDeviceSealNoEntry) || errors.Is(err, ErrDeviceSealNoReaderKey) {
				// this device's keeper asks for its seal, now rather than at its next sync, and the next sync here after the
				// answer opens it
				if !self.asked[epoch.Epoch] {
					if self.asked == nil {
						self.asked = map[int64]bool{}
					}
					self.asked[epoch.Epoch] = true
					store.poke()
				}
				continue
			}
			if err != nil {
				return false, err
			}
			keys = append(keys, &redactionKey{epoch: epoch.Epoch, value: value})
			if len(value) != redactionKeyByteCount || redactionEpochNumber(value) != epoch.Epoch {
				return false, errRedactionKeyFormat
			}
		}
	}
	standing := func() []int64 {
		epochs := []int64{}
		for _, epoch := range canonical.record.Epochs {
			epochs = append(epochs, epoch.Epoch)
		}
		return epochs
	}
	if canonical.file != nil {
		if err := self.list.joinKeys(keys, canonical.record.Current, standing()); err != nil {
			return false, err
		}
	}
	held, rotated, err := self.list.keys()
	if err != nil {
		return false, err
	}
	defer func() {
		for _, key := range held {
			clear(key.value)
		}
	}()
	// an epoch nothing was made under is worth a place in the record only as its first
	missing := slices.DeleteFunc(slices.Clone(held), func(key *redactionKey) bool {
		return canonical.record.holds(key.epoch) || !key.used && (canonical.file != nil || key != held[len(held)-1])
	})
	if len(missing) == 0 && (rotated == 0 || rotated == canonical.record.Current) {
		return true, nil
	}
	if !writes {
		return len(missing) == 0, nil
	}
	for _, key := range missing {
		epoch := &redactionKeyEpoch{Epoch: key.epoch, Value: DeviceSealedSecret{Purpose: redactionKeyPurpose(key.epoch), Platform: DeviceSealPlatformAny}}
		if err := epoch.Value.Seal(ctx, sealer, canonical.repoId, key.value); err != nil {
			return false, err
		}
		canonical.record.Epochs = append(canonical.record.Epochs, epoch)
	}
	slices.SortFunc(canonical.record.Epochs, func(a *redactionKeyEpoch, b *redactionKeyEpoch) int { return cmp.Compare(a.Epoch, b.Epoch) })
	if canonical.record.Current == 0 {
		// the list holds its current epoch last
		canonical.record.Current = held[len(held)-1].epoch
	}
	if rotated != 0 {
		canonical.record.Current = rotated
	}
	content, err := canonical.record.Marshal()
	if err != nil {
		return false, err
	}
	if store.settings.Seal.RecordMaxByteCount < len(content) {
		return false, fmt.Errorf("%w: the record would pass %d bytes", errRedactionKeyFormat, store.settings.Seal.RecordMaxByteCount)
	}
	write := &deviceSealWrite{Path: redactionKeyFile, Content: content, Versionless: true}
	var head *evsSecretWriteHead
	if canonical.file != nil {
		write.IfVersion = canonical.file.Version
		head = &canonical.file.head
	}
	testHookBarrier("scrub_key.write.before", canonical.repoId.String())
	err = store.repos.write(ctx, canonical.repoId, []*deviceSealWrite{write}, head)
	testHookBarrier("scrub_key.write.after", canonical.repoId.String())
	if err != nil {
		return false, err
	}
	self.madeId = nil
	// a device that already asked is answered now rather than at the keeper's next sync
	store.poke()
	return true, self.list.joinKeys(keys, canonical.record.Current, standing())
}

// One epoch's key, out of the list or a record: the holder clears it.
type redactionKey struct {
	epoch int64
	value []byte
	// whether the list made an entry under it, or Rotate started it
	used bool
}

// Copies of the list's keys, the current one last, and the epoch a Rotate here started that the record does not make
// its current one yet, 0 for none.
func (self *RedactionList) keys() ([]*redactionKey, int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, 0, err
	}
	used := map[int64]bool{}
	for _, entry := range self.entries {
		used[entry.Epoch] = true
	}
	keys, rotated := []*redactionKey{}, int64(0)
	for _, epoch := range self.file.Epochs {
		keys = append(keys, &redactionKey{epoch: epoch.Epoch, value: bytes.Clone(epoch.Key), used: epoch.Rotated || used[epoch.Epoch]})
		if epoch.Rotated {
			rotated = epoch.Epoch
		}
	}
	return keys, rotated, nil
}

// Takes keys, the record's epochs this device could open, into the list: each it does not hold joins, current becomes
// the newest unless this device rotated since, and standing, every epoch of the record, says which of the list's the
// member's other devices can match under. No entry changes: its id stands under its own epoch's key. An epoch this
// device alone holds and made nothing under goes.
func (self *RedactionList) joinKeys(keys []*redactionKey, current int64, standing []int64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	previous := self.newestWithLock()
	epochs := slices.Clone(self.file.Epochs)
	joined := false
	for _, key := range keys {
		if len(key.value) != redactionKeyByteCount || redactionEpochNumber(key.value) != key.epoch {
			return errRedactionKeyFormat
		}
		if slices.ContainsFunc(epochs, func(epoch *redactionEpoch) bool { return epoch.Epoch == key.epoch }) {
			continue
		}
		testHookSecret("K_r", key.value)
		// before the newest, which stays last until current says otherwise
		epochs = slices.Insert(epochs, len(epochs)-1, &redactionEpoch{
			Epoch: key.epoch, Key: bytes.Clone(key.value), fingerprint: newScrubFingerprint(key.value),
		})
		joined = true
	}
	changed := joined
	for _, epoch := range epochs {
		if shared := slices.Contains(standing, epoch.Epoch); epoch.Shared != shared {
			epoch.Shared = shared
			changed = true
		}
		if epoch.Rotated && epoch.Epoch == current {
			epoch.Rotated = false
			changed = true
		}
	}
	at := slices.IndexFunc(epochs, func(epoch *redactionEpoch) bool { return epoch.Epoch == current })
	if 0 <= at && at != len(epochs)-1 && !slices.ContainsFunc(epochs, func(epoch *redactionEpoch) bool { return epoch.Rotated }) {
		newest := epochs[at]
		epochs = append(slices.Delete(epochs, at, at+1), newest)
	}
	// an epoch of this device's own that nothing was made under is one no device needs
	used := map[int64]bool{epochs[len(epochs)-1].Epoch: true}
	for _, entry := range self.entries {
		used[entry.Epoch] = true
	}
	kept := slices.DeleteFunc(slices.Clone(epochs), func(epoch *redactionEpoch) bool {
		return !epoch.Shared && !epoch.Rotated && !used[epoch.Epoch] &&
			!slices.ContainsFunc(keys, func(key *redactionKey) bool { return key.epoch == epoch.Epoch })
	})
	changed = changed || len(kept) != len(epochs)
	epochs = kept
	if !changed && epochs[len(epochs)-1] == previous {
		return nil
	}
	self.file.Epochs = epochs
	if epochs[len(epochs)-1] != previous {
		// markers are pointers under the newest epoch, so what a projection drew reads anew
		self.historyRevision++
	}
	self.dirty = true
	return self.flushWithLock()
}
