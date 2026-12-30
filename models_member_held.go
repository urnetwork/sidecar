//go:build !ios_extension && !sidecar_http

// The member's harness config as this device last verified it, for a start and a turn without a network (DESIGN-COMPUTE 7.10, 16.7).
//
// The device keeps one copy, whatever the read gave: the file, no file, or a file that doesn't read, with what a removed device left for
// the person to confirm, at the values that count until then. It is sealed in the network's local
// state, which signing out and leaving the network remove, and it names the member, the vault, the store and the version it is of.
//
// ReadOnDevice uses it, for the standing instructions of a start, for a model on the device and for whether a prompt's work is
// reviewed and by which model, and only while the store doesn't answer (store_answers.go). ReadStoreAway uses it for an agent's restore of
// what a run changed on this device, which needs no network (DESIGN 16.7), also where the store's front answers that the store is down.
// Every other reader of the file, a remote model's check among them, reads it from the vault or refuses.
// A copy is refused that is of another member, vault or store, whose writer the newest verified state no longer takes the file from, or
// that is older than a version this device has verified, wherever the copy comes from.
//
// Most devices have a copy from the first list of models or the first chat. One that installs a model and is offline next has neither, so
// a device without a copy reads the file ahead, in the background: when its Harness starts and when a local model's install ends
// (readAhead). Nobody waits for it or hears of a read that failed, which the next of the two moments makes again.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"time"
)

// The store doesn't answer, and this device has never read the person's settings, so nothing says what they allow.
var ErrHarnessConfigNeverRead = errors.New("this device needs a connection once, to read your settings")

// What the copy runs on. Nil in the args keeps none.
type memberHarnessConfigHeld struct {
	clock Clock
	// the sealed directory, and the identity of the store that the vault's calls go to, "" where it has none
	store   func() (SidecarStore, error)
	storeId func() string
	// the newest version of the file that this device knows of from any read of it, 0 for none
	newest func(ctx context.Context, repoId Id) (uint64, error)
	// how long a read waits before it counts as unanswered
	offlineAfter time.Duration
	// that it did, for how long the reads after it then don't wait, shared with the session claims (harness_session_standing.go)
	silence        *storeSilence
	silenceTimeout time.Duration
	// a copy that wasn't kept, for the log
	failed func(err error)
	// What a read ahead waits for, nil for nothing: the network's clients, which only ctx ends, then what a new device's first read needs
	awaitClients  func(ctx context.Context) error
	awaitReadable func(ctx context.Context) error
	// how a read ahead ended, nil where it read the file or found a copy
	readAheadEnded func(err error)

	// one read ahead at a time, so that the second finds the first one's copy
	aheadLock sync.Mutex

	stateLock sync.Mutex
	// the last copy kept, or read back, by this process
	last *memberHarnessConfigCopy
}

// The copy's name in its directory, and its format.
const (
	memberHarnessConfigCopyName   = "harness-config"
	memberHarnessConfigCopyFormat = 1
)

// The copy as it is stored.
type memberHarnessConfigCopy struct {
	Format          int                       `json:"format"`
	MemberId        Id                        `json:"member"`
	VaultId         Id                        `json:"vault"`
	StoreId         string                    `json:"store"`
	Newest          uint64                    `json:"newest"`
	Version         uint64                    `json:"version"`
	WriterSidecarId Id                        `json:"writer"`
	Source          MemberHarnessConfigSource `json:"source"`
	Reason          string                    `json:"reason,omitempty"`
	Data            []byte                    `json:"data,omitempty"`
	// What counts in Data's place while the person has settings to confirm, those settings, and the devices passed over
	Shown       []byte                            `json:"shown,omitempty"`
	TimeMillis  int64                             `json:"time_ms,omitempty"`
	OlderBelow  uint64                            `json:"older_below,omitempty"`
	Unconfirmed []*MemberHarnessConfigUnconfirmed `json:"unconfirmed,omitempty"`
	PassedOver  []*MemberHarnessConfigPassedOver  `json:"passed_over,omitempty"`
	// see MemberHarnessConfigRead.isOwnPassedOver
	OwnPassedOver bool `json:"own_passed_over,omitempty"`
}

// Whether both copies are of one member's file, in one vault and store.
func (self *memberHarnessConfigCopy) sameFile(other *memberHarnessConfigCopy) bool {
	return self != nil && other != nil && self.MemberId == other.MemberId && self.VaultId == other.VaultId && self.StoreId == other.StoreId
}

// Keeps a read that the vault answered. Where it can't be written the old copy goes, so that none stays that is older than what was read.
func (self *memberHarnessConfigHeld) keep(place *memberHarnessConfigPlace, read *MemberHarnessConfigRead) error {
	storeId := self.storeId()
	if storeId == "" {
		return nil
	}
	file := &memberHarnessConfigCopy{
		Format: memberHarnessConfigCopyFormat, MemberId: place.memberId, VaultId: place.vaultId, StoreId: storeId, Newest: read.base,
		Version: read.Version, WriterSidecarId: read.WriterSidecarId, Source: read.Source, Reason: read.Reason, Data: read.fileBytes(),
		TimeMillis: read.TimeMillis, OlderBelow: read.OlderBelow, Unconfirmed: read.Unconfirmed, PassedOver: read.PassedOverDevices,
		OwnPassedOver: read.isOwnPassedOver,
	}
	if read.isShown {
		file.Shown = read.data
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if last := self.last; last.sameFile(file) && (file.Newest < last.Newest ||
		file.Newest == last.Newest && reflect.DeepEqual(file, last)) {
		// a read that began before the one kept, or nothing new
		return nil
	}
	self.last = file
	store, err := self.store()
	if err != nil {
		return err
	}
	err = func() error {
		encoded, err := json.Marshal(file)
		if err != nil {
			return err
		}
		writer, err := store.Create(memberHarnessConfigCopyName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if _, err := writer.Write(encoded); err != nil {
			return err
		}
		return writer.Commit()
	}()
	if err != nil {
		return errors.Join(err, store.Remove(memberHarnessConfigCopyName))
	}
	return nil
}

// The copy for the place, false where there is none that may be used. See the file header.
func (self *memberHarnessConfigHeld) load(ctx context.Context, place *memberHarnessConfigPlace, settings *ModelsKeySettings) (*MemberHarnessConfigRead, bool) {
	storeId := self.storeId()
	if storeId == "" {
		return nil, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file := self.last
	if file == nil {
		store, err := self.store()
		if err != nil {
			return nil, false
		}
		reader, err := store.Open(memberHarnessConfigCopyName)
		if err != nil {
			return nil, false
		}
		defer reader.Close()
		encoded, err := io.ReadAll(io.LimitReader(reader, int64(4*settings.ConfigMaxByteCount)))
		file = &memberHarnessConfigCopy{}
		if err != nil || json.Unmarshal(encoded, file) != nil || file.Format != memberHarnessConfigCopyFormat {
			return nil, false
		}
	}
	if file.MemberId != place.memberId || file.VaultId != place.vaultId || file.StoreId != storeId {
		return nil, false
	}
	if newest, err := self.newest(ctx, place.vaultId); err != nil || file.Newest < newest {
		return nil, false
	}
	if file.Version != 0 && !place.authority.ConfigWriter(file.WriterSidecarId, place.memberId) {
		return nil, false
	}
	read := &MemberHarnessConfigRead{Source: file.Source, VaultId: file.VaultId, Version: file.Version, WriterSidecarId: file.WriterSidecarId,
		OnDevice: true, base: file.Newest, writer: place.writer, owned: place.owned, isOwnPassedOver: file.OwnPassedOver}
	switch file.Source {
	case MemberHarnessConfigSourceMissing:
	case MemberHarnessConfigSourceNotReadToEnd:
		if file.Shown == nil {
			return nil, false
		}
	case MemberHarnessConfigSourceUnreadable:
		readUnreadable(read, file.Reason)
	case MemberHarnessConfigSourceFile:
		object, err := parseHarnessConfig(file.Data, settings)
		if err != nil {
			return nil, false
		}
		read.setFile(file.Data, object)
	default:
		return nil, false
	}
	// the walk that found these can't be made without the store
	read.TimeMillis, read.OlderBelow, read.Unconfirmed, read.PassedOverDevices = file.TimeMillis, file.OlderBelow, file.Unconfirmed, file.PassedOver
	if file.Shown != nil {
		object, err := parseHarnessJsonObject(file.Shown, 0, len(file.Shown))
		if err != nil {
			return nil, false
		}
		read.stored, read.data, read.object, read.isShown = read.data, file.Shown, object, true
	}
	self.last = file
	return read, true
}

// The file as this device may use it for a start and for a model of its own: read from the vault, or where the store doesn't answer the
// copy that this device keeps (OnDevice). See the file header.
func (self *MemberHarnessConfig) ReadOnDevice(ctx context.Context) (*MemberHarnessConfigRead, error) {
	place, defaults, err := self.place()
	if err != nil || defaults != nil {
		return defaults, err
	}
	return self.readOrHeld(ctx, place, false, func(ctx context.Context) (*MemberHarnessConfigRead, error) { return self.readAt(ctx, place) })
}

// ReadOnDevice, and by the copy too where all that came is the word of the store's front that the store is down. See the file header.
func (self *MemberHarnessConfig) ReadStoreAway(ctx context.Context) (*MemberHarnessConfigRead, error) {
	place, defaults, err := self.place()
	if err != nil || defaults != nil {
		return defaults, err
	}
	return self.readOrHeld(ctx, place, true, func(ctx context.Context) (*MemberHarnessConfigRead, error) { return self.readAt(ctx, place) })
}

// Whether err ended operation with nothing but the word that the store can't be reached. A refusal, and a connection that isn't safe, are
// answers.
func storeWasAway(operation context.Context, answers *storeAnswers, err error) bool {
	saysAway := func(err error) bool { return harnessStoreAway(err) && !storeConnectionUnsafe(err) }
	if refusal := answers.refused(); refusal != nil && !saysAway(refusal) {
		return false
	}
	if operation.Err() != nil {
		return errors.Is(context.Cause(operation), errStoreLate)
	}
	return saysAway(err)
}

// read's answer, or the copy where the store gave none, and with orAway also where only its front said that it is down. Without a copy that
// could stand in, the answer is waited for as anywhere else.
func (self *MemberHarnessConfig) readOrHeld(ctx context.Context, place *memberHarnessConfigPlace, orAway bool, read func(ctx context.Context) (*MemberHarnessConfigRead, error)) (*MemberHarnessConfigRead, error) {
	held := self.args.held
	if held == nil || !storeTellsNoAnswer {
		return read(ctx)
	}
	copied, ok := held.load(ctx, place, self.settings)
	if !ok {
		answer, err := read(ctx)
		if storeDidNotAnswer(err) {
			return nil, fmt.Errorf("%w: %w", ErrHarnessConfigNeverRead, err)
		}
		return answer, err
	}
	if held.silence.lasts(held.clock.Now()) {
		// a step before this one waited already
		return copied, nil
	}
	var answer *MemberHarnessConfigRead
	isAway := false
	isSilent, err := askStoreJudged(ctx, held.clock, held.offlineAfter, func(ctx context.Context) (err error) {
		answer, err = read(ctx)
		return err
	}, func(operation context.Context, answers *storeAnswers, err error) bool {
		isAway = orAway && storeWasAway(operation, answers, err)
		return storeWasSilent(operation, answers, err)
	})
	switch {
	case err == nil:
		held.silence.end()
		return answer, nil
	case isSilent:
		held.silence.begin(held.clock.Now(), held.silenceTimeout)
	case !isAway:
		return nil, err
	}
	// what another read may have learned meanwhile counts
	if copied, ok = held.load(ctx, place, self.settings); ok {
		return copied, nil
	}
	return nil, fmt.Errorf("%w: %w", ErrHarnessConfigNeverRead, err)
}

// Whether this device's copy could stand in for the vault now.
func (self *MemberHarnessConfig) holdsCopy(ctx context.Context) bool {
	place, defaults, err := self.place()
	if err != nil || defaults != nil {
		return false
	}
	_, ok := self.args.held.load(ctx, place, self.settings)
	return ok
}

// Reads the file from the vault where this device keeps no copy that could stand in, so that the next start without a network has one. See
// the file header.
func (self *MemberHarnessConfig) readAhead(ctx context.Context) {
	held := self.args.held
	if held == nil || !storeTellsNoAnswer {
		return
	}
	if held.awaitClients != nil && held.awaitClients(ctx) != nil {
		return
	}
	held.aheadLock.Lock()
	defer held.aheadLock.Unlock()
	err := func() error {
		if self.holdsCopy(ctx) {
			return nil
		}
		if held.awaitReadable != nil {
			if err := held.awaitReadable(ctx); err != nil {
				return err
			}
		}
		_, err := self.Read(ctx)
		return err
	}()
	if held.readAheadEnded != nil {
		held.readAheadEnded(err)
	}
}
