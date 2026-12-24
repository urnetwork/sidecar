//go:build !ios_extension && !js

// A start over taken back (§5.9, owner decision 1175). A person who confirmed a new device by mistake, or found their
// recovery code afterwards, brings the old one back: its record, its keys and its files return as they were. It asks for
// what opens the old device's keys, its recovery code or the pass it had, and opens them before anything moves, so a
// wrong one changes nothing but its count of tries (§5.4).
//
// Only a new device that nobody let in may go for it. While one is in place the network's log is read to its tip first:
// where it names that device admitted the start over stands, and where it can't be read the act waits. On Community a new
// device starts a log of its own and is in it from the first entry, which says nothing until another device is in it too.
// And a log that only the old device held admitted nobody since.
//
// The log of a device that started its own goes with it, and so do its keys: those of its storage, and those it keeps for
// the cloud. So the act is refused while that storage holds anything that a person, an agent or a sender put there since
// (owner decision 1245). A cloud computer that the device made would go on running, and costing money, where no device of
// the person's lists it or can stop it, so the act waits until it has none, and no server in its log either. Then:
//
//	1. sidecar.json drops the new device's record: the network waits for its new device, as before the login.
//	2. Its generation stops, its storage is asked once more, since mail can come in until then, and api removes its
//	   client. Where something came in, or api doesn't answer, 1 is undone and nothing has changed. Else this Sidecar
//	   closes, for its parts, the network's config log above all, are the new device's.
//	3. sidecar.json names the old record again, with the old keychain.wrap under the U in use beside it.
//	4. The old files go to the live place and the receipt goes (finishStartOverReturnWithLock).
//
// A process that stops before 3 leaves the start over as it was, to take back or to log in from. One that stops after it
// leaves a return that the next start finishes by itself. With several start overs the newest whose keys open comes back.
// The ones after it keep their files, for a yes there may have been a mistake too, and those go with the old device's own
// admission.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
)

// What opens an old device's keys: its member's recovery code, or the pass its keychain had. Exactly one is set.
type SidecarKeptDeviceSecret struct {
	RecoveryWords string
	Passphrase    []byte
}

// An old device that a start over of this network keeps here and that its member can bring back.
type SidecarKeptDevice struct {
	OldSidecarId     Id
	RetainedAtMillis int64
	// What opens it: the member's recovery code, and the pass its keychain had. One of the two at least.
	CodeOpens bool
	PassOpens bool
}

// The old devices that a start over of networkId keeps and a code or a pass can open, the newest first.
func (self *SidecarInstance) KeptDevices(networkId Id) []SidecarKeptDevice {
	if _, ok := self.retainedStartOverNetwork(networkId); !ok {
		// nothing is read where nothing was started over
		return nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	document := self.currentDocument()
	if document == nil {
		return nil
	}
	passWraps, err := self.lostPassWrapsWithLock()
	if err != nil {
		return nil
	}
	var kept []SidecarKeptDevice
	for _, retained := range slices.Backward(document.RetainedNetworks) {
		if retained.NetworkId != networkId || retained.Returning {
			continue
		}
		wrap, err := self.readRetainedWrap(retained)
		if err != nil {
			continue
		}
		if records, err := self.backend.List(retained.path() + "/" + keychainRecordsName); err != nil || len(records) == 0 {
			// the roots open nothing that says whose they are
			continue
		}
		device := SidecarKeptDevice{
			OldSidecarId:     retained.OldSidecarId,
			RetainedAtMillis: retained.RetainedAtMillis,
			CodeOpens:        len(wrap.recovery) != 0,
			PassOpens:        slices.ContainsFunc(passWraps, wrap.isUnder),
		}
		if device.CodeOpens || device.PassOpens {
			kept = append(kept, device)
		}
	}
	return kept
}

// Whether a root of this wrap is under a U that unlock holds.
func (self *keychainWrap) isUnder(unlock *unlockWrap) bool {
	return slices.ContainsFunc(self.roots, func(root keychainRoot) bool { return unlock.holds(root.unlockGeneration) })
}

// KeptDevices of this Sidecar's network, for a status and before the act: none once the start over stands.
func (self *Sidecar) KeptDevices() []SidecarKeptDevice {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return nil
	}
	identity, authority := self.currentIdentity(), self.authority()
	if identity != nil && authority != nil && self.startOverStands(authority, identity.SidecarId) {
		return nil
	}
	return self.instance.KeptDevices(*networkId)
}

// Whether authority's log holds sidecarId, the device in place, as part of the network. A device alone in a log that it
// started itself is that on a hosted store, whose log is the network's one, and not on Community, where the log is its
// own.
func (self *Sidecar) startOverStands(authority SidecarAuthority, sidecarId Id) bool {
	return authority.Admission(sidecarId) != nil &&
		(self.StorageMode() == StorageModeHosted || !foundedAlone(authority, sidecarId))
}

// Whether the network's store, and its log with it, was held by a device that a start over of networkId keeps here. Its
// keys are lost, so nobody was admitted since.
func (self *Sidecar) logWentWithKeptDevice(networkId Id) bool {
	mode, holderId, _ := self.storageModeForNetwork(&networkId)
	document := self.instance.currentDocument()
	return mode == StorageModeNetwork && holderId != nil && document != nil && 0 <= document.retainedDeviceIndex(networkId, *holderId)
}

// Whether the storage of record's device, a new one that nobody let in, holds anything that a person, an agent or a sender
// put there since the start over: files, mail, an address, saved logins, sessions, notes. What the device makes by itself
// as it is set up is nothing. An error where that can't be told, never false. It is asked while the device runs, under the
// instance's operation lock, which it doesn't take, and once its generation has stopped. The storage component sets it. nil
// on a leg without one.
var sidecarStartOverStored func(ctx context.Context, sidecar *Sidecar, record SidecarNetworkRecord) (stored bool, err error)

// Whether the new device that a start over put in place has stored anything since, so that taking the start over back would
// lose it: for a page, before it asks for a code or a pass. false while no new device is in place.
// ErrSidecarStartOverUnchecked where it can't be told, and ErrSidecarStartOverNothingKept where nothing was started over.
func (self *Sidecar) StartOverStored(ctx context.Context) (bool, error) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return false, ErrSidecarStartOverNothingKept
	}
	retained, kept := self.instance.retainedStartOverNetwork(*networkId)
	if !kept {
		return false, ErrSidecarStartOverNothingKept
	}
	record, recorded := self.networkRecordOf(*networkId)
	if !recorded || record.SidecarId == retained.OldSidecarId {
		return false, nil
	}
	return self.replacementStored(ctx, record)
}

// StartOverStored of the device of record.
func (self *Sidecar) replacementStored(ctx context.Context, record SidecarNetworkRecord) (bool, error) {
	if sidecarStartOverStored == nil {
		return self.unreadReplacementStored(record)
	}
	stored, err := sidecarStartOverStored(ctx, self, record)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		self.log.Infof("[identity]what a new device stored could not be read: %s", err)
		return false, ErrSidecarStartOverUnchecked
	}
	return stored, nil
}

// StartOverStored where no storage can be asked: a device that is in no log has none. Of any other nobody here can tell.
func (self *Sidecar) unreadReplacementStored(record SidecarNetworkRecord) (bool, error) {
	if authority := self.authority(); authority != nil && authority.Pin() != nil && authority.Admission(record.SidecarId) == nil {
		return false, nil
	}
	return false, ErrSidecarStartOverUnchecked
}

func (self *Sidecar) requireNothingStored(ctx context.Context, record SidecarNetworkRecord) error {
	stored, err := self.replacementStored(ctx, record)
	if err == nil && stored {
		err = ErrSidecarStartOverStored
	}
	return err
}

// Takes back this network's newest start over that secret opens, for the person whose old device it is: signIn is the
// host's own. The host must supply the person's app or terminal confirmation and refuse a caller with a harness ancestor.
// The old device comes back as it was, and the new one is gone. ErrSidecarStartOverAdmitted once the new one was let in,
// ErrSidecarStartOverStored where it has stored anything, ErrSidecarStartOverMachines while it has cloud computers or
// servers.
//
// Once the new device is out, this Sidecar is closed, whatever the answer (Closed): the host opens another one for the
// network, as at a restart.
func (self *Sidecar) TakeBackStartOver(ctx context.Context, secret *SidecarKeptDeviceSecret, signIn SidecarSignIn,
	origin SidecarActOrigin, harnessAncestor bool) (*SidecarStartOverResult, error) {
	if origin != SidecarActConfirmed || harnessAncestor {
		return nil, ErrSidecarActMode
	}
	if self.instance == nil || self.sidecarApi == nil {
		return nil, ErrSidecarClosed
	}
	result, err := self.takeBackStartOver(ctx, secret, signIn)
	// where the new device is still in place the run loop starts it again
	self.wake()
	return result, err
}

// Serializes the act with this Sidecar's enrollments, start over and logout.
func (self *Sidecar) takeBackStartOver(ctx context.Context, secret *SidecarKeptDeviceSecret, signIn SidecarSignIn) (*SidecarStartOverResult, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if err := self.checkStartOverContext(ctx); err != nil {
		return nil, err
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil, ErrSidecarStartOverNothingKept
	}
	replacement, err := self.unadmittedReplacement(ctx, *networkId)
	if err != nil {
		return nil, err
	}
	kept, err := self.instance.openKeptDevice(*networkId, secret, signIn)
	if err != nil {
		return nil, err
	}
	defer kept.opened.close()

	if replacement != nil {
		if err := self.requireTakeBackAllowed(ctx, *replacement, kept.record.SidecarId); err != nil {
			return nil, err
		}
		// as it stands now: the place of its storage can have been written since it was read
		replacement, err = self.instance.dropReplacement(*networkId, replacement.SidecarId, func(record SidecarNetworkRecord) error {
			if err := self.checkStartOverContext(ctx); err != nil {
				return err
			}
			return self.requireNothingStored(ctx, record)
		})
		if err != nil {
			return nil, err
		}
	}
	if err := self.removeReplacementClient(ctx, *networkId, replacement); err != nil {
		if replacement != nil {
			if err := self.instance.restoreReplacement(*replacement); err != nil {
				self.log.Warningf("[identity]the new device's record was not put back")
			}
		}
		return nil, err
	}
	self.Close()
	// the new device's client is gone, so only an instance that closes stops the act here
	if err := self.instance.returnKeptDevice(kept, self.instance.ctx.Err); err != nil {
		return nil, err
	}
	self.log.Infof("[identity]a start over was taken back")
	return &SidecarStartOverResult{NetworkId: *networkId, OldSidecarId: kept.record.SidecarId}, nil
}

// The record of the new device that a start over of networkId put in place, nil while none is. The log is read to its
// tip, and answers whether anybody let the device in (requireTakeBackAllowed).
func (self *Sidecar) unadmittedReplacement(ctx context.Context, networkId Id) (*SidecarNetworkRecord, error) {
	retained, kept := self.instance.retainedStartOverNetwork(networkId)
	if !kept {
		return nil, ErrSidecarStartOverNothingKept
	}
	record, recorded := self.networkRecordOf(networkId)
	if !recorded || record.SidecarId == retained.OldSidecarId {
		// it waits for its login, or stopped before the old record was out
		return nil, nil
	}
	if err := self.instance.stateError(); err != nil {
		return nil, err
	}
	// lost as the old one was: its own start over comes first, and this one is then taken back
	if _, err := self.instance.keychainFor(networkId); errors.Is(err, ErrSidecarKeystoreLost) {
		return nil, err
	}
	if !self.logWentWithKeptDevice(networkId) {
		authority := self.authority()
		if authority == nil || authority.Pin() == nil {
			return nil, ErrSidecarStartOverUnchecked
		}
		if refresher, ok := authority.(SidecarAuthorityRefresher); ok {
			if err := refresher.Refresh(ctx); err != nil {
				self.log.Infof("[identity]the config did not refresh before a start over was taken back: %s", err)
				return nil, ErrSidecarStartOverUnchecked
			}
		}
	}
	if err := self.requireTakeBackAllowed(ctx, record, Id{}); err != nil {
		return nil, err
	}
	return &record, nil
}

// nil if the verified state doesn't name the device of replacement admitted, now or before a revocation, nor oldSidecarId
// revoked, or if there is no log left to name them, and if the new device has stored nothing and has no machine that would
// be left alone. Where nobody can say whether there is any the act stops too. oldSidecarId is zero while it is not known
// yet.
func (self *Sidecar) requireTakeBackAllowed(ctx context.Context, replacement SidecarNetworkRecord, oldSidecarId Id) error {
	networkId, newSidecarId := replacement.NetworkId, replacement.SidecarId
	if self.lifecycleState() == SidecarStateRevoked {
		return ErrSidecarRevoked
	}
	authority := self.authority()
	if authority == nil {
		if !self.logWentWithKeptDevice(networkId) {
			return ErrSidecarStartOverUnchecked
		}
		if err := self.requireNothingStored(ctx, replacement); err != nil {
			return err
		}
		return self.requireNoCloudComputers(networkId)
	}
	if self.startOverStands(authority, newSidecarId) {
		return ErrSidecarStartOverAdmitted
	}
	if old := authority.Admission(oldSidecarId); old != nil && old.Row.GetRevokedAt() != 0 {
		return ErrSidecarStartOverRevoked
	}
	// before the machines, which a person would remove in vain
	if err := self.requireNothingStored(ctx, replacement); err != nil {
		return err
	}
	// the network's own log, which another device started, stays with the machines in it
	if foundedAlone(authority, newSidecarId) {
		reader, ok := authority.(interface {
			hasTaggedDevices() (tagged bool, read bool)
		})
		if !ok {
			return ErrSidecarStartOverUnchecked
		}
		tagged, read := reader.hasTaggedDevices()
		if !read {
			return ErrSidecarStartOverUnchecked
		}
		if tagged {
			return ErrSidecarStartOverMachines
		}
	}
	return self.requireNoCloudComputers(networkId)
}

// Refuses while the device in place keeps the credential of a cloud computer: the app lists what it has one for, and stops
// it with it. A cloud computer that is stopped and not removed counts, for its disk still costs money.
func (self *Sidecar) requireNoCloudComputers(networkId Id) error {
	credentials, err := self.instance.secrets(networkId, sidecarCoreSecretsNamespace).List(cloudCredentialRecordPrefix)
	if err != nil {
		return err
	}
	if len(credentials) != 0 {
		return ErrSidecarStartOverMachines
	}
	return nil
}

// ConfigState.hasTaggedDevices of the log as this authority has read it.
func (self *ConfigAuthority) hasTaggedDevices() (tagged bool, read bool) {
	return self.client.State().hasTaggedDevices()
}

// Whether a server or an agents' cloud computer stands in the log. An ephemeral device without a tag, a browser's page
// for one, is no machine to stop: it ends by itself. read is false while no state was read, which says nothing of either.
func (self *ConfigState) hasTaggedDevices() (tagged bool, read bool) {
	if self == nil {
		return false, false
	}
	for _, row := range self.sidecars {
		if len(row.GetTagIds()) != 0 && configAdmissionStands(row, self.TimeMs()) {
			return true, true
		}
	}
	return false, true
}

// Stops what runs of a new device whose record is out, and removes the client that its files here name, one an
// interrupted login left included. nil too where there is none, and where api answers that it holds none. replacement is
// the record that was out, nil for none: what came in for it until it stopped refuses the act here, before its client goes.
func (self *Sidecar) removeReplacementClient(ctx context.Context, networkId Id, replacement *SidecarNetworkRecord) error {
	self.wake()
	self.closeRecordPinSession()
	if err := self.awaitGenerationStopped(ctx); err != nil {
		return err
	}
	if replacement != nil {
		if err := self.requireNothingStored(ctx, *replacement); err != nil {
			return err
		}
	}
	self.leaveForStartOver()
	byJwt, err := loadSidecarByJwt(self.instance.secrets(networkId, sidecarCoreSecretsNamespace))
	if errors.Is(err, ErrSidecarStoreLocked) {
		return err
	}
	_, clientId, ok := sidecarJwtClient(byJwt)
	if err != nil || !ok {
		// nothing here names a client
		return nil
	}
	testHookBarrier("identity.take_back.remove.before", networkId.String())
	err = self.sidecarApi.withByJwt(byJwt).RemoveClient(ctx, clientId)
	testHookBarrier("identity.take_back.remove.after", networkId.String())
	apiErr := &SidecarApiError{}
	if errors.As(err, &apiErr) && apiErr.Status < 500 && apiErr.Status != 429 {
		// the client's own token is refused, so there is nothing of it left to remove
		self.log.Infof("[identity]the new device's client was gone: %s", err)
		return nil
	}
	return err
}

// An old device that a secret opened, with what its return writes.
type sidecarOpenedDevice struct {
	record SidecarNetworkRecord
	wrap   *keychainWrap
	// over the retained tree, for its roots alone
	opened *keychain
}

// Opens the newest old device kept for networkId that secret opens and whose person signIn is. It moves and writes
// nothing but the count of tries. Another person's folder answers as a wrong code or pass does.
func (self *SidecarInstance) openKeptDevice(networkId Id, secret *SidecarKeptDeviceSecret, signIn SidecarSignIn) (*sidecarOpenedDevice, error) {
	if secret == nil || (secret.RecoveryWords == "") == (len(secret.Passphrase) == 0) {
		return nil, errors.New("taking a start over back needs a recovery code or a pass")
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if err := self.stateError(); err != nil && !errors.Is(err, ErrSidecarKeystoreLost) {
		return nil, err
	}
	var devices []sidecarRetainedNetwork
	otherMember := false
	for _, retained := range slices.Backward(self.currentDocument().RetainedNetworks) {
		if retained.NetworkId != networkId || retained.Returning {
			continue
		}
		if signIn.MemberId == (Id{}) || retained.MemberId != (Id{}) && retained.MemberId != signIn.MemberId {
			otherMember = true
			continue
		}
		devices = append(devices, retained)
	}
	if len(devices) == 0 {
		if otherMember {
			return nil, ErrSidecarOtherMember
		}
		return nil, ErrSidecarStartOverNothingKept
	}
	if secret.RecoveryWords != "" {
		return self.openKeptDeviceByCodeWithLock(devices, secret.RecoveryWords, signIn)
	}
	return self.openKeptDeviceByPassWithLock(devices, secret.Passphrase, signIn)
}

// openKeptDevice with the member's recovery code, which opens the roots in a wrap's recovery copy.
func (self *SidecarInstance) openKeptDeviceByCodeWithLock(devices []sidecarRetainedNetwork, words string, signIn SidecarSignIn) (*sidecarOpenedDevice, error) {
	code, err := ParseRecoveryCode(words)
	if err != nil {
		return nil, err
	}
	defer code.Erase()
	return self.openFirstKeptWithLock(devices, signIn, ErrRecoveryCopyAbsent, ErrRecoveryCopyKey,
		func(wrap *keychainWrap) bool { return len(wrap.recovery) != 0 },
		func(reader *SidecarInstance, wrap *keychainWrap) (*keychain, error) {
			return reader.recoveryKeychain(wrap, code)
		})
}

// openKeptDevice with the pass that the lost U of its wrap had.
func (self *SidecarInstance) openKeptDeviceByPassWithLock(devices []sidecarRetainedNetwork, passphrase []byte, signIn SidecarSignIn) (*sidecarOpenedDevice, error) {
	passWraps, err := self.lostPassWrapsWithLock()
	if err != nil {
		return nil, err
	}
	generationUnlockKeys := map[uint64][]byte{}
	defer func() { clearUnlockKeys(generationUnlockKeys) }()
	tried := map[uint64]bool{}
	return self.openFirstKeptWithLock(devices, signIn, ErrSidecarStartOverNoPass, ErrSidecarPassRefused,
		func(wrap *keychainWrap) bool { return slices.ContainsFunc(passWraps, wrap.isUnder) },
		func(reader *SidecarInstance, wrap *keychainWrap) (*keychain, error) {
			for _, unlock := range passWraps {
				if tried[unlock.generation] || !wrap.isUnder(unlock) {
					continue
				}
				tried[unlock.generation] = true
				unlockKey, err := unlock.pass.open(passphrase, unlock.generation)
				if err != nil {
					continue
				}
				keys, err := unlock.openKeys(unlockKey)
				if err != nil {
					return nil, err
				}
				for generation, key := range keys {
					clear(generationUnlockKeys[generation])
					generationUnlockKeys[generation] = key
				}
			}
			roots, err := reader.openRootsUnder(wrap, func(generation uint64) ([]byte, error) {
				if key, ok := generationUnlockKeys[generation]; ok {
					return bytes.Clone(key), nil
				}
				return nil, ErrSidecarPassRefused
			})
			if err != nil {
				return nil, err
			}
			return newKeychain(reader, wrap.networkId, roots, wrap.roots[0].generation), nil
		})
}

// The first of devices that open opens and that is signIn's person's. canOpen says whether the secret's kind opens a wrap
// at all: absent where it opens none, which is no try. refused is a wrong secret's answer.
func (self *SidecarInstance) openFirstKeptWithLock(devices []sidecarRetainedNetwork, signIn SidecarSignIn, absent error, refused error,
	canOpen func(wrap *keychainWrap) bool, open func(reader *SidecarInstance, wrap *keychainWrap) (*keychain, error)) (*sidecarOpenedDevice, error) {
	wraps := map[Id]*keychainWrap{}
	for _, retained := range devices {
		if wrap, err := self.readRetainedWrap(retained); err == nil && canOpen(wrap) {
			wraps[retained.OldSidecarId] = wrap
		} else if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			self.log.Warningf("[identity]an old device's keychain.wrap does not read")
		}
	}
	if len(wraps) == 0 {
		return nil, absent
	}
	// on the disk before it is tried, as every try of a code or a pass
	if err := self.countPassAttemptWithLock(); err != nil {
		return nil, err
	}
	var failed error
	for _, retained := range devices {
		wrap := wraps[retained.OldSidecarId]
		if wrap == nil {
			continue
		}
		device, err := func() (*sidecarOpenedDevice, error) {
			opened, err := open(self.retainedReader(retained), wrap)
			if err != nil {
				return nil, err
			}
			device, err := keptDevice(opened, wrap, retained)
			if err == nil && !device.isPersonOf(retained, signIn) {
				err = refused
			}
			if err != nil {
				opened.close()
				return nil, err
			}
			return device, nil
		}()
		switch {
		case err == nil:
			if err := self.clearPassAttemptsWithLock(); err != nil {
				device.opened.close()
				return nil, err
			}
			return device, nil
		case errors.Is(err, refused):
			// a later one may be under another code or pass
		case failed == nil:
			failed = err
		}
	}
	if failed != nil {
		return nil, failed
	}
	return nil, refused
}

// The device that opened holds, once its signed identity is the one the start over moved aside.
func keptDevice(opened *keychain, wrap *keychainWrap, retained sidecarRetainedNetwork) (*sidecarOpenedDevice, error) {
	record := retained.Record
	if record == (SidecarNetworkRecord{}) {
		// a receipt from before receipts kept the record
		if err := opened.loadRecords(); err != nil {
			if errors.Is(err, ErrSidecarStoreAbsent) {
				return nil, ErrSidecarKeystoreLost
			}
			return nil, err
		}
		encoded, err := opened.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
		if err != nil {
			return nil, err
		}
		defer clear(encoded)
		identity, err := decodeSidecarIdentityRecord(encoded)
		if err != nil {
			return nil, err
		}
		defer identity.keys.erase()
		record = SidecarNetworkRecord{
			NetworkId:         retained.NetworkId,
			ClientId:          identity.identity.ClientId,
			SidecarId:         retained.OldSidecarId,
			ConnectInstanceId: NewId(),
			Generation:        identity.identity.Generation,
			MemberId:          retained.MemberId,
		}
	}
	if record.ReplaceRequired {
		return nil, ErrSidecarRestored
	}
	if err := verifyRecoveredIdentity(opened, record); err != nil {
		return nil, err
	}
	return &sidecarOpenedDevice{record: record, wrap: wrap, opened: opened}, nil
}

// Whether the device is signIn's person's, as its own sealed token says, or where that names nobody the receipt, whose
// person proved it when they started over.
func (self *sidecarOpenedDevice) isPersonOf(retained sidecarRetainedNetwork, signIn SidecarSignIn) bool {
	memberId, ok := self.opened.boundMemberId()
	if !ok {
		memberId = retained.MemberId
	}
	return memberId != (Id{}) && (sidecarIdentityOwner{memberId: memberId}).isPersonOf(SidecarSignIn{MemberId: signIn.MemberId})
}

// Each kept unlock.wrap that has a pass, the newest first.
func (self *SidecarInstance) lostPassWrapsWithLock() ([]*unlockWrap, error) {
	kept, err := self.lostUnlockWrapsWithLock()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(kept, func(wrap *unlockWrap) bool { return wrap.pass == nil }), nil
}

// Takes out the record of a new device that nobody let in, which leaves its network waiting for its new device, and answers
// that record. check is asked of it until the write commits.
func (self *SidecarInstance) dropReplacement(networkId Id, sidecarId Id, check func(record SidecarNetworkRecord) error) (*SidecarNetworkRecord, error) {
	var dropped *SidecarNetworkRecord
	err := self.withNetworkRecordChange(networkId, func() error {
		if err := self.stateError(); err != nil {
			return err
		}
		next := self.currentDocument().clone()
		i := next.retainedNetworkIndex(networkId)
		j := slices.IndexFunc(next.NetworkRecords, func(record SidecarNetworkRecord) bool {
			return record.NetworkId == networkId && record.SidecarId == sidecarId
		})
		if i < 0 || j < 0 {
			return ErrSidecarStartOverNothingKept
		}
		record := next.NetworkRecords[j]
		next.NetworkRecords = slices.Delete(next.NetworkRecords, j, j+1)
		next.RetainedNetworks[i].ReplacementCommitted = false
		if err := self.writeStartOverDocumentWithLock(next, func() error { return check(record) }); err != nil {
			return err
		}
		dropped = &record
		return nil
	})
	return dropped, err
}

// Undoes dropReplacement while the new device's files are still in place.
func (self *SidecarInstance) restoreReplacement(record SidecarNetworkRecord) error {
	return self.withNetworkRecordChange(record.NetworkId, func() error {
		if !self.startOverPending(record.NetworkId) {
			return ErrSidecarStartOverNothingKept
		}
		return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.NetworkRecords = append(document.NetworkRecords, record)
			document.RetainedNetworks[document.retainedNetworkIndex(record.NetworkId)].ReplacementCommitted = true
			return nil
		})
	})
}

// Steps 3 and 4 of the header. Once sidecar.json names the old device again the act is done, and what is left of it is
// finished here, or where that fails, by whatever reads the network next.
func (self *SidecarInstance) returnKeptDevice(kept *sidecarOpenedDevice, check func() error) error {
	networkId := kept.record.NetworkId
	return self.withNetworkRecordChange(networkId, func() error {
		if err := self.openForReturnWithLock(); err != nil {
			return err
		}
		next := self.currentDocument().clone()
		i := next.retainedDeviceIndex(networkId, kept.record.SidecarId)
		if i < 0 || slices.ContainsFunc(next.NetworkRecords, func(record SidecarNetworkRecord) bool {
			return record.NetworkId == networkId && record.SidecarId != kept.record.SidecarId
		}) {
			return ErrSidecarStartOverNothingKept
		}
		wrap, err := self.rewrappedWithLock(kept.wrap, kept.opened.generationRoots)
		if err != nil {
			return err
		}
		for j := range next.RetainedNetworks {
			// a later start over's network has a device in place again: this one
			if retained := &next.RetainedNetworks[j]; retained.NetworkId == networkId && j != i {
				retained.ReplacementCommitted = true
			}
		}
		returning := &next.RetainedNetworks[i]
		returning.ReplacementCommitted, returning.Returning, returning.Wrap = false, true, wrap.encode()
		returning.Record = kept.record
		next.NetworkRecords = append(slices.DeleteFunc(next.NetworkRecords, func(record SidecarNetworkRecord) bool {
			return record.NetworkId == networkId
		}), kept.record)
		if err := self.writeStartOverDocumentWithLock(next, check); err != nil {
			return err
		}
		if err := self.finishStartOverReturnWithLock(networkId); err != nil {
			self.log.Warningf("[identity]a start over that was taken back is not finished")
		}
		return nil
	})
}

// Opens the instance for a return, giving up a U that was lost since the start over: the keys of the old device open
// without it. The pass or the store item it needs otherwise is the person's to give first.
func (self *SidecarInstance) openForReturnWithLock() error {
	err := self.stateError()
	if !errors.Is(err, ErrSidecarKeystoreLost) {
		return err
	}
	unlock, err := self.readUnlockWrap()
	if err != nil {
		return self.settle(SidecarInstanceFailed, err)
	}
	err = self.requireUnlockKeyLostWithLock(unlock)
	if errors.Is(err, errNothingLost) {
		return nil
	}
	if err != nil {
		return err
	}
	return self.giveUpUnlockKeyWithLock(unlock)
}

// An instance that reads one kept tree where a keychain looks for the network's live one, and writes nothing. It shares
// this one's settings and no key.
func (self *SidecarInstance) retainedReader(retained sidecarRetainedNetwork) *SidecarInstance {
	return &SidecarInstance{
		ctx:    self.ctx,
		cancel: func() {},
		backend: &sidecarRetainedReadBackend{
			sidecarReadBackend: sidecarReadBackend{SidecarStoreBackend: self.backend},
			livePrefix:         networkDirectoryPath(retained.NetworkId) + "/",
			retainedPrefix:     retained.path() + "/",
		},
		onlyReads:          true,
		settings:           self.settings,
		log:                self.log,
		now:                self.now,
		after:              self.after,
		random:             self.random,
		state:              NewMonitorValue(SidecarInstanceLocked),
		busyChecks:         NewCallbackList[func() bool](),
		networkIdKeychains: map[Id]*keychain{},
		durableWrapPaths:   map[string]bool{},
		documentFolds:      map[storeDocumentFold]func() error{},
	}
}

// Reads a kept tree by the paths of the live one, which its files are sealed to. Every write is refused.
type sidecarRetainedReadBackend struct {
	sidecarReadBackend
	livePrefix     string
	retainedPrefix string
}

// Where the kept tree has the file that path names in the live one. Nothing else is there.
func (self *sidecarRetainedReadBackend) Open(path string) (io.ReadCloser, error) {
	relative, ok := strings.CutPrefix(path, self.livePrefix)
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return self.SidecarStoreBackend.Open(self.retainedPrefix + relative)
}

// The kept tree's files under the live names.
func (self *sidecarRetainedReadBackend) List(prefix string) ([]SidecarStoreEntry, error) {
	relative, ok := strings.CutPrefix(prefix, self.livePrefix)
	if !ok {
		return nil, nil
	}
	entries, err := self.SidecarStoreBackend.List(self.retainedPrefix + relative)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Name = self.livePrefix + strings.TrimPrefix(entries[i].Name, self.retainedPrefix)
	}
	return entries, nil
}
