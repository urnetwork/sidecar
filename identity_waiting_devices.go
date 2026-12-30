//go:build !sidecar_http && !ios_extension

// A member's new device waits for one of their others to let it in (DESIGN §5.6; START-2). Api names the devices bound
// under the member in its core answer, and this device checks each against the log it follows: one that log does not
// admit opens an admission item, which `ur approve` and an app's approvals list show with its safety number, once,
// whatever the person then decides, and once more where the approval they signed never landed
// (askAgainAfter). A device paired for reach alone waits too once the log names it to take the network's store over
// (storage_give_island.go): it can do so only as a device of the network, and the one that named it may be a phone, which
// has no `ur approve`. Api's list is only where to look. The key an approval admits is the one the number
// covers, read and verified as `ur approve device` reads it (identity_approve_device.go), so a device api makes up is
// one whose number no screen of the person's shows.
//
// Another member's device is asked about only by a device that may admit it alone and only while the network's
// self_admit is off: with it on, each member lets in their own. A new member's first device, which has no other to let
// it in, goes in by its invite's proof alone (identity_member_invite.go): api's word that one came sends the device that
// made the invite to read the joins, so its person is told without asking for the list.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Follows the member's devices as api names them, and the authority log, for the devices that wait.
func init() {
	registerSidecarCoreListener(func(self *Sidecar, core *SidecarSyncCore) {
		self.waitingDevices.set(core.MemberDevices)
		self.openWaitingDevices()
	})
	// the log may come to stand, or this device to be consented, after api named the device
	registerSidecarEntryListener(func(self *Sidecar, entry *SidecarAuthorityEntry) {
		self.openWaitingDevices()
	})
}

// Opens the items off the caller's goroutine, one pass at a time; a call during a pass has it run once more.
func (self *Sidecar) openWaitingDevices() {
	if !self.waitingDevices.start() {
		return
	}
	ctx := self.ctx
	go func() {
		for {
			if err := self.openWaitingDevicesPass(ctx); err != nil && self.log.V(1).Enabled() {
				self.log.Infof("[identity]a waiting device was not read, and is again at the next sync: %s", err)
			}
			if !self.waitingDevices.again() {
				return
			}
		}
	}()
}

// How many devices of one of api's answers are looked at (SidecarSettings.WaitingDeviceCount).
func (self *SidecarSettings) waitingDeviceCount() int {
	if self.WaitingDeviceCount <= 0 {
		return DefaultSidecarSettings().WaitingDeviceCount
	}
	return self.WaitingDeviceCount
}

// Looks at each device api named, and opens an item for one the log does not admit and this device may.
func (self *Sidecar) openWaitingDevicesPass(ctx context.Context) error {
	if err := self.closeAdmittedItems(); err != nil {
		return err
	}
	devices := self.waitingDevices.get()
	if most := self.settings.waitingDeviceCount(); most < len(devices) {
		devices = devices[:most]
	}
	identity, authority := self.currentIdentity(), self.authority()
	if len(devices) == 0 || identity == nil || authority == nil || authority.Pin() == nil || self.StorageMode() == StorageModeIsland {
		return nil
	}
	own, ok := self.approvalCapableAdmission(authority)
	if !ok {
		return nil
	}
	var errs []error
	if err := self.openInvitedDevices(ctx, devices); err != nil {
		errs = append(errs, err)
	}
	for _, device := range devices {
		// an invited person's first device is asked about by its join's proof (openInvitedDevices). A later device of the
		// person's own may name the invite too, having signed in by the same link, and only they can let it in
		if device.InviteId != nil && device.MemberId != own.MemberId {
			continue
		}
		if device.SidecarId == identity.SidecarId || authority.Admission(device.SidecarId) != nil && !self.takesStorePaired(authority, device.SidecarId) {
			continue
		}
		if device.MemberId != own.MemberId && sidecarSelfAdmits(authority) || self.admissionRefusal(authority,
			&sidecarApprovalRecord{Kind: SidecarApprovalAdmission, SidecarId: &device.SidecarId, MemberId: &device.MemberId}) != nil {
			continue
		}
		held, err := self.holdsAdmissionItem(device.SidecarId)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if held {
			continue
		}
		request, _, err := self.memberDeviceAdmissionRequest(ctx, device.SidecarId, device.MemberId)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		itemId, err := self.OpenAdmission(request)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		self.tellOfAdmission(itemId, device.SidecarId)
	}
	return errors.Join(errs...)
}

// Reads the joins of the invites this device made where api names a device that came by one of them and that this device
// has not asked about, and tells its person of each new item. The invite api names is a hint: only a join that verifies
// becomes an item (TakeMemberJoins).
func (self *Sidecar) openInvitedDevices(ctx context.Context, devices []SidecarSyncCoreDevice) error {
	came := false
	for _, device := range devices {
		if device.InviteId == nil {
			continue
		}
		held, err := self.holdsAdmissionItem(device.SidecarId)
		if err != nil {
			return err
		}
		if held {
			continue
		}
		invite, err := self.memberInvite(*device.InviteId)
		if errors.Is(err, ErrSidecarMemberInviteUnknown) {
			// another device's invite
			continue
		}
		if err != nil {
			return err
		}
		invite.erase()
		came = true
	}
	if !came {
		return nil
	}
	record, err := self.readAlarmRecord()
	if err != nil {
		return err
	}
	asked := map[Id]bool{}
	for _, item := range record.Items {
		if item.Join != nil && item.SidecarId != nil {
			asked[*item.SidecarId] = true
		}
	}
	results, err := self.ReadMemberJoins(ctx)
	if err != nil {
		return err
	}
	for _, result := range results {
		if result.ApprovalId == nil || asked[result.SidecarId] {
			continue
		}
		sidecarId := result.SidecarId
		self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: &sidecarId, ApprovalId: result.ApprovalId})
	}
	return nil
}

// Tells the apps that the item of sidecarId waits for the person, unless they answered it already: a pass looks for an
// item before it asks api about the device, and the person may name the device and decide meanwhile. A record that can't
// be read says of no answer.
func (self *Sidecar) tellOfAdmission(itemId Id, sidecarId Id) {
	record, err := self.readAlarmRecord()
	if err == nil && slices.ContainsFunc(record.Items, func(item *sidecarApprovalRecord) bool { return item.ItemId == itemId && item.Decided }) {
		return
	}
	self.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: &sidecarId, ApprovalId: &itemId})
}

// Whether sidecarId, paired with this device for reach alone, is the one the log names to take the network's store over.
func (self *Sidecar) takesStorePaired(authority SidecarAuthority, sidecarId Id) bool {
	admission := authority.Admission(sidecarId)
	if admission == nil || admission.Row == nil || !configRowPaired(admission.Row) || self.StorageMode() != StorageModeNetwork {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	indexer, named := state.StoreIndexer()
	return named && indexer.SidecarId == sidecarId
}

// Whether an admission of sidecarId was asked about here before, decided or not.
func (self *Sidecar) holdsAdmissionItem(sidecarId Id) (bool, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return false, err
	}
	for _, item := range record.Items {
		if item.Kind == SidecarApprovalAdmission && item.SidecarId != nil && *item.SidecarId == sidecarId {
			return true, nil
		}
	}
	return false, nil
}

// Closes the open admission items of the devices the log now admits, whichever of the member's devices signed for them.
// A paired device's reach-only row is no such admission, and a browser's item is its own flow's to close.
func (self *Sidecar) closeAdmittedItems() error {
	authority := self.authority()
	if authority == nil || self.currentIdentity() == nil {
		return nil
	}
	// the verified state is read outside the record's lock, as an entry's alarms read it (applyAlarmEntry)
	open, err := self.openAdmissionSidecars()
	if err != nil {
		return err
	}
	admitted := map[Id]bool{}
	for _, sidecarId := range open {
		if admission := authority.Admission(sidecarId); admission != nil && admission.Row != nil && !configRowPaired(admission.Row) {
			admitted[sidecarId] = true
		}
	}
	if len(admitted) == 0 {
		return nil
	}
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return err
	}
	for _, item := range record.Items {
		if item.waitsForAdmission() && admitted[*item.SidecarId] {
			item.Decided = true
			item.Decision = "closed"
		}
	}
	return self.persistAlarmRecord(record)
}

// The sidecars with an open admission item, a browser's left out.
func (self *Sidecar) openAdmissionSidecars() ([]Id, error) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return nil, err
	}
	var sidecarIds []Id
	for _, item := range record.Items {
		if item.waitsForAdmission() {
			sidecarIds = append(sidecarIds, *item.SidecarId)
		}
	}
	return sidecarIds, nil
}

// Whether the item is an open admission of a device, not of a browser.
func (self *sidecarApprovalRecord) waitsForAdmission() bool {
	return self.Kind == SidecarApprovalAdmission && !self.Decided && self.Browser == nil && self.SidecarId != nil
}

// Opens an answered admission item again for a person who has since named the device and compared its number
// (ConfirmDeviceAdmission), which the log does not admit: what was answered in the list is no bar to what they then ask
// for by its id. ErrSidecarActPending, the item left as it is, while an approval this device signed still goes to the
// log by itself, since another one would only be refused beside it.
func (self *Sidecar) reopenAnsweredAdmission(itemId Id, sidecarId Id) error {
	pendings, err := self.pendingStatements()
	if err != nil {
		return err
	}
	for _, pending := range pendings {
		if answer := pending.answer(); answer != nil && answer.admits(sidecarId) {
			return fmt.Errorf("%w: this device's approval of it is signed and goes again by itself", ErrSidecarActPending)
		}
	}
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return err
	}
	for _, item := range record.Items {
		if item.ItemId == itemId && item.Kind == SidecarApprovalAdmission && item.Decided {
			item.Decided = false
			item.Decision = ""
			return self.persistAlarmRecord(record)
		}
	}
	return nil
}
