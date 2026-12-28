//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What the person says yes to before the wizard acts in their own cloud from a browser (decision 1474). An app and ur
// have them confirm an act before they call. ur.io's page can't vouch for a press, since a script in it can press too, so
// the core asks by itself, in the key origin's own sheet, with lines made from the very values that it then acts on:
//
//	passkey  making, starting, resizing and deleting: what starts to cost money or loses data
//	press    stopping, taking a machine off the list that nothing is deleted of, and going on with a making that was cut off
//	made     a making's record is written only after the yes, so a record is that yes for what goes on from it, unchanged. The
//	         run that it was given for asks no more until it fails
//	where    the page around a cloud's sign-in sees its state, so a script there could have another account's answer sent back.
//	         The lines name the account and the project, the making goes there and nowhere else (checkConfirmed), and Amazon's
//	         account, which only its console's answer names, is asked for with the passkey before the machine is taken in
//	removed  "I deleted it in the cloud's console" deletes the machine where the cloud still lets this browser in. So the
//	         cloud is asked first, and a press is enough only where it lets it in no more
//
// Nobody is asked before the act could be done: a refusal of the wizard's comes first. No line holds a credential.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
)

// The hours of a month in a price's line: the clouds' own basis for a monthly price, as in the apps.
const (
	cloudPriceMonthHours = 730
	cloudCentNanoUsd     = 10_000_000
)

// The ids of the lines (harness_save_facts.go).
const (
	HarnessSaveFactCloud        = "cloud"
	HarnessSaveFactCloudAccount = "cloud_account"
	// Whose sign-in it is made under: the address of their account at the cloud.
	HarnessSaveFactCloudPerson = "cloud_person"
	HarnessSaveFactCloudKind   = "cloud_kind"
	HarnessSaveFactCloudRegion = "cloud_region"
	HarnessSaveFactCloudSize   = "cloud_size"
	HarnessSaveFactCloudDisk   = "cloud_disk"
	// The cloud's own list price of a month without a pause, before traffic.
	HarnessSaveFactCloudMonth = "cloud_month"
	// What nobody can bring back.
	HarnessSaveFactCloudLoses = "cloud_loses"
)

// The words of the lines.
const (
	HarnessSaveWordCloudMade    = "cloud_made"
	HarnessSaveWordCloudGoesOn  = "cloud_goes_on"
	HarnessSaveWordCloudStarted = "cloud_started"
	HarnessSaveWordCloudStopped = "cloud_stopped"
	HarnessSaveWordCloudResized = "cloud_resized"
	HarnessSaveWordCloudDeleted = "cloud_deleted"
	HarnessSaveWordCloudDropped = "cloud_dropped"
	// Its disk, or its disk with the network's storage on it.
	HarnessSaveWordCloudDisk  = "cloud_disk_lost"
	HarnessSaveWordCloudStore = "cloud_store_lost"
	// The cloud gave no price.
	HarnessSaveWordCloudNoPrice = "cloud_price_unknown"
	// A kind, before its name: cloud_kind_indexer.
	harnessSaveWordCloudKind = "cloud_kind_"
)

// What each act is called in a line's text.
var cloudActTexts = map[string]string{
	HarnessSaveWordCloudMade:    "makes a machine in your own cloud, which bills you for it",
	HarnessSaveWordCloudGoesOn:  "goes on making a machine in your own cloud",
	HarnessSaveWordCloudStarted: "starts a machine in your own cloud, which bills you while it runs",
	HarnessSaveWordCloudStopped: "stops a machine in your own cloud",
	HarnessSaveWordCloudResized: "changes the size of a machine in your own cloud, which bills you for it",
	HarnessSaveWordCloudDeleted: "deletes a machine in your own cloud",
	HarnessSaveWordCloudDropped: "takes a machine off your list and deletes nothing in the cloud",
}

// One act of the person's in their own cloud, from what the wizard is about to do.
type cloudAct struct {
	word string
	// the machine as it is afterwards
	record *CloudStackRecord
	// the machine as it is before, where the act changes its size
	was *CloudStackRecord
	// whose sign-in it is made under, "" where no sign-in of theirs says it
	person string
	price  *CloudPrice
	// whether the lines say what a month costs
	isPriced bool
	// what a delete loses, a word's id
	loses string
	// whether the person's press in the key origin's sheet is enough
	isPress bool
}

// What the passkey is over, beside the lines: each value that the wizard acts on.
type cloudActContent struct {
	Act         string `json:"act"`
	StackId     Id     `json:"stack_id"`
	Cloud       string `json:"cloud"`
	Account     string `json:"account,omitempty"`
	Person      string `json:"person,omitempty"`
	Region      string `json:"region"`
	Kind        string `json:"kind"`
	MachineType string `json:"machine_type,omitempty"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
	Store       bool   `json:"store,omitempty"`
	Loses       string `json:"loses,omitempty"`
}

// Where the machine is, as its cloud or its making's plan names it, nil where nobody knows yet.
func (self *cloudAct) place() *CloudStackResources {
	return cmp.Or(self.record.Resources, self.record.Planned)
}

// Who, what, where and how much. names are the network's devices.
func (self *cloudAct) facts(names map[Id]string) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(self.word, cloudActTexts[self.word]).name(HarnessSaveFactCloud, cloudPersonName(self.record.Cloud))
		if self.person != "" {
			facts.name(HarnessSaveFactCloudPerson, self.person)
		}
		if place := self.place(); place != nil && place.Account != "" {
			facts.name(HarnessSaveFactCloudAccount, place.Account)
		}
		switch kind := self.record.Kind; kind {
		case CloudKindIndexer, CloudKindIndexerEnclave, CloudKindAgentsEnclave:
			facts.word(HarnessSaveFactCloudKind, HarnessSaveFactCloudKind, harnessSaveWordCloudKind+kind, kind)
		default:
			// a removed device's words for it
			facts.name(HarnessSaveFactCloudKind, kind)
		}
		facts.name(HarnessSaveFactCloudRegion, self.record.Region)
		if self.record.SidecarId != nil {
			facts.devices(ApprovalLineDevice, names, *self.record.SidecarId)
		}
		size := func(record *CloudStackRecord) {
			if record.MachineType != "" {
				facts.name(HarnessSaveFactCloudSize, record.MachineType)
			}
			if 0 < record.DataDiskGiB {
				facts.add(HarnessSaveFactCloudDisk, HarnessSaveFactCloudDisk, cloudDiskValue(record))
			}
		}
		size(self.record)
		if self.isPriced {
			if self.price == nil {
				facts.word(HarnessSaveFactCloudMonth, HarnessSaveFactCloudMonth, HarnessSaveWordCloudNoPrice, "the cloud gave no price")
			} else {
				month := self.price.hourNanoUsd() * cloudPriceMonthHours
				// up to the next cent
				facts.usd(HarnessSaveFactCloudMonth, HarnessSaveFactCloudMonth, (month+cloudCentNanoUsd-1)/cloudCentNanoUsd*cloudCentNanoUsd)
			}
		}
		if self.was != nil {
			facts.name(ApprovalLineWas, self.was.MachineType)
			facts.add(ApprovalLineWas, ApprovalLineWas, cloudDiskValue(self.was))
		}
		switch self.loses {
		case HarnessSaveWordCloudDisk:
			facts.word(HarnessSaveFactCloudLoses, HarnessSaveFactCloudLoses, self.loses, "its disk and everything on it")
		case HarnessSaveWordCloudStore:
			facts.word(HarnessSaveFactCloudLoses, HarnessSaveFactCloudLoses, self.loses, "its disk, with your network's storage on it")
		}
	})
}

// A disk's size in the cloud's own unit, as a count of them.
func cloudDiskValue(record *CloudStackRecord) *ApprovalNoteValue {
	return &ApprovalNoteValue{Id: HarnessSaveFactCloudDisk, Kind: ApprovalValueCount, Number: record.DataDiskGiB}
}

// The act as the gate of a save takes it.
func (self *cloudAct) saving(names map[Id]string) (*harnessSaving, error) {
	content := &cloudActContent{Act: self.word, StackId: self.record.StackId, Cloud: self.record.Cloud, Region: self.record.Region,
		Kind: self.record.Kind, MachineType: self.record.MachineType, DataDiskGiB: self.record.DataDiskGiB, Store: self.record.Store, Person: self.person, Loses: self.loses}
	if place := self.place(); place != nil {
		content.Account = place.Account
	}
	encoded, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	return &harnessSaving{save: HarnessSaveOwnCloud, content: encoded, facts: self.facts(names)}, nil
}

// See cloudWizardNetwork.
func (self *Sidecar) cloudConfirms() bool {
	return harnessSavesInBrowser || self.savePresence.Load() != nil
}

// See cloudWizardNetwork.
func (self *Sidecar) cloudConfirm(ctx context.Context, act *cloudAct) error {
	if !self.cloudConfirms() {
		return nil
	}
	saving, err := act.saving(self.deviceNames())
	if err != nil {
		return err
	}
	gate, err := self.openHarnessSave(saving)
	if err != nil {
		return err
	}
	if act.isPress {
		return gate.press(ctx)
	}
	return gate.confirm(ctx, Id{})
}

// Asks the person for act, nil once they said yes or where an app has asked them.
func (self *CloudWizard) confirm(ctx context.Context, act *cloudAct) error {
	err := self.network.cloudConfirm(ctx, act)
	if err != nil {
		return err
	}
	// an answer can overtake the cancel of a caller who left
	return ctx.Err()
}

// Where the person said yes to a making: the project or account, and whose sign-in it is, as the sheet named them. Both are
// empty where nobody knows them yet, as before Amazon's console was answered.
type cloudConfirmed struct {
	account string
	person  string
}

// Where a making of record goes as this device is signed in now.
func (self *CloudWizard) placeOf(ctx context.Context, adapter CloudAdapter, record *CloudStackRecord) (cloudConfirmed, *CloudStackResources, error) {
	plan := &CloudPlan{Cloud: record.Cloud, Kind: record.Kind, Shape: record.Shape, Region: record.Region, MachineType: record.MachineType, DataDiskGiB: record.DataDiskGiB}
	planned, err := adapter.PlanStack(ctx, &CloudCreateArgs{StackId: record.StackId, Plan: plan})
	if err != nil {
		return cloudConfirmed{}, nil, err
	}
	if planned.Account == "" {
		// what the console answered, once it did
		credential, err := self.args.Credentials.Get(record.StackId)
		if err != nil {
			return cloudConfirmed{}, nil, err
		}
		if credential != nil && credential.Cloud == record.Cloud {
			copied := *planned
			copied.Account = credential.Account
			planned = &copied
		}
	}
	place := cloudConfirmed{account: planned.Account}
	if namer, ok := adapter.(CloudPersonNamer); ok {
		if place.person, err = namer.SignedInAs(ctx, record.StackId); err != nil {
			return cloudConfirmed{}, nil, err
		}
	}
	return place, planned, nil
}

// Asks before a new stack's record, which is written next, so that one stands only for a making that the person said yes
// to, and answers where.
func (self *CloudWizard) confirmMaking(ctx context.Context, adapter CloudAdapter, record *CloudStackRecord, plan *CloudPlan) (cloudConfirmed, error) {
	if !self.network.cloudConfirms() {
		return cloudConfirmed{}, nil
	}
	place, planned, err := self.placeOf(ctx, adapter, record)
	if err != nil {
		return cloudConfirmed{}, err
	}
	shown := cloneCloudStackRecord(record)
	shown.Planned = planned
	return place, self.confirm(ctx, &cloudAct{word: HarnessSaveWordCloudMade, record: shown, person: place.person, price: plan.Price, isPriced: true})
}

// What the machine of record costs by its cloud's list price of today, nil where the cloud gives none for it.
func (self *CloudWizard) priceOf(ctx context.Context, record *CloudStackRecord) *CloudPrice {
	plan, err := self.Plan(ctx, &CloudPlanArgs{Cloud: record.Cloud, Kind: record.Kind, Shape: record.Shape, Region: record.Region, DataDiskGiB: record.DataDiskGiB})
	if err != nil || plan.MachineType != record.MachineType {
		return nil
	}
	return plan.Price
}

// Asks before the making of record goes on, unless this is the run that the person said yes to, in the place they said it
// of. A press is enough where it can't go anywhere else than they said and the sheet names what it costs. Without that it is
// a making like the first, and takes the passkey: into a place that no record holds yet, or at a price nobody knows.
func (self *CloudWizard) confirmGoingOn(ctx context.Context, adapter CloudAdapter, record *CloudStackRecord) error {
	if !self.network.cloudConfirms() {
		return nil
	}
	confirmed, isConfirmed := self.confirmed(record.StackId)
	act := &cloudAct{word: HarnessSaveWordCloudGoesOn, record: record, isPress: true}
	if record.Resources != nil {
		// it stands already
		if isConfirmed {
			return nil
		}
		if err := self.confirm(ctx, act); err != nil {
			return err
		}
		self.setConfirmed(record.StackId, cloudConfirmed{account: record.Resources.Account})
		return nil
	}
	place, planned, err := self.placeOf(ctx, adapter, record)
	if err != nil {
		if isConfirmed {
			// the run says so itself where it needs the place
			return nil
		}
		return err
	}
	if isConfirmed && place == confirmed {
		return nil
	}
	if begun := record.Planned; begun != nil && begun.Account != "" && begun.Account != place.account {
		return cloudOtherAccount()
	}
	shown := cloneCloudStackRecord(record)
	shown.Planned = planned
	act.record, act.person, act.price, act.isPriced = shown, place.person, self.priceOf(ctx, record), true
	// Amazon's console, which names no account before it was answered, makes nothing without the person either
	act.isPress = act.price != nil && (place.account == "" || record.Planned != nil && record.Planned.Account == place.account)
	if err := self.confirm(ctx, act); err != nil {
		return err
	}
	self.setConfirmed(record.StackId, place)
	return nil
}

// Refuses to make a stack, or to take one in, anywhere else than the person said yes to: another sign-in may have come
// since. adapter is nil where the stack is there already. One that can't name the account before its console was answered is
// checked by the stack it answers.
func (self *CloudWizard) checkConfirmed(ctx context.Context, adapter CloudAdapter, stackId Id, place *CloudStackResources) error {
	if !self.network.cloudConfirms() {
		return nil
	}
	confirmed, ok := self.confirmed(stackId)
	if isUnnamed := adapter != nil && place.Account == ""; !ok || !isUnnamed && place.Account != confirmed.account {
		return cloudOtherAccount()
	}
	if namer, ok := adapter.(CloudPersonNamer); ok {
		person, err := namer.SignedInAs(ctx, stackId)
		if err != nil {
			return err
		}
		if person != confirmed.person {
			return cloudOtherAccount()
		}
	}
	return nil
}

// Where the person said yes to the making of a stack that goes on in this process, false where they weren't asked.
func (self *CloudWizard) confirmed(stackId Id) (cloudConfirmed, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	confirmed, ok := self.confirmedCreates[stackId]
	return confirmed, ok
}

// Keeps what the person confirmed for a cloud stack until the wizard creates it.
func (self *CloudWizard) setConfirmed(stackId Id, confirmed cloudConfirmed) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.confirmedCreates[stackId] = confirmed
}

// Forgets what the person confirmed for a stack, so that a later create asks again.
func (self *CloudWizard) dropConfirmed(stackId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.confirmedCreates, stackId)
}

// Whether a delete that the cloud answered with err found that it lets this device in no more, so that none could ever
// succeed: for a machine whose making was cut off, also where this device isn't signed in to look.
func cloudShutsOut(record *CloudStackRecord, err error) bool {
	code := CloudErrorCode(err)
	return code == CloudCodeAccessRemoved || record.Planned != nil && (code == CloudCodeSignIn || code == CloudCodeSignInEnded)
}

// What a delete of record loses.
func cloudLoses(isStoreHolder bool) string {
	if isStoreHolder {
		return HarnessSaveWordCloudStore
	}
	return HarnessSaveWordCloudDisk
}

// The server that the cloud answered with, as the record of claim's stack would say it.
func (self *CloudStackFacts) record(claim *CloudStackClaim) *CloudStackRecord {
	record := &CloudStackRecord{StackId: self.StackId, Cloud: self.Cloud, Region: self.Region, MachineType: self.MachineType,
		DataDiskGiB: self.DataDiskGiB, Resources: self.resources, SidecarId: self.AdmittedSidecarId}
	if claim != nil && claim.Record != nil {
		record.Kind = claim.Record.Kind
	}
	return record
}
