//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A server in the person's cloud whose only record a device wrote that counts no longer, a phone that was removed, say
// (owner decision 1125). Nobody has judged that record since, and a thief who held the phone may have written it. The
// server may still run all the same, and cost money for as long as nobody sees it.
//
//	listed    beside this device's own stacks, with CLOUD_UNCHECKED and the device that wrote it, never as deleted
//	acts      none: it starts, stops, resizes and creates nothing, and no record of a counting device comes of it
//	facts     what the cloud itself says of the server, asked with the person's own sign-in: its name, project or account,
//	          zone, when it was made, its label. The record only suggests where to look
//	delete    only a server that carries sidecar's own label for the stack, only as the person confirmed those facts, and
//	          only what the cloud then answers for that label: no resource the record names is touched for its word
//	forget    takes it off the list and touches no cloud
//
// The facts are there for a stack with a record too, for whoever shows them before a delete.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// An adapter that can say what its cloud knows of a stack, under the person's sign-in.
type CloudFactsAdapter interface {
	// nil where the cloud holds no server of the stack. A server that lacks the label is answered without one and
	// without resources. claimed is what a record names, nil for none, and is only looked for.
	StackFacts(ctx context.Context, stackId Id, claimed *CloudStackResources) (*CloudStackFacts, error)
}

// An adapter whose cloud answers only the device that made a stack, and has a page for the person.
type cloudConsolePager interface {
	stackPage(stackId Id, region string) (string, error)
}

// Which stack's facts, and the cloud to ask where the person names another than the record.
type CloudFactsArgs struct {
	StackId Id     `json:"stack_id"`
	Cloud   string `json:"cloud,omitempty"`
}

// A delete as the person confirmed it.
type CloudDeleteArgs struct {
	CloudFactsArgs
	// The confirmation that the network's store may go with the server.
	DeleteStore bool `json:"delete_store,omitempty"`
	// CloudStackFacts.Sha256 of the facts they were shown. A stack without a record that counts isn't deleted without.
	FactsSha256 string `json:"facts_sha256,omitempty"`
	// The person says they removed the stack in the cloud's own console (DeleteRemoved). It changes nothing for a stack
	// only a claim names: Forget takes that off the list.
	Removed bool `json:"removed,omitempty"`
}

// The one server the facts name, however it runs now.
func (self *CloudStackFacts) sha256() (string, error) {
	data, err := json.Marshal([]any{self.StackId, self.Cloud, self.Account, self.Region, self.Zone, self.Name, self.CreatedMillis, self.Label})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

// Why there is no record to act on, nil where there is one.
func (self *CloudStackRead) absent() error {
	switch {
	case self.Record != nil:
		return nil
	case self.Claim != nil:
		return cloudRefusal(CloudCodeUnchecked, cloudUncheckedText)
	}
	return cloudRefusal(CloudCodeUnknownStack, "no such stack")
}

const cloudUncheckedText = "this server was set up on a device that was removed, and nobody has checked it since; it may still run and cost money"

// The vault's stacks as a listing goes through them.
type cloudStackListing interface {
	// At most maxCount stacks the vault has a file for and skip doesn't take, and how many more there are.
	listedStackIds(ctx context.Context, skip func(stackId Id) bool, maxCount int) ([]Id, int, error)
	// The stack's claim, nil where a version that counts stands or nothing reads.
	claim(ctx context.Context, stackId Id) (*CloudStackClaim, error)
}

// The stack a file under cloud/ is named for, false for any other name.
func cloudStackEntryId(entry *EvsListEntry) (Id, bool) {
	var id Id
	if entry == nil || entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || len(entry.Name) != hex.EncodedLen(len(id))+len(".json") {
		return Id{}, false
	}
	if _, err := hex.Decode(id[:], entry.Name[:hex.EncodedLen(len(id))]); err != nil || id == (Id{}) ||
		CloudStackPath(id) != cloudStackDirectory+string(entry.Name) {
		return Id{}, false
	}
	return id, true
}

// A name no release writes is passed over: whoever wrote it must not hide the servers beside it.
func (self *cloudVaultStackStore) listedStackIds(ctx context.Context, skip func(stackId Id) bool, maxCount int) ([]Id, int, error) {
	place, err := self.place()
	if errors.Is(err, errCloudStackNoVault) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	vault, ok := place.vault.(interface {
		List(context.Context, *EvsReadArgs) (*EvsListing, error)
	})
	if !ok {
		return nil, 0, ErrCloudStackUnreadable
	}
	listing, err := vault.List(ctx, &EvsReadArgs{Path: cloudStackDirectory[:len(cloudStackDirectory)-1]})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if listing == nil {
		return nil, 0, ErrCloudStackUnreadable
	}
	ids, moreCount := []Id{}, 0
	for _, entry := range listing.Entries {
		id, ok := cloudStackEntryId(entry)
		if !ok || skip(id) {
			continue
		}
		if maxCount <= len(ids) {
			moreCount += 1
			continue
		}
		ids = append(ids, id)
	}
	return ids, moreCount, nil
}

// The claim held on a stack, or nil when there is none to show.
func (self *cloudVaultStackStore) claim(ctx context.Context, stackId Id) (*CloudStackClaim, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	walk, err := self.walk(ctx, place, stackId)
	if err != nil || walk == nil || walk.taken != nil && !walk.taken.Removed {
		return nil, err
	}
	return cloudStackClaimOf(walk), nil
}

// The row of a stack only claim names.
func (self *CloudWizard) claimStatus(stackId Id, claim *CloudStackClaim) *CloudStackStatus {
	shown := *claim
	if page, ok := self.claimPage(shown.Record.Cloud, stackId, shown.Record.Region); ok {
		shown.ConsoleUrl = page
	}
	return &CloudStackStatus{StackId: stackId, Claim: &shown, Code: CloudCodeUnchecked, Message: cloudUncheckedText}
}

// The cloud's page of the stack where this device can't ask the cloud about it, false where it can.
func (self *CloudWizard) claimPage(cloud string, stackId Id, region string) (string, bool) {
	adapter, _, err := self.adapter(cloud)
	if err != nil {
		return "", false
	}
	pager, ok := adapter.(cloudConsolePager)
	if !ok {
		return "", false
	}
	if _, err := self.args.Keyring.Signer(stackId, false); err == nil {
		return "", false
	}
	page, err := pager.stackPage(stackId, region)
	return page, err == nil
}

// The rows of the vault's stacks that this device keeps no credential for: those being made or never finished, and those
// only a claim names. No cloud is asked, since none would answer this device. A listing that fails is an error: its
// servers must not look as if there were none.
func (self *CloudWizard) otherStatuses(ctx context.Context, ownIds []Id) ([]*CloudStackStatus, error) {
	listing, ok := self.args.Stacks.(cloudStackListing)
	if !ok {
		return nil, nil
	}
	ids, moreCount, err := listing.listedStackIds(ctx, func(stackId Id) bool { return slices.Contains(ownIds, stackId) }, self.settings.StackListMaxCount)
	if err != nil {
		return nil, err
	}
	statuses := []*CloudStackStatus{}
	for _, stackId := range ids {
		claim, err := listing.claim(ctx, stackId)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			status := &CloudStackStatus{StackId: stackId}
			status.Code, status.Message = cloudProgressError(err)
			statuses = append(statuses, status)
		} else if claim != nil {
			statuses = append(statuses, self.claimStatus(stackId, claim))
		} else if status := self.otherStatus(ctx, stackId); status != nil {
			statuses = append(statuses, status)
		}
	}
	if 0 < moreCount && 0 < len(statuses) {
		last := statuses[len(statuses)-1]
		last.Message = strings.TrimPrefix(fmt.Sprintf("%s. Not listed: %d more", last.Message, moreCount), ". ")
	}
	return statuses, nil
}

// The row of a stack with a record that counts and no credential here, whose making is under way on this device or was cut
// off on any: nil for one that was finished, which is listed where a credential is kept for it.
func (self *CloudWizard) otherStatus(ctx context.Context, stackId Id) *CloudStackStatus {
	status, _, err := self.recordStatus(ctx, stackId)
	if err != nil {
		status.Code, status.Message = cloudProgressError(err)
		return status
	}
	if status.Record == nil || status.Record.Resources != nil {
		return nil
	}
	if selfId, err := self.network.cloudWizardSidecarId(); !status.Unfinished && (err != nil || status.Record.CreatorSidecarId != selfId) {
		return nil
	}
	return status
}

// Refuses a sign-in that could end in nothing: a cloud that answers only the device that made the stack.
func (self *CloudWizard) checkClaimSignIn(cloud string, stackId Id) error {
	adapter, _, err := self.adapter(cloud)
	if err != nil {
		return err
	}
	if _, ok := adapter.(cloudConsolePager); !ok {
		return nil
	}
	if _, err := self.args.Keyring.Signer(stackId, false); err != nil {
		return cloudRefusal(CloudCodeSignIn, "the cloud answers only the device that made this server: look at it and delete it in the cloud's console")
	}
	return nil
}

// What the cloud says of the stack's server now, for the person to read before a delete.
func (self *CloudWizard) Facts(ctx context.Context, args *CloudFactsArgs) (*CloudStackFacts, error) {
	if args == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no stack")
	}
	_, _, facts, err := self.facts(ctx, args)
	return facts, err
}

// The stack's record, its cloud's adapter and what the cloud says of the server now.
func (self *CloudWizard) facts(ctx context.Context, args *CloudFactsArgs) (*CloudStackRead, CloudAdapter, *CloudStackFacts, error) {
	read, err := self.args.Stacks.Read(ctx, args.StackId)
	if err != nil {
		return nil, nil, nil, err
	}
	record := read.Record
	if record == nil && read.Claim != nil {
		record = read.Claim.Record
	}
	if record == nil {
		return nil, nil, nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	if read.Record != nil && args.Cloud != "" && args.Cloud != record.Cloud {
		return nil, nil, nil, cloudRefusal(CloudCodeInvalid, "the cloud is not this stack's")
	}
	adapter, _, err := self.adapter(cmp.Or(args.Cloud, record.Cloud))
	if err != nil {
		return nil, nil, nil, err
	}
	teller, ok := adapter.(CloudFactsAdapter)
	if !ok {
		return nil, nil, nil, cloudRefusal(CloudCodeNotOffered, "the cloud's adapter says nothing of a server")
	}
	facts, err := teller.StackFacts(ctx, args.StackId, record.Resources)
	if err != nil {
		return nil, nil, nil, err
	}
	if facts == nil {
		return read, adapter, nil, cloudRefusal(CloudCodeNotThere, "the cloud holds no server of this stack there")
	}
	facts.StackId, facts.Cloud = args.StackId, adapter.Cloud()
	if facts.Sha256, err = facts.sha256(); err != nil {
		return nil, nil, nil, err
	}
	if read.Record == nil {
		if sidecarId := record.SidecarId; sidecarId != nil && self.network.cloudAdmitted(*sidecarId) {
			facts.AdmittedSidecarId = sidecarId
		}
		if facts.StoreHolderId, err = self.claimStoreHolder(ctx, record); err != nil {
			return nil, nil, nil, err
		}
	}
	return read, adapter, facts, nil
}

// The holder of the network's store where a claimed server may be it: the claim says so, or no record that counts says
// where the holder runs. nil where it is this device or another stack's server.
func (self *CloudWizard) claimStoreHolder(ctx context.Context, claimed *CloudStackRecord) (*Id, error) {
	holder, held, err := self.network.cloudStoreHolder()
	if err != nil || !held {
		return nil, err
	}
	selfId, err := self.network.cloudWizardSidecarId()
	if err != nil || holder == selfId {
		return nil, err
	}
	listing, ok := self.args.Stacks.(cloudStackListing)
	if !ok || claimed.SidecarId != nil && *claimed.SidecarId == holder {
		return &holder, nil
	}
	ids, _, err := listing.listedStackIds(ctx, func(Id) bool { return false }, self.settings.StackListMaxCount)
	if err != nil {
		return nil, err
	}
	for _, stackId := range ids {
		read, err := self.args.Stacks.Read(ctx, stackId)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && read.Record != nil && read.Record.SidecarId != nil && *read.Record.SidecarId == holder {
			return nil, nil
		}
	}
	return &holder, nil
}

// Deletes the stack as the person confirmed it. Where a record counts this is Delete, after the facts they were shown
// still hold. Where none does, the cloud is asked again, and what goes is the labelled server they read about.
func (self *CloudWizard) DeleteConfirmed(ctx context.Context, args *CloudDeleteArgs) error {
	_, err := self.deleteConfirmed(ctx, args)
	return err
}

// See DeleteConfirmed and Erase.
func (self *CloudWizard) deleteConfirmed(ctx context.Context, args *CloudDeleteArgs) (*CloudErased, error) {
	if args == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no stack")
	}
	read, err := self.args.Stacks.Read(ctx, args.StackId)
	if err != nil {
		return nil, err
	}
	if read.Record == nil && read.Claim != nil {
		return self.deleteClaimed(ctx, read, args)
	}
	// once the server and its disk are gone there is none to compare with the one that was shown
	if args.FactsSha256 != "" && (read.Record == nil || !read.Record.isErasedOfPaid()) {
		_, _, facts, err := self.facts(ctx, &args.CloudFactsArgs)
		if err != nil {
			return nil, err
		}
		if facts.Sha256 != args.FactsSha256 {
			return nil, cloudRefusal(CloudCodeFactsChanged, "the server isn't the one that was shown")
		}
	}
	return self.deleteStack(ctx, args.StackId, args.DeleteStore, args.Removed)
}

// The claimed server as the cloud describes it now, where it is the one of args' facts and may be deleted. begun is a delete of
// it that hasn't ended, nil for none.
func (self *CloudWizard) deletableClaimed(ctx context.Context, args *CloudDeleteArgs, begun *CloudStackFacts) (CloudAdapter, *CloudStackFacts, error) {
	_, adapter, facts, err := self.facts(ctx, &args.CloudFactsArgs)
	if begun != nil && CloudErrorCode(err) == CloudCodeNotThere {
		// a delete that stopped once the server was gone goes on with the rest it had begun
		facts = begun
	} else if err != nil {
		return nil, nil, err
	}
	if facts.Sha256 != args.FactsSha256 {
		return nil, nil, cloudRefusal(CloudCodeFactsChanged, "the server isn't the one that was shown")
	}
	if facts.Label == "" || facts.resources == nil {
		return nil, nil, cloudRefusal(CloudCodeNotLabelled, "the server doesn't carry sidecar's label for this stack: delete it in the cloud's console")
	}
	if facts.StoreHolderId != nil && !args.DeleteStore {
		return nil, nil, cloudRefusal(CloudCodeHoldsStore, "the server may hold the network's store: move it first, or confirm deleting it")
	}
	return adapter, facts, nil
}

// Deletes a claimed stack only while the server still matches the facts that were shown, finishing a delete begun earlier.
func (self *CloudWizard) deleteClaimed(ctx context.Context, read *CloudStackRead, args *CloudDeleteArgs) (*CloudErased, error) {
	if args.FactsSha256 == "" {
		return nil, cloudRefusal(CloudCodeUnchecked, cloudUncheckedText)
	}
	begun := self.begunDelete(args.StackId)
	if begun != nil && begun.isGone && begun.Sha256 == args.FactsSha256 {
		return &CloudErased{}, self.endClaimedDelete(ctx, read)
	}
	adapter, facts, err := self.deletableClaimed(ctx, args, begun)
	if err != nil {
		return nil, err
	}
	if self.network.cloudConfirms() {
		mayHoldStore := facts.StoreHolderId != nil
		if err := self.confirm(ctx, &cloudAct{word: HarnessSaveWordCloudDeleted, record: facts.record(read.Claim), loses: cloudLoses(mayHoldStore)}); err != nil {
			return nil, err
		}
		// the question may have stood for minutes: what it said holds still, or nothing goes
		if adapter, facts, err = self.deletableClaimed(ctx, args, begun); err != nil {
			return nil, err
		}
		if (facts.StoreHolderId != nil) != mayHoldStore {
			return nil, cloudRefusal(CloudCodeFactsChanged, "the server isn't the one that was shown")
		}
	}
	indexerStands, err := self.endIndexer(ctx, read.Claim.Record, true)
	if err != nil {
		return nil, err
	}
	self.setBegunDelete(args.StackId, facts)
	testHookBarrier("cloud.delete.vm", hex.EncodeToString(args.StackId[:]))
	erased, _, err := self.eraseStack(ctx, read, adapter, facts.resources)
	if err != nil {
		return nil, err
	}
	erased.IndexerStands = indexerStands
	gone := *facts
	gone.isGone = true
	self.setBegunDelete(args.StackId, &gone)
	return erased, self.endClaimedDelete(ctx, read)
}

// This device's part of a claimed server that is off the cloud or the list: its key and the claim.
func (self *CloudWizard) endClaimedDelete(ctx context.Context, read *CloudStackRead) error {
	if err := self.claimedStoreGone(ctx, read.Claim.Record); err != nil {
		return err
	}
	if err := self.dropStack(ctx, read); err != nil {
		return err
	}
	self.setBegunDelete(read.StackId, nil)
	return nil
}

// The facts of a claimed server's delete that hasn't ended, nil for none. They are gone with the process: the person is
// then told that the cloud holds no such server, and may take the row off the list.
func (self *CloudWizard) begunDelete(stackId Id) *CloudStackFacts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.begunDeletes[stackId]
}

// Keeps the facts of a delete under way so that it can be finished, and forgets them when given nil.
func (self *CloudWizard) setBegunDelete(stackId Id, facts *CloudStackFacts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if facts == nil {
		delete(self.begunDeletes, stackId)
		return
	}
	self.begunDeletes[stackId] = facts
}

// Takes a stack only a claim names off the list, with this device's key for it, and ends the designation of its indexer
// enclave where none of its devices is let in. No cloud is asked or changed: a server that still runs goes on running.
func (self *CloudWizard) Forget(ctx context.Context, stackId Id) error {
	read, err := self.args.Stacks.Read(ctx, stackId)
	if err != nil {
		return err
	}
	if read.Record != nil {
		return cloudRefusal(CloudCodeInvalid, "the stack has a record that counts: delete it instead")
	}
	if read.Claim == nil {
		return cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	if err := self.confirm(ctx, &cloudAct{word: HarnessSaveWordCloudDropped, record: read.Claim.Record, isPress: true}); err != nil {
		return err
	}
	if _, err := self.endIndexer(ctx, read.Claim.Record, true); err != nil {
		return err
	}
	return self.endClaimedDelete(ctx, read)
}

// storeGone for a stack that only a removed device wrote down, where no record that counts names its enclave. Which
// enclave it was is that device's word alone, so also a deleted one counts no more than the person's word.
func (self *CloudWizard) claimedStoreGone(ctx context.Context, record *CloudStackRecord) error {
	if self.args.Sidecar == nil || record == nil || record.Kind != CloudKindIndexerEnclave || record.EnclaveId == nil {
		return nil
	}
	counts, err := self.args.Sidecar.enclaveHolder().recordOf(ctx, EnclaveIdTagAtom(*record.EnclaveId))
	if err != nil || counts != nil {
		return err
	}
	return self.storeGone(ctx, record, false)
}
