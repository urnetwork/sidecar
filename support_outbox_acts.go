//go:build !ios_extension && !sidecar_http

// What waits in the outbox, whole, and the person's own acts on a message not sent (AN-41, AN-42; DESIGN-COMPUTE
// §28.6's outbox row, §28.7, §28.14's service-down row): so a screen shows a waiting message's words after a restart,
// sends one given up after its window again, removes one, and shows the bundle a follow-up would carry before it goes.
//
//	Outbox(ctx)                     each message this device has not posted, whole: its text as it will be posted
//	                                (an enumerated report's as its one line), its files by name, type and size, the
//	                                support log's bundle it carries, its state and its request's id; the outbox the
//	                                writer's own store holds, as a page lists it (support_page.go)
//	Resend(ctx, clientRef)          a message given up back to the outbox under its one client_ref, its retry window
//	                                begun again (WindowMillis), so the service takes a repeat within its window as the
//	                                same entry: to its post where a decision let it go or none was needed, and to kind
//	                                27's decision again where no one decided, never past one; a waiting message's next
//	                                try brought forward; one awaiting a decision answered approval_pending, unchanged.
//	                                It counts against the outbox's waiting limits, never again against the message
//	                                limits it passed when it was written
//	Discard(ctx, clientRef)         a message not posted removed from this device with its attachments, its kind-27
//	                                request withdrawn where it awaits a decision, so an approval spent later finds no
//	                                message and sends nothing (ErrSidecarEffectNotDone). Nothing at the service is
//	                                touched, Delete's work: a message whose earlier try reached the service before its
//	                                answer was lost stays the service's. A post in flight is waited for, and one it
//	                                posted is no longer the outbox's to discard, not_found
//	FollowUpBundle(ctx, entry)      the bundle Send attaches to a message that continues entry, through the same
//	                                function: the support log since the item's first message, at most BundleMaxWindow,
//	                                or the last BundleDefaultWindow where this device's view does not hold the item
//
// Each act is the person's, which its surface checks before it calls: the daemon's Confirm methods with no harness
// process among the caller's ancestors (cli/cmd_support_conversation.go), the app's own UI (the sdk's Support()). A
// post claims its message before anything of it leaves (claimPost), under storeLock, which Discard takes too: a
// message Discard removed first is never posted, and Discard waits for a claimed post to end.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// Whether clientRef is a client_ref as the outbox names one: 16 bytes in lowercase hex, which also keeps a store name
// inside the outbox.
func supportOutboxClientRef(clientRef string) bool {
	decoded := supportClientRefBytes(clientRef)
	return decoded != nil && supportClientRefText(decoded) == clientRef
}

// The outbox's listing in one read: each client_ref with a descriptor, and each whose bundle, attachment 0, is there.
func supportOutboxListing(store SidecarStore) (map[string]bool, map[string]bool, error) {
	entries, err := store.List(supportOutboxPrefix)
	if err != nil {
		return nil, nil, err
	}
	descriptors, bundles := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Name, supportOutboxPrefix)
		if clientRef, ok := strings.CutSuffix(name, ".json"); ok {
			descriptors[clientRef] = true
		} else if clientRef, ok := strings.CutSuffix(name, ".0"); ok {
			bundles[clientRef] = true
		}
	}
	return descriptors, bundles, nil
}

// One message not yet posted, whole (AN-41): what a page lists, with its text, files and bundle, which kept says is
// still there.
func supportPageOutboxWholeOf(item *supportOutboxItem, state string, kept bool) *SupportPageOutbox {
	carried := &SupportPageMessage{SupportReadMessage: &SupportReadMessage{}}
	supportPageCarried(carried, item, kept)
	return &SupportPageOutbox{
		ClientRef: item.ClientRef, Entry: item.Entry, State: state, Hold: item.Hold, CreatedMillis: item.CreatedMillis, ApprovalId: item.ApprovalId,
		Text: supportOutboxBody(item).Text, Files: carried.Files, Logs: carried.Bundle,
	}
}

// Each message this device has not posted, whole, newest first, of the writer's own store: those its owner wrote, as
// Send and the pass take them (supportWriteOwner.accepts). The person's to read: a surface answers it only to the
// person, never to an agent, as a page.
func (self *SupportClient) Outbox(ctx context.Context) ([]*SupportPageOutbox, error) {
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return nil, err
	}
	items, bundles, err := func() (map[string]*supportOutboxItem, map[string]bool, error) {
		self.storeLock.Lock()
		defer self.storeLock.Unlock()
		descriptors, bundles, err := supportOutboxListing(owner.store)
		if err != nil {
			return nil, nil, err
		}
		items := map[string]*supportOutboxItem{}
		for clientRef := range descriptors {
			item, err := self.readOutboxItem(clientRef, owner.store.Open)
			if err != nil || !owner.accepts(item.supportDataAuthor) {
				// one unreadable descriptor costs its own line, never the list
				continue
			}
			items[clientRef] = item
		}
		return items, bundles, nil
	}()
	if err != nil {
		return nil, err
	}
	if err := owner.current(ctx); err != nil {
		return nil, err
	}
	return supportPageOutboxOf(items, bundles), nil
}

// The support log's bundle a message carries (§28.7): since the first message of the item entry names, which this
// device's view holds, else the last BundleDefaultWindow, a new message's. Send attaches it, and FollowUpBundle shows it
// first, so what the person sees is what goes.
func (self *SupportClient) messageBundle(state *supportState, entry string) (*SupportLogBundle, error) {
	if self.log == nil {
		return nil, errors.New("support: no support log runs in this process")
	}
	args := &SupportLogBundleArgs{Host: self.bundleHost}
	if entry != "" {
		args.Since = state.itemStart(entry)
	}
	return self.log.Bundle(args)
}

// The bundle a message that continues entry would carry now (AN-42), for the person to read whole before it goes;
// empty entry a new message's. not_found for an entry no item can have. Nothing is written.
func (self *SupportClient) FollowUpBundle(ctx context.Context, entry string) (*SupportLogBundle, error) {
	if entry != "" && !supportEntryPattern.MatchString(entry) {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return nil, err
	}
	state, err := self.loadStateFor(ctx, owner)
	if err != nil {
		return nil, err
	}
	return self.messageBundle(state, entry)
}

// Claims clientRef's message for a post, under storeLock: its descriptor as the store holds it now and the claim's
// end, which Discard waits for. errSupportOutboxItemAbsent where Discard removed it first, or a pass's earlier post
// moved it past pending, so it is posted once.
func (self *SupportClient) claimPost(owner supportWriteOwner, clientRef string) (*supportOutboxItem, func(), error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	item, err := self.readOutboxItem(clientRef, owner.store.Open)
	if err != nil {
		return nil, nil, err
	}
	if item.State != supportOutboxPending {
		return nil, nil, errSupportOutboxItemAbsent
	}
	done := make(chan struct{})
	self.postingLock.Lock()
	defer self.postingLock.Unlock()
	if _, claimed := self.posting[clientRef]; claimed {
		// a manual test's pass and the loop's, never both in one client; the first keeps it
		return nil, nil, errSupportOutboxItemAbsent
	}
	self.posting[clientRef] = done
	return item, func() {
		self.postingLock.Lock()
		defer self.postingLock.Unlock()
		delete(self.posting, clientRef)
		close(done)
	}, nil
}

// The claim of a post in flight on clientRef, nil for none; its caller holds storeLock.
func (self *SupportClient) postingWithStoreLock(clientRef string) chan struct{} {
	self.postingLock.Lock()
	defer self.postingLock.Unlock()
	return self.posting[clientRef]
}

// Sends a message not sent again, the person's own act (AN-41): one given up after its window, under its one
// client_ref, its window begun again; one waiting, its next try now; one awaiting a decision, as it is. The answer is
// Send's: queued, or approval_pending with the request's id. not_found for a message the outbox does not hold or has
// posted, support_queue_full past the outbox's waiting limits.
func (self *SupportClient) Resend(ctx context.Context, clientRef string) (*SupportSendResult, error) {
	if !self.settings.ServiceEnabled {
		return nil, ErrSupportUnavailable
	}
	clientRef = ToolIdDigits(clientRef)
	if !supportOutboxClientRef(clientRef) {
		return nil, supportRefused(SupportRefusalNotFound)
	}
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return nil, err
	}
	// the waiting limits are Send's, read and taken under the one lock
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	state, err := self.loadStateFor(ctx, owner)
	if err != nil {
		return nil, err
	}
	var item *supportOutboxItem
	var refused *SupportRefusalError
	err = self.changeOutboxItemFor(ctx, owner, clientRef, func(stored *supportOutboxItem) {
		item = stored
		switch stored.State {
		case supportOutboxPending:
			stored.NextMillis = 0
		case supportOutboxGivenUp:
			if refused = self.resendLimitRefusal(state, stored); refused != nil {
				// written back as it was
				return
			}
			stored.WindowMillis = self.clock.Now().UnixMilli()
			stored.Attempts = 0
			if stored.Hold == SupportHoldSecret {
				// told that it holds what they hid, the person sends it all the same; one given up for another reason is
				// scanned as it leaves
				stored.Hold, stored.SecretConfirmed = "", true
			}
			stored.NextMillis = 0
			if 0 < len(stored.Canonical) && stored.Approved == "" {
				// no one decided it in its window: the decision is asked again, never taken as given (§16.3)
				stored.State = supportOutboxAwaiting
				stored.ApprovalId = nil
			} else {
				stored.State = supportOutboxPending
			}
		}
	})
	switch {
	case errors.Is(err, errSupportOutboxItemAbsent), errors.Is(err, ErrSupportUnavailable) && item == nil:
		return nil, supportRefused(SupportRefusalNotFound)
	case err != nil:
		return nil, err
	case refused != nil:
		return nil, refused
	}
	result := &SupportSendResult{Outcome: SupportOutcomeQueued, ClientRef: item.ClientRef, Entry: item.Entry, Manifest: item.Manifest}
	switch item.State {
	case supportOutboxPosted:
		return nil, supportRefused(SupportRefusalNotFound)
	case supportOutboxAwaiting:
		approvalId := item.ApprovalId
		if approvalId == nil {
			if err := owner.current(ctx); err != nil {
				return nil, supportStoredError(err)
			}
			approvalId, err = self.authorize(ctx, item)
			if supportDeclined(err) {
				result.Outcome = SupportOutcomeDeclined
				return result, nil
			}
			if err != nil {
				return nil, supportStoredError(err)
			}
		}
		if approvalId != nil {
			result.Outcome = SupportOutcomeApprovalPending
			result.ApprovalId = approvalId
		}
		return result, nil
	}
	if err := self.changeStateFor(ctx, owner, func(state *supportState) error {
		if state.Waiting == nil {
			state.Waiting = map[string]string{}
		}
		state.Waiting[item.ClientRef] = item.Agent
		return nil
	}); err != nil {
		return nil, supportStoredError(err)
	}
	self.poke()
	return result, nil
}

// The outbox's waiting limits for item sent again (§28.14): support_queue_full where the agent's or the device's
// waiting messages are at their bound, nil otherwise.
func (self *SupportClient) resendLimitRefusal(state *supportState, item *supportOutboxItem) *SupportRefusalError {
	waiting, deviceWaiting := 0, 0
	for clientRef, agent := range state.Waiting {
		if clientRef == item.ClientRef {
			continue
		}
		deviceWaiting += 1
		if agent == item.Agent {
			waiting += 1
		}
	}
	if (item.Agent != "" && self.settings.OutboxAgentMaxCount <= waiting) || self.settings.OutboxDeviceMaxCount <= deviceWaiting {
		return supportRefused(SupportRefusalQueueFull)
	}
	return nil
}

// Removes a message not posted from this device, the person's own act (AN-41): its place among the waiting, then its
// descriptor, so no pass can post it after, its attachments and, where no decision spent its kind-27 request, the
// request, withdrawn by the approver's signed cancel. A post in flight is waited for, until ctx ends; not_found for a message the
// outbox does not hold or has posted. A request that cannot be withdrawn stays on the approver's screen, and its
// approval spends on no message: the effect finds none (supportOutboxEffect).
func (self *SupportClient) Discard(ctx context.Context, clientRef string) error {
	clientRef = ToolIdDigits(clientRef)
	if !supportOutboxClientRef(clientRef) {
		return supportRefused(SupportRefusalNotFound)
	}
	owner, err := self.captureSupportWriteOwner(ctx)
	if err != nil {
		return err
	}
	var item *supportOutboxItem
	for item == nil {
		posting, removed, err := func() (chan struct{}, *supportOutboxItem, error) {
			self.storeLock.Lock()
			defer self.storeLock.Unlock()
			if posting := self.postingWithStoreLock(clientRef); posting != nil {
				return posting, nil, nil
			}
			stored, err := self.readOutboxItem(clientRef, owner.store.Open)
			switch {
			case errors.Is(err, errSupportOutboxItemAbsent):
				return nil, nil, supportRefused(SupportRefusalNotFound)
			case err != nil:
				return nil, nil, err
			case !owner.accepts(stored.supportDataAuthor), stored.State == supportOutboxPosted:
				return nil, nil, supportRefused(SupportRefusalNotFound)
			}
			// its place among the waiting goes before it does: a scope that moved leaves both, so nothing was done and the
			// next try finds the message
			if err := self.changeStateForWithStoreLock(ctx, owner, func(state *supportState) error {
				delete(state.Waiting, clientRef)
				return nil
			}); err != nil {
				return nil, nil, err
			}
			if err := owner.store.Remove(supportOutboxName(clientRef, ".json")); err != nil {
				return nil, nil, err
			}
			return nil, stored, nil
		}()
		if err != nil {
			return err
		}
		if posting != nil {
			testHookBarrier("support_outbox.discard.wait", clientRef)
			select {
			case <-posting:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		item = removed
	}
	func() {
		self.storeLock.Lock()
		defer self.storeLock.Unlock()
		for index := 0; index <= max(self.settings.FileMaxCount, item.FileCount); index += 1 {
			owner.store.Remove(supportOutboxName(clientRef, "."+strconv.Itoa(index)))
		}
	}()
	if item.ApprovalId != nil && item.Approved == "" && 0 < len(item.Canonical) {
		// a request no decision spent: one awaiting, or given up undecided, which may still be on the approver's screen.
		// Its withdrawal is best effort: the outbox no longer holds the message, so an approval sends nothing
		self.host.supportWithdraw(ctx, *item.ApprovalId)
	}
	return nil
}

// Withdraws the request of a kind-27 message the person discarded (support_outbox_acts.go): this device's approver
// signs its cancel, the person's own act (§16.6's cancel row). A device that cannot approve answers its error.
func (self *Sidecar) supportWithdraw(ctx context.Context, approvalId Id) error {
	approver, err := self.ApprovalApprover()
	if err != nil {
		return err
	}
	return approver.Cancel(ctx, approvalId, SidecarActConfirmed)
}

// Whether this device took the request back (record_approval_withdraw.go).
func (self *Sidecar) supportWithdrawn(approvalId Id) bool {
	gate, err := self.ApprovalGate()
	return err == nil && gate.Inbox().withdrawn(approvalId)
}
