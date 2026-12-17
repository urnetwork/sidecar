//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// D-SMTP-24's gated send on Community (STORAGE-814 T76; §16.6's spend step 3; owner decision 816): the mail send's
// effect is a SidecarEffectHolder whose holder is this device's current store's, as its storage status reads it, so a
// send that spends an I-8 decision while that holder is away is refused retryably with its *EvsHolderOfflineError
// before any use is reserved, nothing kept, deposited or queued, and the same send spends its use once the holder
// answers. The spend is record_approval_state_test.go's approval world; the send is MAIL-M7-18's send world.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Which storage status leaves the send's holder away: none on a hosted store, with no status, on a store this device
// holds and while its holder answers; an island's or a network store's holder that does not answer is, by name and id.
func TestMailSendEffectHolderIsTheCurrentStores(t *testing.T) {
	mail, _, _ := newMailSendTestWorld(t)
	holderId := testMailCommunityId(0x40)
	var state *SidecarStorageState
	mail.client.stateLock.Lock()
	mail.client.storageStateOverride = func() *SidecarStorageState { return state }
	mail.client.stateLock.Unlock()
	effect := &mailSendEffect{client: mail.client}
	for name, standing := range map[string]*SidecarStorageState{
		"no status":         nil,
		"hosted":            {Mode: string(StorageModeHosted)},
		"this device's":     {Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId, HolderThis: true},
		"a holder answers":  {Mode: string(StorageModeNetwork), Holder: "Laptop", HolderId: &holderId, HolderReachable: true},
		"an island's, here": {Mode: string(StorageModeIsland), HolderThis: true},
	} {
		state = standing
		if err := effect.HolderAway(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, standing := range map[string]*SidecarStorageState{
		"an island's":        {Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId},
		"a network store's":  {Mode: string(StorageModeNetwork), Holder: "Laptop", HolderId: &holderId},
		"a holder not named": {Mode: string(StorageModeNetwork)},
	} {
		state = standing
		offline, ok := EvsHolderOfflineOf(effect.HolderAway())
		if !ok || offline.Holder != standing.Holder || (standing.HolderId != nil && offline.HolderId != holderId) {
			t.Errorf("%s: %+v, %t", name, offline, ok)
		}
	}
}

// An approved send to an outside recipient while the holder of the member's store is away: Authorize answers the
// holder's *EvsHolderOfflineError, twice, with no use reserved, no outcome, nothing deposited, kept or queued; once the
// holder answers, the same send spends its one use, its member deposited and its outside recipient queued at o/.
func TestMailSendSpendingADecisionWaitsForTheHolder(t *testing.T) {
	mail, parts, mailboxId := newMailSendTestWorld(t)
	ctx := context.Background()
	holderId := testMailCommunityId(0x40)
	away := &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId}
	state := away
	mail.client.stateLock.Lock()
	mail.client.storageStateOverride = func() *SidecarStorageState { return state }
	mail.client.stateLock.Unlock()
	draft := &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient, "someone@outside.example"}, Subject: "Plans", Text: "Dinner at eight."}
	replan := func(ctx context.Context) (*mailSendPlan, error) { return mail.client.planSend(ctx, draft) }
	plan, err := replan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := mailSendAction(draft, plan, mail.client.sendSettings())
	if err != nil {
		t.Fatal(err)
	}

	world := newTestApprovalWorld(t)
	request := world.approved(stored)
	sending := func() (*SidecarAction, *mailSendEffect) {
		effect := &mailSendEffect{client: mail.client, replan: replan, content: &mailSendContent{draft: mailSendCopyArgs(draft)}, approved: stored.Action}
		action := world.action(stored)
		action.Effect = effect
		return action, effect
	}
	for attempt := range 2 {
		action, effect := sending()
		err := world.gate.Authorize(t.Context(), action, nil)
		offline, ok := EvsHolderOfflineOf(err)
		if !ok || offline.Holder != "Laptop" || offline.HolderId != holderId || action.Outcome != nil {
			t.Fatalf("attempt %d while the holder is away: %v, outcome %+v", attempt, err, action.Outcome)
		}
		if pending := (&ApprovalPendingError{}); errors.As(err, &pending) {
			t.Fatalf("attempt %d filed a request: %v", attempt, err)
		}
		if effect.answer() != nil {
			t.Fatalf("attempt %d ran the send", attempt)
		}
	}
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 0 {
		t.Fatalf("%d uses reserved while the holder was away", len(reserves))
	}
	if len(parts.snapshot()) != 0 || testMailSendRead(t, mail, MailFolderSent, "Plans") != nil {
		t.Fatal("a send waiting for the holder deposited or kept a copy")
	}

	// the holder answers: the same send spends its use
	state = &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId, HolderReachable: true}
	action, effect := sending()
	testGateExpectOutcome(t, "the holder back", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Fatalf("%d uses reserved once the holder answered", len(reserves))
	}
	result := effect.answer()
	if result == nil {
		t.Fatal("the spend ran no send")
	}
	outcomes := map[string]MailSendOutcome{}
	for _, recipient := range result.Recipients {
		outcomes[recipient.Address] = recipient.Outcome
	}
	if outcomes[testMailIngestRecipient] != MailSendDelivered || outcomes["someone@outside.example"] != MailSendQueued || !result.SentCopy {
		t.Fatalf("outcomes %v, sent copy %t", outcomes, result.SentCopy)
	}
	if deposits := parts.snapshot(); len(deposits) != 1 || deposits[0].repoId != mailboxId {
		t.Fatalf("%d deposits", len(deposits))
	}
}
