//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A person's change to the block set beside other writes of it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Dana unblocks a sender, and then changes her mind about another card, just as one of her devices writes the same
// record for its own work: her change is made on what that write left. A card of an open batch, which no device writes
// by itself, keeps the choice that was first.
func TestMailBlockChangeOutlivesADevicesOwnWrite(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	key := batch.Cards[0].Key
	// change, with another device's write of the record between its read and its own write
	meet := func(change func(book *mailBlockBook) error) error {
		met := false
		_, err := client.changeBlock(ctx, key, func(book *mailBlockBook) error {
			if !met {
				met = true
				other, err := client.blockBook(ctx)
				if err != nil {
					t.Fatal(err)
				}
				written := *other.decisions[key]
				written.Trained = true
				if err := other.save(ctx, []*mailBlockDecision{&written}, true); err != nil {
					t.Fatal(err)
				}
			}
			return change(book)
		})
		return err
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "keep") }); !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a card of an open batch took the later of two choices: %v", err)
	}
	if err := client.DecideBlock(ctx, key, "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "keep") }); err != nil {
		t.Fatalf("change the block to Keep: %v", err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.decide(ctx, key, "block") }); err != nil {
		t.Fatalf("change the Keep to a block: %v", err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := meet(func(book *mailBlockBook) error { return book.unblock(ctx, key) }); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	history, err := client.GetBlockHistory(ctx)
	if err != nil || len(history.Entries) != 1 || history.Entries[0].State != "unblocked" || history.Count != 0 {
		t.Fatalf("the history is %+v: %v", history, err)
	}
}

// Done and a device's own pass publish the receivers' set at once. The one that lost, at the set or at its receipt,
// takes the decisions the other left and publishes those, so Done never answers that the set moved, and a lost write
// that keeps losing ends.
func TestMailBlockPublishGoesAgainOnWhatAnotherWriteLeft(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	stale, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := false
	for _, lost := range []error{errDeviceSealConflict, ErrMailStoreConflict} {
		published := []int{}
		err := publishMailBlockBook(ctx, stale, func(book *mailBlockBook) error {
			published = append(published, len(book.blocks()))
			if len(published) != 1 {
				return client.publishMailBlocksOnce(ctx, book)
			}
			if !done {
				// her Done lands between this pass's read and its write
				done = true
				if err := client.DecideBlock(ctx, batch.Cards[0].Key, "block"); err != nil {
					t.Fatal(err)
				}
				if _, err := client.FinishBlockBatch(ctx); err != nil {
					t.Fatal(err)
				}
			}
			return fmt.Errorf("the set: %w", lost)
		})
		if err != nil || !slices.Equal(published, []int{0, 1}) {
			t.Errorf("after %v the pass published sets of %v blocks: %v", lost, published, err)
		}
	}
	tries := 0
	err = publishMailBlockBook(ctx, stale, func(book *mailBlockBook) error {
		tries += 1
		return errDeviceSealConflict
	})
	if want := client.settings.Vault.WriteRetryCount + 1; !errors.Is(err, errDeviceSealConflict) || tries != want {
		t.Errorf("a set that always moves was tried %d times, not %d: %v", tries, want, err)
	}
	other := errors.New("another refusal")
	if err := publishMailBlockBook(ctx, stale, func(book *mailBlockBook) error { return other }); !errors.Is(err, other) {
		t.Errorf("another refusal was answered %v", err)
	}
}

// Dana presses Done on a phone that joined a moment ago, before another of her devices has handed it the key that says
// who receives her mail: the choice waits for the receivers and is published then. One whose receivers stay unknown ends
// at the limit with that answer, and any other refusal comes back at once.
func TestMailBlockChoiceWaitsForItsReceivers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := DefaultMailBlockSettings()
		publish := func(answer func(call int) error) (calls int, took time.Duration, returnErr error) {
			start := time.Now()
			returnErr = awaitMailReceivers(t.Context(), RealClock{}, settings, func() error {
				calls++
				return answer(calls)
			})
			return calls, time.Since(start), returnErr
		}
		calls, took, err := publish(func(call int) error {
			if call < 4 {
				return errMailReceiversUnknown
			}
			return nil
		})
		if err != nil || calls != 4 || took != 3*settings.ReceiverCheckInterval {
			t.Errorf("receivers known at the fourth look: %d looks in %s, %v", calls, took, err)
		}
		if _, took, err := publish(func(call int) error { return errMailReceiversUnknown }); !errors.Is(err, ErrMailUnbound) || took != settings.ReceiverTimeout {
			t.Errorf("receivers never known: %v after %s", err, took)
		}
		// her laptop took the decision up in its own pass and makes the set's repo at the same moment
		refused := fmt.Errorf("evs: RepoCreate: %w: 403 config_refused", ErrSidecarActRefused)
		calls, _, err = publish(func(call int) error {
			return []error{mailBlockRepoCreated(refused), ErrGkmNoRepo, errGkmGroupUnformed, ErrGkmKeyMissing, nil}[call-1]
		})
		if err != nil || calls != 5 {
			t.Errorf("a repo another device makes: %v after %d looks", err, calls)
		}
		if _, took, err := publish(func(call int) error { return mailBlockRepoCreated(refused) }); !errors.Is(err, ErrSidecarActRefused) || took != settings.ReceiverTimeout {
			t.Errorf("a repo the network never takes: %v after %s", err, took)
		}
		// this device asks core for its network's storage format again after each change, and hears at the third look
		evs := &EvsClient{settings: DefaultEvsSettings()}
		calls, _, err = publish(func(call int) error {
			evs.format2Source = func() (bool, bool) { return true, 3 <= call }
			return mailBlockStoreTakes(evs)
		})
		if err != nil || calls != 3 {
			t.Errorf("a store whose format is heard at the third look: %v after %d looks", err, calls)
		}
		if calls, _, err := publish(func(call int) error { return ErrMailUnbound }); err != ErrMailUnbound || calls != 1 {
			t.Errorf("a store that takes no block set: %v after %d looks", err, calls)
		}
	})
}

// Two of a person's devices hear of one choice at once, and one files the set's shares. The other leaves them to it for
// as long as the claim stands, and takes over from a device that went away or whose clock runs ahead.
func TestMailBlockSharesAreFiledByOneDevice(t *testing.T) {
	ctx, store := t.Context(), newMailVaultTestStore()
	first := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	second := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	read := func(device *mailVaultTestDevice) *mailBlockPublication {
		t.Helper()
		publication, err := device.vault.blockPublication(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		return publication
	}
	mine, late := read(first), read(second)
	if err := mine.claimShares(ctx, first.vault, testMailVaultDeviceId); err != nil {
		t.Fatal(err)
	}
	if err := late.claimShares(ctx, second.vault, testMailVaultOtherId); !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a claim over another that it had not read answered %v", err)
	}
	if err := read(second).claimShares(ctx, second.vault, testMailVaultOtherId); !errors.Is(err, errMailBlockSharesTaken) || !mailBlockRepoForming(err) {
		t.Fatalf("a claim beside one that stands answered %v", err)
	}
	if err := read(first).claimShares(ctx, first.vault, testMailVaultDeviceId); err != nil {
		t.Fatalf("the device that holds the claim: %v", err)
	}
	second.clock.now = second.clock.now.Add(first.vault.settings.blockSettings().ReceiverTimeout / 2)
	if err := read(second).claimShares(ctx, second.vault, testMailVaultOtherId); err != nil {
		t.Fatalf("a claim that has lapsed was not taken over: %v", err)
	}
	ahead := read(first)
	ahead.SharesUntil = first.clock.Now().Add(time.Hour).UnixMilli()
	if err := ahead.claimShares(ctx, first.vault, testMailVaultDeviceId); err != nil || ahead.SharesBy != testMailVaultDeviceId {
		t.Fatalf("a claim an hour ahead held the shares: %v", err)
	}
}

// The device that filed the block set's repo was removed before evs placed it, or another creator holds its id. Every one
// of her devices reads that id in the receipt, so one gives the set another and the rest go on with that one. A repo that
// may stand yet keeps its id.
func TestMailBlockTakesAnotherRepoWhereNobodyMakesTheFirst(t *testing.T) {
	ctx, store := t.Context(), newMailVaultTestStore()
	first := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	second := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	read := func(device *mailVaultTestDevice) *mailBlockPublication {
		t.Helper()
		publication, err := device.vault.blockPublication(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		return publication
	}
	mine := read(first)
	if err := mine.claimShares(ctx, first.vault, testMailVaultDeviceId); err != nil {
		t.Fatal(err)
	}
	filed, late := mine.Repo, read(second)
	for _, readErr := range []error{nil, errGkmGroupUnformed, ErrGkmKeyMissing, errors.New("evs is away")} {
		if err := mine.renewRepo(ctx, first.vault, readErr); err != readErr || mine.Repo != filed {
			t.Errorf("a read that ended with %v gave the set repo %s in place of %s: %v", readErr, mine.Repo, filed, err)
		}
	}
	abandoned := fmt.Errorf("%w: %w", errDeviceSealRepoAbandoned, ErrGkmKeyMissing)
	if err := mine.renewRepo(ctx, first.vault, abandoned); !errors.Is(err, errDeviceSealConflict) || mine.Repo == filed {
		t.Fatalf("a repo nobody makes was kept: %v", err)
	}
	if err := late.renewRepo(ctx, second.vault, abandoned); !errors.Is(err, ErrMailStoreConflict) {
		t.Fatalf("a second device gave the set a third repo: %v", err)
	}
	standing := read(second)
	if standing.Repo != mine.Repo {
		t.Fatalf("one device publishes to %s and the other to %s", mine.Repo, standing.Repo)
	}
	if err := standing.claimShares(ctx, second.vault, testMailVaultOtherId); err != nil {
		t.Errorf("the claim on the first repo's shares held up the second's: %v", err)
	}
	placed := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED}
	if err := standing.renewRepo(ctx, second.vault, placed); !errors.Is(err, errDeviceSealConflict) || standing.Repo == mine.Repo {
		t.Errorf("an id another creator holds was kept: %v", err)
	}
}

// The receipt says that a set stood in the repo, or that a device was about to write the first: the repo was made, so a
// store that does not have it now lost it for a while, and a set in another repo would begin at a version no receiver
// takes.
func TestMailBlockKeepsARepoThatWasRead(t *testing.T) {
	ctx := t.Context()
	abandoned := fmt.Errorf("%w: %w", errDeviceSealRepoAbandoned, ErrGkmKeyMissing)
	placed := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED}
	for _, row := range []struct {
		what string
		read func(publication *mailBlockPublication)
	}{
		{what: "a set of version 3", read: func(publication *mailBlockPublication) { publication.Version = 3 }},
		{what: "the marks' key", read: func(publication *mailBlockPublication) {
			publication.MarkKey = bytes.Repeat([]byte{7}, mailBlockKeySize)
		}},
	} {
		device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
		publication, err := device.vault.blockPublication(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		repo := publication.Repo
		row.read(publication)
		if err := publication.save(ctx, device.vault); err != nil {
			t.Fatal(err)
		}
		for _, readErr := range []error{abandoned, placed} {
			if err := publication.renewRepo(ctx, device.vault, readErr); err != readErr {
				t.Errorf("beside %s, a read that ended with %v answered %v", row.what, readErr, err)
			}
		}
		standing, err := device.vault.blockPublication(ctx, false)
		if err != nil || standing.Repo != repo || publication.Repo != repo {
			t.Errorf("beside %s, the set moved from %s to %s: %v", row.what, repo, standing.Repo, err)
		}
	}
}

// The set's repo is shared with a receiver only once it reads: a share of one that nobody makes stays in the log for good.
// A receiver that departed loses its share whether the repo reads or not.
func TestMailBlockSharesOnlyARepoThatReads(t *testing.T) {
	member, receiver, departed, repo := NewId(), NewId(), NewId(), NewId()
	abandoned := fmt.Errorf("%w: %w", errDeviceSealRepoAbandoned, ErrGkmKeyMissing)
	for _, row := range []struct {
		what    string
		devices []Id
		shares  []aclRepoShare
		readErr error
		want    []string
	}{
		{what: "a repo nobody makes", devices: []Id{receiver}, readErr: abandoned, want: []string{"read"}},
		{what: "a repo that reads", devices: []Id{receiver}, want: []string{"read", "claim", "share"}},
		{what: "a repo with nobody to share with"},
		{what: "a departed receiver", shares: []aclRepoShare{{subject: departed, valid: true}}, readErr: abandoned, want: []string{"claim", "revoke"}},
		{what: "a departed receiver beside a new one", devices: []Id{receiver}, shares: []aclRepoShare{{subject: departed, valid: true}},
			readErr: abandoned, want: []string{"read", "claim", "revoke"}},
	} {
		state := &AclState{repos: map[Id]*aclRepoState{repo: {
			kind: protocol.RepoKind_REPO_KIND_SECRET, ownerId: member, shares: row.shares,
			row: &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_SECRET, OwnerMemberId: member.Bytes()},
		}}}
		steps := []string{}
		binding := &MailBinding{FileStatement: func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
			step, known := map[bridge.SignedType]string{bridge.SignedType_SIGNED_EVS_SHARE: "share", bridge.SignedType_SIGNED_REPO_REVOKE: "revoke"}[kind]
			if !known {
				t.Errorf("%s: a statement %v was filed", row.what, kind)
			}
			steps = append(steps, step)
			return nil
		}}
		reads := func() error { steps = append(steps, "read"); return row.readErr }
		claim := func() error { steps = append(steps, "claim"); return nil }
		var want error
		if 0 < len(row.devices) {
			want = row.readErr
		}
		if err := mailBlockShares(t.Context(), binding, state, member, repo, row.devices, reads, claim); err != want {
			t.Errorf("%s answered %v", row.what, err)
		}
		if !slices.Equal(steps, row.want) {
			t.Errorf("%s: the steps were %v, not %v", row.what, steps, row.want)
		}
	}
}
