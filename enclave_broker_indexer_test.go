//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The network's indexer enclave from the shipped source, over scripted reads: what its quote counts and prices, what
// refuses one, and the one key its device asks for.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The source of a Team's device, on a price list with both of the indexer's rooms.
type testEnclaveIndexerSource struct {
	*testEnclaveBrokerSource
	plan      string
	groups    map[Id]bool
	groupErr  error
	groupRead int
	free      int64
	// the indexer's keys asked for, by enclave and incarnation, and whether api refuses one
	asked  []string
	askErr error
}

// A broker's source on a Team, its key route scripted and its shapes the test's.
func newTestEnclaveIndexerSource(t *testing.T) *testEnclaveIndexerSource {
	t.Helper()
	test := &testEnclaveIndexerSource{testEnclaveBrokerSource: newTestEnclaveBrokerSource(t),
		plan: enclaveTierTeam, free: math.MaxInt64}
	test.shapes = []*EnclaveShape{
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-1", HourNanoUsd: 6_000_000},
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2s", HourNanoUsd: 12_000_000},
	}
	source := test.enclaveBrokerSource
	source.mintIndexer = func(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error) {
		if test.askErr != nil {
			return nil, test.askErr
		}
		test.asked = append(test.asked, fmt.Sprintf("%s %d %s", enclaveId, incarnation, lifetime))
		return ParseAuthKey(testAuthKeyBearer(), DefaultAuthKeySettings())
	}
	source.tier = func(context.Context) (string, error) { return test.plan, nil }
	source.groupInboxes = func(context.Context) (map[Id]bool, error) {
		test.groupRead += 1
		return test.groups, test.groupErr
	}
	source.available = func(context.Context) (int64, error) { return test.free, nil }
	return test
}

// §48.14, §48.13: the room is the one the network's mailboxes need, a member's each and a group's each, at the price list's
// hour, its average month and the exact 30 days it reserves, and it says whether the balance holds them.
func TestEnclaveIndexerQuoteCountsTheMailboxes(t *testing.T) {
	test := newTestEnclaveIndexerSource(t)
	ctx := t.Context()
	members := len(test.net.log.State().MemberIds())
	want := EnclaveIndexerQuote{Tier: enclaveTierTeam, Provider: EnclaveProviderCathedral, Shape: "cpu-1", MailboxCount: members,
		MonthlyNanoUsd: 730 * 6_000_000, HourNanoUsd: 6_000_000, ReserveNanoUsd: 720 * 6_000_000, ReserveFunded: true, PinnedHost: true,
		Disclosure: test.device.enclaveDisclosureLine(EnclaveProviderCathedral)}
	if want.Disclosure == "" {
		t.Fatal("the person is told nothing of who holds the machine")
	}
	if quote, err := test.QuoteIndexer(ctx, test.net.networkId, true); err != nil || quote != want {
		t.Fatalf("a team with no mail config yet: %+v, %v", quote, err)
	}
	if test.groupRead != 0 {
		t.Error("the quote read the mail config of a network that has none")
	}

	repoId := testConfigId("mailcfg")
	test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: test.net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG,
	})
	test.groups = map[Id]bool{}
	for index := len(test.groups); members+len(test.groups) < 5; index += 1 {
		test.groups[testConfigId("group "+string(rune('a'+index)))] = true
	}
	if quote, err := test.QuoteIndexer(ctx, test.net.networkId, true); err != nil || quote.MailboxCount != 5 || quote.Shape != "cpu-1" {
		t.Fatalf("five mailboxes: %+v, %v", quote, err)
	}
	test.groups[testConfigId("the sixth mailbox")] = true
	test.free = 720*12_000_000 - 1
	quote, err := test.QuoteIndexer(ctx, test.net.networkId, true)
	if err != nil || quote.MailboxCount != 6 || quote.Shape != "cpu-2s" || quote.HourNanoUsd != 12_000_000 || quote.ReserveNanoUsd != 720*12_000_000 || quote.ReserveFunded {
		t.Fatalf("six mailboxes and a balance a nano-dollar short: %+v, %v", quote, err)
	}
	// a declined reserve holds nothing, whatever the balance
	if quote, err := test.QuoteIndexer(ctx, test.net.networkId, false); err != nil || !quote.ReserveOptOut || quote.ReserveNanoUsd != 0 {
		t.Fatalf("without a reserve: %+v, %v", quote, err)
	}

	review := EnclaveLaunchReview{EnclaveId: test.enclaveId, Provider: EnclaveProviderCathedral, Shape: "cpu-2s", Role: "indexer", Incarnation: 1}
	if launch, err := test.Quote(ctx, review); err != nil || launch != (EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, HourNanoUsd: 12_000_000}) {
		t.Fatalf("the launch's own terms: %+v, %v", launch, err)
	}
	// the indexer has no SSH server, so a device that could not read a host key still launches one
	test.unready = ErrSshDeviceKeyRefused
	if _, err := test.Quote(ctx, review); err != nil {
		t.Errorf("an indexer asked for this device's SSH key: %v", err)
	}
	if image, err := test.RoomImage(ctx, review); err != nil || image.Version != "current" {
		t.Errorf("the indexer's image: %+v, %v", image, err)
	}
}

// §11.10, §5.4: nothing is quoted that could not be finished or is not known: a Community network's store, a plan or mail config that does not read, a room nobody sells, and another network.
func TestEnclaveIndexerQuoteRefusesWhatItCannotFinish(t *testing.T) {
	ctx := t.Context()
	for name, refusal := range map[string]struct {
		change func(*testEnclaveIndexerSource)
		want   error
		// Whether a launch's own terms are refused too.
		launch bool
	}{
		"a Community store": {change: func(test *testEnclaveIndexerSource) { test.plan = storageTierCommunity }, want: ErrEnclaveIndexerUnavailable},
		"an unknown plan":   {change: func(test *testEnclaveIndexerSource) { test.plan = "" }, want: ErrEnclaveIndexerUnavailable},
		"a plan api did not answer": {change: func(test *testEnclaveIndexerSource) {
			test.tier = func(context.Context) (string, error) { return "", errors.New("api is away") }
		}, want: ErrEnclaveIndexerUnavailable},
		"unread mail config": {change: func(test *testEnclaveIndexerSource) {
			repoId := testConfigId("unread mailcfg")
			test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
				Header: test.net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG,
			})
			test.groupErr = ErrMailConfigNotSynced
		}, want: ErrMailConfigNotSynced},
		"no such room":   {change: func(test *testEnclaveIndexerSource) { test.shapes = test.shapes[1:] }, want: ErrEnclaveShapeUnoffered, launch: true},
		"no pinned room": {change: func(test *testEnclaveIndexerSource) { test.line = "" }, want: ErrEnclaveNoProvider, launch: true},
	} {
		test := newTestEnclaveIndexerSource(t)
		refusal.change(test)
		if quote, err := test.QuoteIndexer(ctx, test.net.networkId, true); !errors.Is(err, refusal.want) || quote != (EnclaveIndexerQuote{}) {
			t.Errorf("%s: quoted %+v, %v", name, quote, err)
		}
		_, err := test.Quote(ctx, EnclaveLaunchReview{EnclaveId: test.enclaveId, Provider: EnclaveProviderCathedral, Shape: "cpu-1", Role: "indexer", Incarnation: 1})
		if refusal.launch != errors.Is(err, refusal.want) {
			t.Errorf("%s: a launch's terms: %v", name, err)
		}
	}
	test := newTestEnclaveIndexerSource(t)
	if _, err := test.QuoteIndexer(ctx, testConfigId("another network"), true); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Errorf("another network: %v", err)
	}
	stored := EnclaveLaunchReview{EnclaveId: test.enclaveId, Provider: EnclaveProviderCathedral, Shape: "cpu-1", Role: "indexer", Incarnation: 1, Store: true}
	if _, err := test.Quote(ctx, stored); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Errorf("an indexer that holds the store: %v", err)
	}
	if _, err := test.RoomImage(ctx, stored); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Errorf("an image for one that holds the store: %v", err)
	}
}

// §11.7 step 7, owner decision 1499: the device asks for a key only for the enclave its config has admitted as the
// indexer, by its enclave and incarnation, also from a source that wraps this one. An agents' enclave and one that was let
// go get none, and the general command makes no tagged key.
func TestEnclaveIndexerKeyIsForTheAdmittedIndexer(t *testing.T) {
	test := newTestEnclaveIndexerSource(t)
	ctx, lifetime := t.Context(), DefaultEnclaveSettings().AuthKeyDuration
	indexerId := testConfigId("indexer enclave")
	refused := func(name string, enclaveId Id) {
		t.Helper()
		if key, err := test.MintIndexerKey(ctx, enclaveId, 1, lifetime); key != nil || !errors.Is(err, ErrSidecarGateDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused("a key before the admission", indexerId)
	refused("a key for an agents' enclave", test.enclaveId)
	refused("a key for no enclave", Id{})
	incarnation := test.net.incarnation("indexer incarnation")
	test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.indexerEnclaveAdmission(incarnation, indexerId))
	key, err := test.MintIndexerKey(ctx, indexerId, 3, lifetime)
	if err != nil || key.Bearer() != testAuthKeyBearer() || !slices.Equal(test.asked, []string{fmt.Sprintf("%s 3 %s", indexerId, lifetime)}) {
		t.Fatalf("the admitted indexer's key: %v, asked %v", err, test.asked)
	}
	key.Erase()
	// the skill imports' source stands in front of this one in every app
	wrapped, err := NewProgramImportRooms(&ProgramImportRoomsArgs{Settings: DefaultProgramImportRoomsSettings(), Device: test.device, Source: test.enclaveBrokerSource,
		Image: func() *ProgramImportRoomsImage { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	minter, ok := enclaveIndexerKeyMinterOf(wrapped)
	if !ok {
		t.Fatal("the skill imports' source hides the way to the indexer's key")
	}
	if key, err := minter.MintIndexerKey(ctx, indexerId, 3, lifetime); err != nil || len(test.asked) != 2 {
		t.Fatalf("through the skill imports' source: %v, asked %v", err, test.asked)
	} else {
		key.Erase()
	}
	command := &AdminCommand{Method: enclaveAuthKeyMethod, Path: enclaveAuthKeyPath, Body: []byte(`{"duration_seconds":900,"max_uses":1,"tags":["tag:enclave"]}`)}
	if answer, err := test.RunAdminCommand(ctx, command); answer != nil || !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a tagged key by the general command: %v", err)
	}
	test.askErr = errors.New("api is away")
	if key, err := test.MintIndexerKey(ctx, indexerId, 3, lifetime); key != nil || !errors.Is(err, test.askErr) {
		t.Errorf("a key nobody made: %v", err)
	}
	test.askErr = nil
	test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		test.net.revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	refused("a key after its revocation", indexerId)
	if len(test.asked) != 2 || len(test.minted) != 0 {
		t.Errorf("asked %v, and the device minted %d keys of its own", test.asked, len(test.minted))
	}
}
