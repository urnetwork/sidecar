//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The network's indexer enclave from the shipped source, over scripted reads: what its quote counts and prices, what
// refuses one, and the one key a signed-in person makes for it.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sign-in beside the device, scripted.
type testEnclaveIndexerKeys struct {
	away error
	// The commands it ran.
	ran []*AdminCommand
}

// Records the command and answers a key, or that the sign-in is away.
func (self *testEnclaveIndexerKeys) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	if self.away != nil {
		return nil, self.away
	}
	self.ran = append(self.ran, command)
	return json.Marshal(&enclaveAuthKeyResult{AuthKey: testAuthKeyBearer()})
}

// The source of a Team's device whose member is signed in, on a catalog with both of the indexer's rooms.
type testEnclaveIndexerSource struct {
	*testEnclaveBrokerSource
	keys      *testEnclaveIndexerKeys
	plan      string
	groups    map[Id]bool
	groupErr  error
	groupRead int
	free      int64
}

// A broker's source on a Team, its sign-in scripted and its shapes the test's.
func newTestEnclaveIndexerSource(t *testing.T) *testEnclaveIndexerSource {
	t.Helper()
	test := &testEnclaveIndexerSource{testEnclaveBrokerSource: newTestEnclaveBrokerSource(t), keys: &testEnclaveIndexerKeys{},
		plan: enclaveTierTeam, free: math.MaxInt64}
	test.shapes = []*EnclaveShape{
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-1", HourNanoUsd: 6_000_000},
		{Provider: EnclaveProviderCathedral, ShapeId: "cpu-2s", HourNanoUsd: 12_000_000},
	}
	source := test.enclaveBrokerSource
	source.indexerKeys = test.keys
	source.tier = func(context.Context) (string, error) { return test.plan, nil }
	source.groupInboxes = func(context.Context) (map[Id]bool, error) {
		test.groupRead += 1
		return test.groups, test.groupErr
	}
	source.available = func(context.Context) (int64, error) { return test.free, nil }
	return test
}

// §48.14, §48.13: the room is the one the network's mailboxes need, a member's each and a group's each, at the catalog's
// hour, its average month and the exact 30 days it reserves, and it says whether the balance holds them.
func TestEnclaveIndexerQuoteCountsTheMailboxes(t *testing.T) {
	test := newTestEnclaveIndexerSource(t)
	ctx := t.Context()
	members := len(test.net.log.State().MemberIds())
	want := EnclaveIndexerQuote{Tier: enclaveTierTeam, Provider: EnclaveProviderCathedral, Shape: "cpu-1", MailboxCount: members,
		MonthlyNanoUsd: 730 * 6_000_000, HourNanoUsd: 6_000_000, ReserveNanoUsd: 720 * 6_000_000, ReserveFunded: true, PinnedHost: true,
		Disclosure: "enclave:cathedral"}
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
	if launch, err := test.Quote(ctx, review); err != nil || launch != (EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, HourNanoUsd: 12_000_000, NeedsKey: true}) {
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

// §11.10, §5.4: nothing is quoted that could not be finished or is not known: no way to a key, a Community network's store, a
// plan or mail config that does not read, a room nobody sells, and another network.
func TestEnclaveIndexerQuoteRefusesWhatItCannotFinish(t *testing.T) {
	ctx := t.Context()
	for name, refusal := range map[string]struct {
		change func(*testEnclaveIndexerSource)
		want   error
		// Whether a launch's own terms are refused too.
		launch bool
	}{
		"no way to a key":   {change: func(test *testEnclaveIndexerSource) { test.indexerKeys = nil }, want: ErrEnclaveIndexerUnavailable, launch: true},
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

// §11.7 step 7: the signed-in person makes a tagged key only for the enclave this device's config has admitted as the
// indexer. The device mints none itself, and an agents' enclave gets none.
func TestEnclaveIndexerKeyIsForTheAdmittedIndexer(t *testing.T) {
	test := newTestEnclaveIndexerSource(t)
	ctx := t.Context()
	indexerId := testConfigId("indexer enclave")
	command, err := EnclaveIndexerKeyCommand(indexerId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := test.RunAdminCommand(ctx, command); !errors.Is(err, ErrSidecarGateDenied) || answer != nil {
		t.Errorf("a key before the admission: %v", err)
	}
	agents, err := EnclaveIndexerKeyCommand(test.enclaveId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := test.RunAdminCommand(ctx, agents); !errors.Is(err, ErrSidecarGateDenied) || answer != nil {
		t.Errorf("a tagged key for an agents' enclave: %v", err)
	}
	incarnation := test.net.incarnation("indexer incarnation")
	test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.indexerEnclaveAdmission(incarnation, indexerId))
	answer, err := test.RunAdminCommand(ctx, command)
	result := &enclaveAuthKeyResult{}
	if err != nil || json.Unmarshal(answer, result) != nil || result.AuthKey != testAuthKeyBearer() || len(test.keys.ran) != 1 || test.keys.ran[0] != command {
		t.Fatalf("the admitted indexer's key: %v, %d commands ran", err, len(test.keys.ran))
	}
	reversed := &enclaveAuthKeyRequest{}
	if err := json.Unmarshal(command.Body, reversed); err != nil {
		t.Fatal(err)
	}
	reversed.Tags[0], reversed.Tags[1] = reversed.Tags[1], reversed.Tags[0]
	body, err := json.Marshal(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := test.RunAdminCommand(ctx, &AdminCommand{Method: command.Method, Path: command.Path, Body: body}); err == nil || answer != nil {
		t.Error("tags in another order made a key")
	}
	test.keys.away = ErrEnclaveKeyUnanswered
	if answer, err := test.RunAdminCommand(ctx, command); !errors.Is(err, ErrEnclaveKeyUnanswered) || answer != nil {
		t.Errorf("a key nobody made: %v", err)
	}
	if len(test.keys.ran) != 1 || len(test.minted) != 0 {
		t.Errorf("%d commands ran and the device minted %d keys", len(test.keys.ran), len(test.minted))
	}
}
