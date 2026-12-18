//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The owner's actual signed config, a local quote and no provider calls.
func testIndexerSetup(t *testing.T) (*testEnclaveNet, *EnclaveIndexer, *EnclaveIndexerQuote) {
	t.Helper()
	net := newTestEnclaveNet(t)
	clock := newMailReceiverTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	quote := &EnclaveIndexerQuote{
		Tier: enclaveTierPro, Provider: EnclaveProviderCathedral, Shape: "cpu-1", MailboxCount: 5,
		MonthlyNanoUsd: 4_380_000_000, HourNanoUsd: 6_000_000, ReserveNanoUsd: 4_320_000_000, ReserveFunded: true,
		PinnedHost: true, Disclosure: "An indexer on the dedicated host.",
	}
	return net, &EnclaveIndexer{
		DeviceId: net.owner.sidecarId, Clock: clock,
		State: func() (*ConfigState, error) { return net.log.State(), nil },
		Quote: func(context.Context) (EnclaveIndexerQuote, error) { return *quote, nil },
	}, quote
}

// The choices shown depend on the tier, provider, reserve and current
// actor. The person's own cloud never asks for a network reserve.
func TestIndexerSetupOfferedOnlyWhereAllowed(t *testing.T) {
	net, setup, quote := testIndexerSetup(t)
	ctx := t.Context()
	offer, err := setup.Offer(ctx)
	if err != nil || offer.Store || offer.CreditFirst || !strings.Contains(offer.MailAccess, "password reset") ||
		!strings.Contains(offer.Interruption, "reserve") {
		t.Fatal("Pro offer", offer, err)
	}
	quote.ReserveFunded = false
	if offer, err := setup.Offer(ctx); err != nil || !offer.CreditFirst {
		t.Fatal("unfunded reserve", offer, err)
	}
	quote.Tier = storageTierCommunity
	if _, err := setup.Offer(ctx); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("Community without a persistent disk", err)
	}
	quote.PersistentVolume = true
	if offer, err := setup.Offer(ctx); err != nil || !offer.Store {
		t.Fatal("missing Community store", offer, err)
	}
	quote.PinnedHost = false
	if _, err := setup.Offer(ctx); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("unverified host", err)
	}
	quote.Provider, quote.OwnAccount, quote.ReserveNanoUsd = EnclaveProviderGcp, true, 0
	quote.Label = "AP"
	if _, err := setup.Offer(ctx); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("brokered shape on a personal cloud", err)
	}
	quote.Shape = "cpu-2"
	if offer, err := setup.Offer(ctx); err != nil || offer.CreditFirst || strings.Contains(offer.Interruption, "reserve") {
		t.Fatal("personal cloud offer", offer, err)
	}
	setup.DeviceId = net.sponsorDevice.sidecarId
	if _, err := setup.Offer(ctx); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("ordinary member offered network setup", err)
	}
}

// The owner explicitly approves one offer. The device posts a real sealed
// IndexerSet only after the provider's admission, then a second offer is gone.
func TestIndexerSetupAndTeamNotice(t *testing.T) {
	net, setup, quote := testIndexerSetup(t)
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: testConfigId("team record").Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD})
	})
	quote.Tier = enclaveTierTeam
	ctx := t.Context()
	review, err := setup.Offer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	host := net.incarnation("new indexer")
	created := 0
	setup.Create = func(ctx context.Context, offer EnclaveIndexerOffer, role protocol.EnclaveRole) (Id, error) {
		created++
		if role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || offer != *review {
			t.Fatal("created another role or on different terms")
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(host, offer.EnclaveId))
		return host.sidecarId, nil
	}
	key := testConfigSealKey(3)
	setup.Services = ConfigIndexerServicesOpener(func(uint64) *EvsRepoKey { return key })
	setup.Designate = func(ctx context.Context, designation *IndexerDesignation, origin SidecarActOrigin, check SidecarPresenceCheck) error {
		if designation.EnclaveId == nil || *designation.EnclaveId != review.EnclaveId || origin != SidecarActConfirmed ||
			designation.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK || designation.Store ||
			!slices.Contains(designation.Services, protocol.IndexerService_INDEXER_SERVICE_SEARCH) {
			t.Fatal("wrong designation", designation)
		}
		statement := net.sealedIndexerSet(host, designation.Scope, key, designation.Services...)
		statement.SidecarId, statement.EnclaveId = nil, designation.EnclaveId.Bytes()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, statement)
		return nil
	}
	if err := setup.Setup(ctx, *review, SidecarActUnconfirmed, nil); err == nil || created != 0 {
		t.Fatal("created without a person", err)
	}
	quote.MonthlyNanoUsd++
	if err := setup.Setup(ctx, *review, SidecarActConfirmed, nil); err == nil || created != 0 {
		t.Fatal("changed terms", err)
	}
	quote.MonthlyNanoUsd--
	if err := setup.Setup(ctx, *review, SidecarActConfirmed, nil); err != nil || created != 1 {
		t.Fatal("approved setup", err, created)
	}
	if _, err := setup.Offer(ctx); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("a second network indexer was offered")
	}
	notice, err := net.log.State().IndexerNotice(time.UnixMilli(net.timeMs), DefaultEnclaveSettings(), setup.Services,
		func(enclaveId Id) (string, string, error) {
			if enclaveId != review.EnclaveId {
				t.Fatal("looked up an unrelated provider")
			}
			return quote.Provider, quote.Disclosure, nil
		})
	if err != nil || notice == nil || notice.SignerId != setup.DeviceId || notice.EnclaveId != review.EnclaveId ||
		notice.ReadAt.Sub(notice.Designated) != 24*time.Hour || notice.Disclosure != review.Quote.Disclosure ||
		notice.MailAccess != review.MailAccess {
		t.Fatal("the immediate notice", notice, err)
	}
}

// QD-1963 keeps Cathedral's warning independent of the two brokered shapes.
// A claim of per-enclave attestation must not reach the approval prompt.
func TestIndexerSetupCathedralHasNoTrustLabel(t *testing.T) {
	_, setup, quote := testIndexerSetup(t)
	quote.Shape = "cpu-2s"
	quote.MailboxCount = 6
	if _, err := setup.Offer(t.Context()); err != nil {
		t.Fatal("larger brokered shape", err)
	}
	for _, label := range []string{"AP", "none"} {
		quote.Label = label
		if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
			t.Fatal("Cathedral offered with label", label, err)
		}
	}
}

// The 30-day reserve is calculated from the verified hourly rate. It must
// never be substituted with the estimated calendar month or charged on opt-out.
func TestIndexerSetupExactReserveAndOptOut(t *testing.T) {
	_, setup, quote := testIndexerSetup(t)
	quote.ReserveNanoUsd = quote.MonthlyNanoUsd
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("estimate silently reserved", err)
	}
	quote.ReserveOptOut = true
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("nonzero reserve on opt-out", err)
	}
	quote.ReserveNanoUsd, quote.ReserveFunded = 0, false
	offer, err := setup.Offer(t.Context())
	if err != nil || offer.CreditFirst || !offer.Quote.ReserveOptOut || !strings.Contains(offer.Interruption, "Without a reserve") {
		t.Fatal("explicit opt-out", offer, err)
	}
	quote.ReserveOptOut = false
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("default indexer without its reserve", err)
	}
}

// The IT admin can sign heads but cannot approve a mail indexer on
// behalf of the network. The same device can do so after promotion.
func TestIndexerSetupRequiresOwnerOrAdmin(t *testing.T) {
	net, setup, _ := testIndexerSetup(t)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, ItAdmins: [][]byte{net.member.Bytes()},
	})
	setup.DeviceId = net.sponsorDevice.sidecarId
	if !net.log.State().IsConfigWriter(setup.DeviceId) {
		t.Fatal("IT admin is missing its config writer role")
	}
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("an IT admin was offered network mail setup", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{net.member.Bytes()},
	})
	if _, err := setup.Offer(t.Context()); err != nil {
		t.Fatal("an Admin was refused network mail setup", err)
	}
}

// The sixth mailbox changes the room before approval. A stale shape and
// its smaller reserve cannot slip into setup on the earlier quote.
func TestIndexerSetupShapeFollowsMailboxes(t *testing.T) {
	_, setup, quote := testIndexerSetup(t)
	offer, err := setup.Offer(t.Context())
	if err != nil || offer.StepUp || offer.Quote.Shape != "cpu-1" {
		t.Fatal("default shape", offer, err)
	}
	quote.MailboxCount++
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("stale shape after growth", err)
	}
	quote.Shape, quote.MonthlyNanoUsd, quote.HourNanoUsd = "cpu-2s", 8_760_000_000, 12_000_000
	if _, err := setup.Offer(t.Context()); !errors.Is(err, ErrEnclaveIndexerUnavailable) {
		t.Fatal("old reserve after growth", err)
	}
	quote.ReserveNanoUsd = 8_640_000_000
	larger, err := setup.Offer(t.Context())
	if err != nil || !larger.StepUp || larger.Quote.Shape != "cpu-2s" {
		t.Fatal("larger shape", larger, err)
	}
}
