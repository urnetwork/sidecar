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
		Tier: enclaveTierPro, Provider: EnclaveProviderCathedral, Label: "none", Shape: "cpu-2",
		MonthlyNanoUsd: 24_000_000_000, ReserveNanoUsd: 5_600_000_000, ReserveFunded: true,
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
