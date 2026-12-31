//go:build pagestack_member && !js && !sidecar_http && !ios_extension

package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// Playwright stages the real key-origin Worker. This companion serves only on loopback.
// It holds the fixture owner's signing key. The browser enrolls with its own key.
func TestStagedBrowserMemberServices(t *testing.T) {
	ready := os.Getenv("PAGESTACK_MEMBER_READY")
	if ready == "" {
		t.Skip("started by the signed browser fixture")
	}
	ctx := t.Context()
	world, domain, servicePush := newStagedBrowserWorld(t)
	api, err := world.Api()
	if err != nil {
		t.Fatal(err)
	}
	engineSettings := enginenet.DefaultEnginesSettings()
	engineSettings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, world, engineSettings)
	network, member := sidecar.NewId(), sidecar.NewId()
	api.SetPersonalOwner(network, member)
	// A read-only vault reader must land its signed read receipt before decrypting.
	// FakeQuota's empty tier has zero receipts; provision the ordinary daily allowance.
	world.Fakes().Quota.SetLimits(connect.Id(network), &sidecar.QuotaLimits{
		Tier: "pro", Limits: map[string]int64{"evs_read_receipts_per_repo_day": 256},
	})
	host, err := world.StartInstance("staged browser approver", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Close)
	owner, err := host.AddSidecarIn(network, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: owner, Gkm: keys, OwnerMemberId: member}, nil); err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(owner, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("owner has no follower")
	}
	config, err := follower.WaitStanding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(owner)
	if err != nil {
		t.Fatal(err)
	}
	record, err := owner.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.BindMemberReplica(config, evs); err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	// The owner's follower makes its person's vault by itself. Were one made here too, there would be two whenever the
	// follower is first. evs tells it a look later that the vault takes writes, and what it writes before then waits in its spool.
	for err := record.VaultReady(); err != nil; err = record.VaultReady() {
		if ctx.Err() != nil {
			t.Fatalf("the vault takes no captures: %v", err)
		}
		// that look is planned by the network's clock, which nobody else moves before a browser comes
		testPassStep(ctx, world.Clock(), max(0, time.Since(world.Clock().Now())))
	}
	if err := engines.Sync(ctx, network); err != nil {
		t.Fatal(err)
	}
	acl, err := config.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	vaults := slices.DeleteFunc(acl.RepoIds(), func(repoId sidecar.Id) bool {
		return acl.Repo(repoId).GetKind() != protocol.RepoKind_REPO_KIND_VAULT
	})
	if len(vaults) != 1 {
		t.Fatalf("the owner has %d vaults", len(vaults))
	}
	vault := vaults[0]
	note := "The first signed note in this browser fixture."
	refs, err := record.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true, Body: &protocol.CoordinationBody{Text: note}})
	if err != nil || len(refs) != 1 || refs[0].Spooled || refs[0].LogId != vault {
		t.Fatalf("fixture note did not enter the vault: %v", err)
	}
	if err := record.Land(ctx, refs); err != nil {
		t.Fatal(err)
	}
	// Once a directory exists, coordination notes route there. This note belongs to the owner's vault.
	directory, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: owner, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_DIRECTORY})
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	dirClient, err := owner.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	cards, err := sidecar.NewDirectoryEvsCards(&sidecar.DirectoryEvsCardsArgs{Client: evs})
	if err != nil {
		t.Fatal(err)
	}
	dirClient.Bind(cards, func() sidecar.DirectoryAuthView { return sidecar.NewDirectoryAuthView(config.State()) })
	const description = "Shared test description"
	// a directory is of format 2 from its creation, so the announcement is the repo's own file there, pushed by the time
	// this returns, and no entry of the record
	announcement, err := dirClient.AnnounceRepo(ctx, &sidecar.DirectoryRepoAnnounceArgs{RepoId: vault, Description: description})
	if err != nil {
		t.Fatalf("fixture directory announcement: %v", err)
	}
	if announcement.Entry != nil {
		t.Fatal("the fixture's directory announcement is an entry of the record, not the repo's file")
	}

	identity := owner.Identity()
	servicePush.BindSidecar(connect.Id(identity.SidecarId), connect.Id(identity.ClientId))
	push, err := world.HintWriter()
	if err != nil {
		t.Fatal(err)
	}
	_, hints, err := testUrClientsOf(owner).intake()
	if err != nil {
		t.Fatal(err)
	}
	// Deliver the service's own notices to the subscribed stock writer. ReaderWraps are created by
	// its ordinary handler after the new browser publishes a ReaderKey and asks for a missing wrap.
	servicePush.forward(t, func(ctx context.Context, clientId connect.Id, hint *sidecar.ClientHint) error {
		_, err := push.HintClient(ctx, clientId, hint)
		return err
	}, func(clientId connect.Id, h *sidecar.ClientHint) bool {
		if clientId != connect.Id(identity.ClientId) {
			return false
		}
		if h.Topic == sidecar.PushTopicGkm || strings.HasPrefix(h.Topic, sidecar.PushTopicGkmGroupPrefix) {
			hints.Receive(sidecar.PushNotice{Topic: h.Topic, Version: h.Version, Kind: h.Kind, Hint: h.Body})
		}
		return true
	})
	services := newStagedBrowserServices(world, api, domain, network, member, identity.ClientId)
	finish := make(chan struct{})
	var finishOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		services.advance()
		if r.Method == "POST" && r.URL.Path == "/finish" {
			finishOnce.Do(func() { close(finish) })
			return
		}
		if r.Method == "POST" && r.URL.Path == "/approve" {
			var p struct {
				SidecarID sidecar.Id
				Safety    string
				Mode      string
			}
			if json.NewDecoder(r.Body).Decode(&p) != nil {
				w.WriteHeader(400)
				return
			}
			if p.Mode == "" {
				p.Mode = sidecar.BrowserAdmissionPage
			}
			if p.Mode != sidecar.BrowserAdmissionPage &&
				(p.Mode != sidecar.BrowserAdmissionMemberPage || os.Getenv("PAGESTACK_MEMBER_DEVICE") != "1") {
				w.WriteHeader(400)
				return
			}
			preview, err := owner.PreviewBrowserAdmission(r.Context(), p.SidecarID, sidecar.BrowserAdmissionTerms{Mode: p.Mode})
			if err != nil || sidecar.FormatSafetyNumber(preview.SafetyNumber) != p.Safety {
				w.WriteHeader(403)
				return
			}
			clientId := services.browser()
			servicePush.BindSidecar(connect.Id(p.SidecarID), connect.Id(clientId))
			if err = owner.ConfirmBrowserAdmission(r.Context(), p.SidecarID, *preview, nil); err != nil {
				t.Logf("owner confirmation: %v", err)
				w.WriteHeader(503)
				return
			}
			if err = engines.Sync(r.Context(), network); err != nil {
				t.Logf("gate sync: %v", err)
				w.WriteHeader(503)
				return
			}
			// FakeApi stores the real signed entries. Notify both replicas of the
			// API's tip, including OwnerConfirm, as the team publisher does.
			tip, err := api.Tip(r.Context(), network)
			if err != nil || tip == nil {
				w.WriteHeader(503)
				return
			}
			config.ReceiveNotice(sidecar.PushNotice{Topic: sidecar.PushTopicTeam, Version: tip.GetVersion()})
			if _, err := push.HintClient(r.Context(), connect.Id(clientId), &sidecar.ClientHint{
				Topic: sidecar.PushTopicTeam, Version: tip.GetVersion(),
			}); err != nil {
				t.Logf("team hint: %v", err)
				w.WriteHeader(503)
				return
			}
			state, err := config.WaitFor(r.Context(), tip.GetVersion())
			if err != nil || state.SidecarRow(p.SidecarID).GetOwnerConfirmedAt() == 0 ||
				!slices.Contains(state.RepoReadersAt(vault, world.Clock().Now()), p.SidecarID) {
				t.Logf("writer has no verified browser consent for the fixture vault: %v", err)
				w.WriteHeader(503)
				return
			}
			stagedBrowserReply(w, map[string]bool{"approved": true})
			return
		}
		services.serve(w, r)
	}))
	t.Cleanup(func() {
		server.CloseClientConnections()
		server.Close()
	})
	info, err := json.Marshal(map[string]string{
		"backend": server.URL, "network": network.String(), "member": member.String(), "vault": vault.String(),
		"directory": directory.String(), "description": description, "entry": refs[0].EntryId.String(), "note": note, "code": services.code,
	})
	if err != nil {
		t.Fatal(err)
	}
	stagedBrowserReady(t, ready, info)
	select {
	case <-ctx.Done():
		t.Fatalf("fixture canceled: %v", ctx.Err())
	case <-finish:
	}
}
