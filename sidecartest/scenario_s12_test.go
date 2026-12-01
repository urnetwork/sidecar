//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

package sidecartest

// S12 on T2 (§22.7's S12, F12; FS-83; SEARCH-M10-39). The phone searches a signed Team fixture with a
// simulated relay and verifies the completed result after losing one and then both of its own indexers.
// Its vault includes a match outside the cached partitions. The Team repo reaches the Owner's indexer
// after its notice. An ordinary negative term lets the indexer disprove a possible hit from the phone's cache.
// Paired searches compare per-device index reads and the SEARCH bodies the fixture carries.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestScenarioS12(t *testing.T) {
	RunScenario(t, &Scenario{Id: "S12", Run: s12Run}, nil)
}

// Both indexers hold the team repo and each holds a different private repo. In either arrival order the second
// indexer loses the team repo and wins its private repo, whose verified hits span two pages.
func TestRemoteSearchKeepsEachRepositoryWinner(t *testing.T) {
	ctx := t.Context()
	net := NewNet(ctx, nil)
	defer net.Close()
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	documents := map[string][]*sidecar.SearchTestDocument{}
	for _, repo := range []string{"m vault", "m mailbox", "team"} {
		count := sidecar.DefaultSearchWireSettings().HitMaxCount + 1
		if repo == "team" {
			count = 1
		}
		for i := range count {
			path := fmt.Sprintf("notes/%s/%d.md", strings.ReplaceAll(repo, " ", "-"), i)
			documents[repo] = append(documents[repo], &sidecar.SearchTestDocument{Path: path, Version: 1, Title: "Survey", Text: "harbor"})
		}
	}
	team, err := NewSearchRemoteTeam(ctx, &SearchRemoteTeamArgs{
		Tier: tier, Documents: func(repo string) []*sidecar.SearchTestDocument { return documents[repo] },
		Text: func(indexer string, repo string) sidecar.SearchTextSource {
			return &searchRemoteDocumentText{documents: documents[repo]}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer team.Close()
	desktop, nas := team.Indexers["m desktop"], team.Indexers["m nas"]
	vault, mailbox := team.RepoId("m vault"), team.RepoId("m mailbox")
	if err := desktop.Device.Engine().DropCache(&mailbox); err != nil {
		t.Fatal(err)
	}
	if err := nas.Device.Engine().DropCache(&vault); err != nil {
		t.Fatal(err)
	}
	pages, err := team.Phone.Search(ctx, &sidecar.SearchRequest{Text: "harbor", Repos: []sidecar.Id{vault, mailbox, team.RepoId("team")}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	if pages.Progress.Remote != sidecar.SearchRemoteStateAnswered {
		t.Fatalf("remote coverage %q", pages.Progress.Remote)
	}
	verifiedBy := map[string]string{}
	for _, hit := range pages.Hits {
		if hit.State == sidecar.SearchVerified {
			verifiedBy[hit.Path] = hit.By
		}
	}
	winners := map[string][]string{
		"m vault":   {desktop.SidecarId.String()},
		"m mailbox": {nas.SidecarId.String()},
		"team":      {desktop.SidecarId.String(), nas.SidecarId.String()},
	}
	for repo, indexers := range winners {
		for _, doc := range documents[repo] {
			if by := verifiedBy[doc.Path]; !slices.Contains(indexers, by) {
				t.Fatalf("%s verified by %q, want one of %v", doc.Path, by, indexers)
			}
		}
	}
}

// A world's documents as text a desktop holding a mirror reads: each document's title and body at its version.
type searchRemoteDocumentText struct {
	documents []*sidecar.SearchTestDocument
}

func (self *searchRemoteDocumentText) SearchDocuments(ctx context.Context, request *sidecar.SearchTextRequest) ([]*sidecar.IndexDocument, bool, error) {
	for _, document := range self.documents {
		if document.Path != string(request.Name) || document.Version != request.Version {
			continue
		}
		found := &sidecar.IndexDocument{Kind: sidecar.IndexDocFile, Name: []byte(document.Path), Version: document.Version, ByteCount: uint64(len(document.Title) + len(document.Text))}
		// §11.14's field numbers: 4 the title, 5 the body
		found.Fields[4] = []byte(document.Title)
		found.Fields[5] = []byte(document.Text)
		return []*sidecar.IndexDocument{found}, true, nil
	}
	return nil, false, nil
}

func s12Run(ctx context.Context, run *ScenarioRun) error {
	tier, err := run.Net.AdmissionTier()
	if err != nil {
		return err
	}
	query := run.CanaryText("search query")
	otherQuery := run.CanaryText("second search query")
	excluded := &sidecar.SearchTestDocument{
		Path: "notes/m-vault/reservation.md", Version: 1, Title: "reservation", Text: otherQuery + " closed",
	}
	documents := func(repo string) []*sidecar.SearchTestDocument {
		slug := strings.ReplaceAll(repo, " ", "-")
		rows := []*sidecar.SearchTestDocument{
			{Path: "notes/" + slug + "/a.md", Version: 1, Title: query, Text: "the first of them"},
			{Path: "notes/" + slug + "/b.md", Version: 1, Title: "second", Text: "and here " + query + " again"},
			{Path: "notes/" + slug + "/c.md", Version: 1, Title: otherQuery, Text: "nothing of it"},
		}
		if repo == "m vault" {
			rows = append(rows, excluded)
		}
		return rows
	}
	archive := &sidecar.SearchTestDocument{
		Path: "notes/m-vault/archive.md", Version: 1, Title: "archive", Text: "older notes about " + query,
		Time: run.Net.Clock().Now().Add(-120 * 24 * time.Hour),
	}
	phoneSettings := SearchRemotePhoneSettings()
	// Exercise the transition to another indexer after the chosen indexer stops answering.
	phoneSettings.RemoteOwnAskCount = 1
	team, err := NewSearchRemoteTeam(ctx, &SearchRemoteTeamArgs{
		Tier: tier, Documents: documents,
		Text: func(indexer string, repo string) sidecar.SearchTextSource {
			rows := documents(repo)
			if repo == "m vault" {
				rows = append(rows, archive)
			}
			return &searchRemoteDocumentText{documents: rows}
		},
		PhoneSettings: phoneSettings,
		PhoneConditions: func() sidecar.SearchConditions {
			return sidecar.SearchConditions{Unmetered: true, Reported: true, Foreground: true}
		},
	})
	if err != nil {
		return err
	}
	defer team.Close()
	phone, vault, teamRepo := team.Id("m phone"), team.RepoId("m vault"), team.RepoId("team")
	wire := sidecar.DefaultSearchWireSettings()
	primary, alternate := team.Indexers["m desktop"], team.Indexers["m nas"]
	vaultWorld := team.Worlds["m vault"]
	partition := &sidecar.SearchTestPartition{All: true, RolledThroughDay: uint32(archive.Time.Unix() / 86400), ShardDocumentCount: 1}
	if err := vaultWorld.WriteShards(ctx, team.Id("m first"), team.Net.Clock().Now(), partition, []*sidecar.SearchTestDocument{archive}, nil); err != nil {
		return fmt.Errorf("write the vault archive: %w", err)
	}
	archiveShard, err := vaultWorld.ShardHolding(archive.Path)
	if err != nil {
		return err
	}
	for _, device := range []*sidecar.SearchTestNetworkDevice{primary.Device, alternate.Device, team.Phone.Device} {
		if err := device.Sync(ctx); err != nil {
			return fmt.Errorf("sync the vault archive: %w", err)
		}
	}
	vaultDocs := append(documents("m vault")[:2], archive)
	teamDocs := documents("team")[:2]

	search := func(label, text string, allowVaultDownload bool, repoIds ...sidecar.Id) (*SearchRemotePages, error) {
		pages, err := team.Phone.Search(ctx, &sidecar.SearchRequest{Text: text, Repos: repoIds}, 16)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if !pages.Done || pages.Progress.Waiting != "" {
			return nil, fmt.Errorf("%s: search remained incomplete after %d pages, waiting %q", label, len(pages.PageTimes), pages.Progress.Waiting)
		}
		for device, repos := range pages.Reads {
			for repo, requests := range repos {
				if len(requests) > 0 && !(allowVaultDownload && device == phone && repo == vault) {
					return nil, fmt.Errorf("%s: %s read %s from EVS during the search: %v", label, team.NameOf(device), team.RepoNameOf(repo), requests)
				}
			}
		}
		for _, call := range pages.Calls {
			if call.RequesterId != phone || call.RequestByteCount != wire.RequestByteCount ||
				(call.ReplyByteCount != 0 && call.ReplyByteCount != wire.StepByteCount) {
				return nil, fmt.Errorf("%s: unexpected SEARCH exchange to %s with %d request and %d reply bytes", label, team.NameOf(call.IndexerId), call.RequestByteCount, call.ReplyByteCount)
			}
			for _, repo := range call.RepoIds() {
				if !slices.Contains(repoIds, repo) || repo == vault && call.IndexerId != primary.SidecarId && call.IndexerId != alternate.SidecarId {
					return nil, fmt.Errorf("%s: %s received a request for %s", label, team.NameOf(call.IndexerId), team.RepoNameOf(repo))
				}
			}
		}
		return pages, nil
	}
	expected := func(repo string, indexer *SearchRemoteIndexer, docs ...*sidecar.SearchTestDocument) []s12Hit {
		hits := make([]s12Hit, 0, len(docs))
		for _, doc := range docs {
			hit := s12Hit{repo: repo, document: doc, state: sidecar.SearchPossible}
			if indexer != nil {
				hit.state, hit.by = sidecar.SearchVerified, indexer.SidecarId.String()
			} else if doc.Title == query || doc.Title == otherQuery {
				hit.state = sidecar.SearchConfirmed
			}
			hits = append(hits, hit)
		}
		return hits
	}

	// The cached searches establish the phone's starting coverage and the candidate it cannot verify.
	cache := func(label, text string, want []s12Hit) (*SearchRemotePages, error) {
		pages, err := team.Phone.captureSearch(ctx, &sidecar.SearchRequest{Text: text, Repos: []sidecar.Id{vault}, Scope: sidecar.SearchCached}, 16)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if !pages.Done || pages.Progress.Waiting != "" || len(pages.Calls) != 0 {
			return nil, fmt.Errorf("%s did not finish locally", label)
		}
		return pages, s12CheckHits(label, team, pages, want)
	}
	cached, err := cache("cached first query", query, expected("m vault", nil, vaultDocs[:2]...))
	if err != nil {
		return err
	}
	filteredQuery := otherQuery + " -closed"
	otherDoc := documents("m vault")[2]
	filteredCached, err := cache("cached second query", filteredQuery, expected("m vault", nil, otherDoc, excluded))
	if err != nil {
		return err
	}
	own, err := search("both indexers available", query, false, vault)
	if err != nil {
		return err
	}
	if s12AnsweredBy(own, alternate, vault) {
		primary, alternate = alternate, primary
	}
	if !s12AnsweredBy(own, primary, vault) {
		return fmt.Errorf("healthy search did not finish with an own indexer: %q, %v", own.Progress.Remote, own.Progress.RemoteBy)
	}
	if err := s12CheckHits("healthy", team, own, expected("m vault", primary, vaultDocs...)); err != nil {
		return err
	}

	primary.Kill()
	failover, err := search("failover", query, false, vault)
	if err != nil {
		return err
	}
	if len(failover.Calls) == 0 || failover.Calls[0].IndexerId != primary.SidecarId ||
		!errors.Is(failover.Calls[0].Err, sidecar.ErrSearchTestRemoteTimeout) || failover.Calls[0].ReplyByteCount != 0 {
		return errors.New("failover did not begin with a failed vault request to the previously selected indexer")
	}
	if !s12AnsweredBy(failover, alternate, vault) {
		return fmt.Errorf("failover did not finish with the alternate indexer: %q, %v", failover.Progress.Remote, failover.Progress.RemoteBy)
	}
	if err := s12CheckHits("failover", team, failover, expected("m vault", alternate, vaultDocs...)); err != nil {
		return err
	}
	other, err := search("different query on the alternate", filteredQuery, false, vault)
	if err != nil {
		return err
	}
	if !s12AnsweredBy(other, alternate, vault) {
		return fmt.Errorf("the second query did not finish with the alternate indexer: %q, %v", other.Progress.Remote, other.Progress.RemoteBy)
	}
	filteredHits := append(expected("m vault", alternate, otherDoc), s12Hit{
		repo: "m vault", document: excluded, state: sidecar.SearchUnmatched, by: alternate.SidecarId.String(),
	})
	if err := s12CheckHits("second query", team, other, filteredHits); err != nil {
		return err
	}
	for device, requests := range cached.Requests {
		label := team.NameOf(device)
		const syncState = "same fixture index snapshots before the download"
		if err := RequestTraceEqual(
			&RequestTrace{Label: label + " cached", SyncState: syncState, Requests: requests},
			&RequestTrace{Label: label + " cached second query", SyncState: syncState, Requests: filteredCached.Requests[device]},
			&RequestTrace{Label: label + " primary", SyncState: syncState, Requests: own.Requests[device]},
			&RequestTrace{Label: label + " alternate", SyncState: syncState, Requests: failover.Requests[device]},
			&RequestTrace{Label: label + " second query", SyncState: syncState, Requests: other.Requests[device]},
		); err != nil {
			return err
		}
	}
	firstRequests, firstReplies := failover.FrameSizes(phone, alternate.SidecarId)
	secondRequests, secondReplies := other.FrameSizes(phone, alternate.SidecarId)
	if err := FrameSizesEqual(
		&FrameSizeTrace{Label: "alternate", Kind: "same vault and indexer", Requests: firstRequests, Replies: firstReplies},
		&FrameSizeTrace{Label: "second query", Kind: "same vault and indexer", Requests: secondRequests, Replies: secondReplies},
	); err != nil {
		return err
	}

	alternate.Kill()
	fallback, err := search("vault download", query, true, vault)
	if err != nil {
		return err
	}
	if fallback.Progress.Remote != sidecar.SearchRemoteStateFallback || fallback.Progress.FallbackReason != sidecar.SearchFallbackOffline ||
		fallback.Progress.RemoteBy != nil || fallback.Progress.FetchedBytes == 0 {
		return fmt.Errorf("the unavailable indexers did not produce a vault download: state %q, reason %q, indexer %v, fetched %d bytes",
			fallback.Progress.Remote, fallback.Progress.FallbackReason, fallback.Progress.RemoteBy, fallback.Progress.FetchedBytes)
	}
	if !slices.ContainsFunc(fallback.Reads[phone][vault], func(request string) bool {
		return strings.HasPrefix(request, "evs read "+archiveShard+"@")
	}) {
		return errors.New("the phone did not download the shard holding the archived match")
	}
	if err := s12CheckHits("vault download", team, fallback, expected("m vault", nil, vaultDocs...)); err != nil {
		return err
	}

	owner := team.Indexers["owner"]
	notice, err := search("notice pending", query, false, teamRepo)
	if err != nil {
		return err
	}
	if notice.Progress.Remote != sidecar.SearchRemoteStateNotice || notice.Progress.FallbackReason != sidecar.SearchFallbackNotice ||
		notice.Progress.RemoteBy == nil || *notice.Progress.RemoteBy != owner.SidecarId ||
		slices.ContainsFunc(notice.Calls, func(call *SearchRemoteCall) bool { return call.IndexerId == owner.SidecarId }) {
		return errors.New("the Team search did not stop at the Owner's notice")
	}
	if err := s12CheckHits("notice pending", team, notice, expected("team", nil, teamDocs...)); err != nil {
		return err
	}
	ownerMember := team.Devices["owner"].MemberId
	if err := team.Phone.Device.State().SetAnswer(&ownerMember, true); err != nil {
		return err
	}
	mixed, err := search("notice answered", query, true, vault, teamRepo)
	if err != nil {
		return err
	}
	if mixed.Progress.Remote != sidecar.SearchRemoteStatePartial || mixed.Progress.RemoteBy == nil || *mixed.Progress.RemoteBy != owner.SidecarId ||
		mixed.Progress.FallbackReason != sidecar.SearchFallbackOffline {
		return fmt.Errorf("mixed search did not serve the Team repo and fall back for the vault: %q, %q, %v",
			mixed.Progress.Remote, mixed.Progress.FallbackReason, mixed.Progress.RemoteBy)
	}
	if !s12ReceivedReply(mixed, owner.SidecarId, teamRepo) {
		return errors.New("the Owner's indexer did not answer the request for the Team repo after its notice")
	}
	return s12CheckHits("notice answered", team, mixed, append(expected("m vault", nil, vaultDocs...), expected("team", owner, teamDocs...)...))
}

func s12AnsweredBy(pages *SearchRemotePages, indexer *SearchRemoteIndexer, repo sidecar.Id) bool {
	return pages.Progress.Remote == sidecar.SearchRemoteStateAnswered && pages.Progress.FallbackReason == "" &&
		pages.Progress.RemoteBy != nil && *pages.Progress.RemoteBy == indexer.SidecarId && s12ReceivedReply(pages, indexer.SidecarId, repo)
}

func s12ReceivedReply(pages *SearchRemotePages, indexer, repo sidecar.Id) bool {
	return slices.ContainsFunc(pages.Calls, func(call *SearchRemoteCall) bool {
		return call.IndexerId == indexer && call.Err == nil && call.ReplyByteCount > 0 && slices.Equal(call.RepoIds(), []sidecar.Id{repo})
	})
}

type s12Hit struct {
	repo     string
	document *sidecar.SearchTestDocument
	state    sidecar.SearchHitState
	by       string
}

// A merge can update a row on a later page. Check the final rows against the fixture's document identities.
func s12CheckHits(label string, team *SearchRemoteTeam, pages *SearchRemotePages, want []s12Hit) error {
	hits := map[string]sidecar.SearchHit{}
	for _, hit := range pages.Hits {
		if earlier, ok := hits[hit.Path]; ok && (earlier.Repo != hit.Repo || earlier.Ref != hit.Ref || earlier.DocKey != hit.DocKey) {
			return fmt.Errorf("%s: more than one document identity for %s", label, hit.Path)
		}
		hits[hit.Path] = hit
	}
	if len(hits) != len(want) {
		return fmt.Errorf("%s: got %d result rows, want %d", label, len(hits), len(want))
	}
	for _, expected := range want {
		doc := expected.document
		world := team.Worlds[expected.repo]
		key, err := world.DocKey(doc.Path)
		if err != nil {
			return err
		}
		hit, ok := hits[doc.Path]
		if !ok || hit.Repo != world.RepoId() || hit.Ref != world.RefId() || hit.DocKey != key || hit.Version != doc.Version {
			return fmt.Errorf("%s: result for %s did not identify the indexed document", label, doc.Path)
		}
		if hit.State != expected.state || hit.By != expected.by {
			return fmt.Errorf("%s: %s has state %d from %q, want state %d from %q", label, doc.Path, hit.State, hit.By, expected.state, expected.by)
		}
	}
	return nil
}
