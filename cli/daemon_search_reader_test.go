package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

type daemonSearchReaderDevices struct {
	networkId      sidecar.Id
	writer, reader *sidecar.Sidecar
	// the instance the reader runs on, for a test that starts it again
	readerInstance *sidecartest.TestInstance
}

// Each pair shares its network's admission log and uses native EVS and GKM.
// On each network the reader can join the owner or a separately invited member.
func newDaemonSearchReaderWorld(t *testing.T, networkCount int, separateMember bool) (*testUrFollowWorld, *enginenet.Engines, []daemonSearchReaderDevices) {
	t.Helper()
	return newDaemonReaderWorldComposed(t, networkCount, separateMember, false)
}

// newDaemonSearchReaderWorld's world with each device composed as a daemon on a hosted network
// (testUrHostedDaemonSettings, testUrHostedTier), for a test whose second device reads the writer's history.
func newDaemonHostedReaderWorld(t *testing.T, networkCount int, separateMember bool) (*testUrFollowWorld, *enginenet.Engines, []daemonSearchReaderDevices) {
	t.Helper()
	return newDaemonReaderWorldComposed(t, networkCount, separateMember, true)
}

// The reader worlds above, each device a hosted daemon where hosted says.
func newDaemonReaderWorldComposed(t *testing.T, networkCount int, separateMember bool, hosted bool) (*testUrFollowWorld, *enginenet.Engines, []daemonSearchReaderDevices) {
	t.Helper()
	settings := func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		if hosted {
			return testUrHostedDaemonSettings(settings)
		}
		return settings
	}
	world := newTestUrFollowWorldWithSettings(t, networkCount, settings)
	if hosted {
		for _, network := range world.networks {
			testUrHostedTier(world, network.NetworkId())
		}
	}
	engineSettings := enginenet.DefaultEnginesSettings()
	engineSettings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, world.net, engineSettings)
	quotedNetworkIds := make([]string, 0, networkCount)
	for _, network := range world.networks {
		networkId := network.NetworkId()
		engines.OpenNetwork(networkId)
		quotedNetworkIds = append(quotedNetworkIds, fmt.Sprintf("%q", networkId.String()))
	}
	gateNetworks := strings.Join(quotedNetworkIds, ", ")
	if err := world.net.Fakes().Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%s]}\n  gkm: {enabled: true, networks: [%s]}\n", gateNetworks, gateNetworks)); err != nil {
		t.Fatal(err)
	}

	readerInstance, err := world.net.StartInstance("search-reader", &sidecartest.TestInstanceArgs{
		Settings: settings,
		Start: func(running *sidecar.Sidecar) error {
			if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
				return errors.New("search reader has no config follower")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readerInstance.Close)
	devices := make([]daemonSearchReaderDevices, 0, networkCount)
	for _, network := range world.networks {
		networkId := network.NetworkId()
		reader, err := readerInstance.AddSidecarIn(networkId, nil)
		if err != nil {
			t.Fatal(err)
		}
		readerMember, sponsor := network.Owner().MemberId, network.Owner()
		if separateMember {
			readerMember, sponsor = network.ConsentedMember("search reader")
		}
		network.AdmitSidecar(sponsor, reader.Identity(), readerMember, 0)
		world.standing(reader, network)
		writer := world.host(network, nil)
		world.standing(writer, network)
		if reader.Identity().SidecarId == writer.Identity().SidecarId {
			t.Fatal("reader and writer share a device identity")
		}
		if separateMember {
			state := writer.ConfigFollower().VerifiedState()
			if state == nil {
				t.Fatal("writer has no verified membership state")
			}
			readerRow, writerRow := state.Sidecar(reader.Identity().SidecarId), state.Sidecar(writer.Identity().SidecarId)
			if readerRow == nil || writerRow == nil || readerRow.MemberId != readerMember ||
				writerRow.MemberId != network.Owner().MemberId || readerRow.MemberId == writerRow.MemberId {
				t.Fatal("the verified log does not place the reader and writer under their distinct admitted members")
			}
		}
		devices = append(devices, daemonSearchReaderDevices{networkId: networkId, writer: writer, reader: reader, readerInstance: readerInstance})
	}
	return world, engines, devices
}

// A second device searches the encrypted index it fetched over EVS. An ordinary
// edit advances its held snapshot, and a local cache drop keeps its search policy.
func TestDaemonSearchSecondReaderSyncsEditsAndRebuildsCache(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, false)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	if err != nil {
		t.Fatal(err)
	}
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}

	const path = "survey.txt"
	const firstTerm, secondTerm = "whimbrel", "sanderling"
	writerRepo := writerEvs.Repo(repoId)
	write := func(term string) *sidecar.EvsWriteResult {
		t.Helper()
		text := "Recorded " + term + " at the shoreline.\n"
		commit, err := writerRepo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: path, Content: strings.NewReader(text), Size: int64(len(text))})
		if err != nil || commit == nil || commit.Version == 0 || commit.PathVersion == 0 || commit.PushId == (sidecar.Id{}) {
			t.Fatalf("writer's content commit: %+v, %v", commit, err)
		}
		return commit
	}
	first := write(firstTerm)
	refId, err := writerRepo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	// This helper signs a reader grant and delivers the repo key over native GKM.
	readerRepo := testDaemonGitReader(t, world, engines, writer, reader, repoId).Repo(repoId)
	cache, err := reader.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	if held, err := cache.Ref(repoId, refId); err != nil || held != nil {
		t.Fatalf("reader's initial search cache: %+v, %v", held, err)
	}
	// A fresh file reader discovers the signed main ref by listing names.
	listing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
	if err != nil || listing == nil || listing.RefId != refId || listing.HeadVersion != first.Version ||
		!slices.ContainsFunc(listing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
		t.Fatalf("reader's signed listing: %+v, %v", listing, err)
	}
	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	syncRepo := func() {
		t.Helper()
		syncDaemonReaderRepo(t, world, client, pair.networkId, repoId)
	}
	find := func(term string) ([]sidecar.SearchHit, sidecar.SearchProgress) {
		t.Helper()
		return hostedSearchPage(t, world.ctx, reader, &sidecar.SearchRequest{Text: term, Scope: sidecar.SearchCached, Remote: sidecar.SearchRemoteOff})
	}
	checkHit := func(term string, commit *sidecar.EvsWriteResult) (sidecar.SearchHit, sidecar.SearchRepoCoverage) {
		t.Helper()
		hits, progress := find(term)
		if len(hits) != 1 || hits[0].Repo != repoId || hits[0].Ref != refId || hits[0].Path != path ||
			hits[0].Version != commit.PathVersion || hits[0].DocKey == ([16]byte{}) {
			t.Fatalf("reader's hit for %s at path version %d: %+v", term, commit.PathVersion, hits)
		}
		writerId := writer.Identity().SidecarId
		if signer := hits[0].Signer; signer != (sidecar.Id{}) && signer != writerId {
			t.Fatalf("cached hit identifies another writer: %s", signer)
		}
		held, err := cache.Ref(repoId, refId)
		if err != nil || held == nil || held.RefVersion != commit.Version {
			t.Fatalf("encrypted checkpoint at ref version %d: %+v, %v", commit.Version, held, err)
		}
		// Cached file rows omit the writer field. Verify the kept index record's
		// signed history to bind it to the same push that wrote the file.
		verifiedRecord := false
		for _, file := range held.Files {
			if !file.KeysKept || file.Kind != "record" {
				continue
			}
			key := file.Key
			if key.RepoId != repoId || key.RefId != refId {
				t.Fatalf("unexpected repo or ref for cached record: %+v", key)
			}
			history, err := readerRepo.History(world.ctx, &sidecar.EvsReadArgs{RefId: &refId, Path: key.Path, Version: key.Version, Fresh: true})
			if err != nil || history == nil || len(history.Versions) == 0 || history.Versions[0].Version != key.Version {
				t.Fatalf("reader's signed index history for %+v: %+v, %v", key, history, err)
			}
			version := history.Versions[0]
			if version.CommitVersion == commit.Version && version.PushId == commit.PushId && version.SignerSidecarId == writerId {
				verifiedRecord = true
				break
			}
		}
		if !verifiedRecord {
			t.Fatalf("ref version %d has no reopenable index record from signed file push %s", commit.Version, commit.PushId)
		}
		for _, coverage := range progress.Coverage {
			if coverage.RepoId == repoId && coverage.RefId == refId && coverage.State == "searched" && coverage.PinVersion == commit.Version {
				return hits[0], coverage
			}
		}
		t.Fatalf("reader's verified coverage at ref version %d: %+v", commit.Version, progress.Coverage)
		return sidecar.SearchHit{}, sidecar.SearchRepoCoverage{}
	}
	checkAbsent := func(term string) {
		t.Helper()
		if hits, _ := find(term); len(hits) != 0 {
			t.Fatalf("reader returned obsolete or unwritten term %s: %+v", term, hits)
		}
	}

	syncRepo()
	initial, coverage := checkHit(firstTerm, first)
	if coverage.IndexedThrough != first.Version {
		t.Fatalf("first content commit %d is missing from coverage: %+v", first.Version, coverage)
	}
	checkAbsent(secondTerm)
	second := write(secondTerm)
	if second.Version <= first.Version || second.PathVersion <= first.PathVersion {
		t.Fatalf("signed edit did not advance the content and ref versions: first %+v, second %+v", first, second)
	}
	syncRepo()
	updated, _ := checkHit(secondTerm, second)
	if updated.DocKey != initial.DocKey {
		t.Fatal("an edit of the same path changed its document key")
	}
	checkAbsent(firstTerm)

	const policy = sidecar.SearchPolicyNever
	if err := reader.SetSearchPolicy(&repoId, policy); err != nil {
		t.Fatal(err)
	}
	if err := reader.DropSearchCache(&repoId); err != nil {
		t.Fatal(err)
	}
	if held, err := cache.Ref(repoId, refId); err != nil || held != nil {
		t.Fatalf("repo cache after drop: %+v, %v", held, err)
	}
	state, err := reader.SearchState()
	if err != nil {
		t.Fatal(err)
	}
	if retained, err := state.Policy(repoId); err != nil || retained != policy {
		t.Fatalf("repo policy after drop: %q, %v", retained, err)
	}
	syncRepo()
	resynced, _ := checkHit(secondTerm, second)
	if resynced.DocKey != updated.DocKey {
		t.Fatal("resync changed the edited document's key")
	}
	checkAbsent(firstTerm)
}

// Has the first network's repos read by grants alone: until a network writes a policy, each of its members reads and
// writes every general repo, with no grant to take back.
func readTestReposByGrantsAlone(t *testing.T, world *testUrFollowWorld, engines *enginenet.Engines, devices ...*sidecar.Sidecar) {
	t.Helper()
	network := world.networks[0]
	network.SaveAclPolicy([]byte(`{"grants": []}`), nil)
	if err := engines.Sync(world.ctx, network.NetworkId()); err != nil {
		t.Fatal(err)
	}
	for _, device := range devices {
		world.standing(device, network)
	}
}
func dialDaemonSearchReaders(t *testing.T, world *testUrFollowWorld, devices []daemonSearchReaderDevices, wrap ...func(*sidecar.DaemonMethod)) *sidecar.DaemonClient {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, pair := range devices {
			if err := daemon.AddSidecar(pair.networkId, pair.reader); err != nil {
				t.Fatal(err)
			}
		}
		for _, method := range slices.Concat(sidecar.DaemonSearchMethods(nil), sidecar.DaemonSearchSyncMethods()) {
			for _, apply := range wrap {
				apply(method)
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	client, err := sidecar.DialDaemon(world.ctx, daemon.socketPath, cli.hello(sidecar.DaemonModeControl))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func syncDaemonReaderRepo(t *testing.T, world *testUrFollowWorld, client *sidecar.DaemonClient, networkId, repoId sidecar.Id) {
	t.Helper()
	reply := &sidecar.DaemonSearchSyncReply{}
	params := &sidecar.DaemonSearchSyncParams{Network: networkId.String(), Repo: repoId.String()}
	if err := client.Call(world.ctx, sidecar.DaemonMethodSearchSync, params, false, reply); err != nil || reply.Synced != 1 || len(reply.Failed) != 0 {
		t.Fatalf("reader's search sync of repo %s: %+v, %v", repoId, reply, err)
	}
}

// Two repos with the same path and a shared search term stay separate in the
// invited member's cached daemon queries (§16.10 and FS-80's scope clause).
func TestDaemonSearchRepoScopeKeepsGrantedReposSeparate(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, true)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	const path, sharedTerm = "survey.txt", "flyway"
	type indexedRepo struct {
		repoId, refId  sidecar.Id
		path, term     string
		commit         *sidecar.EvsWriteResult
		indexedThrough uint64
		signedTime     time.Time
	}
	repos := []indexedRepo{{path: path, term: "whimbrel"}, {path: path, term: "sanderling"}}
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	for index := range repos {
		repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
			Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		if err != nil {
			t.Fatal(err)
		}
		repos[index].repoId = repoId
	}
	if repos[0].repoId == repos[1].repoId {
		t.Fatal("the two creates returned the same repo")
	}
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}

	cache, err := reader.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	// a reader follows the index of each repo in its scope without being asked (§16.10), so it may hold one before the
	// sync that names it: that repo's files alone
	checkOwn := func(fixture indexedRepo) {
		t.Helper()
		held, err := cache.Ref(fixture.repoId, fixture.refId)
		if err != nil || held != nil && slices.ContainsFunc(held.Files, func(file sidecar.SearchCacheFile) bool {
			return file.Key.RepoId != fixture.repoId || file.Key.RefId != fixture.refId
		}) {
			t.Fatalf("reader's search cache for repo %s before its sync: %+v, %v", fixture.repoId, held, err)
		}
	}
	for index := range repos {
		fixture := &repos[index]
		writerRepo := writerEvs.Repo(fixture.repoId)
		text := fmt.Sprintf("On the %s survey, the observer recorded a %s.\n", sharedTerm, fixture.term)
		commit, err := writerRepo.Write(world.ctx, &sidecar.EvsWriteArgs{
			Path: path, Content: strings.NewReader(text), Size: int64(len(text)),
		})
		if err != nil || commit == nil || commit.Version == 0 || commit.PathVersion == 0 || commit.PushId == (sidecar.Id{}) {
			t.Fatalf("ordinary file commit in repo %s: %+v, %v", fixture.repoId, commit, err)
		}
		fixture.commit = commit
		fixture.indexedThrough = commit.Version
		fixture.refId, err = writerRepo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
		if err != nil || fixture.refId == (sidecar.Id{}) {
			t.Fatalf("writer's main ref in repo %s: %s, %v", fixture.repoId, fixture.refId, err)
		}
		readerRepo := testDaemonGitReader(t, world, engines, writer, reader, fixture.repoId).Repo(fixture.repoId)
		checkOwn(*fixture)
		listing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
		if err != nil || listing == nil || listing.RefId != fixture.refId || listing.HeadVersion != commit.Version ||
			!slices.ContainsFunc(listing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
			t.Fatalf("invited reader's signed listing for repo %s: %+v, %v", fixture.repoId, listing, err)
		}
	}

	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	syncDaemonReaderRepo(t, world, client, pair.networkId, repos[0].repoId)
	checkOwn(repos[1])
	syncDaemonReaderRepo(t, world, client, pair.networkId, repos[1].repoId)
	checkSynced := func(t *testing.T, fixture indexedRepo) *sidecar.SearchCacheRef {
		t.Helper()
		held, err := cache.Ref(fixture.repoId, fixture.refId)
		if err != nil || held == nil || held.RefVersion != fixture.commit.Version ||
			!slices.ContainsFunc(held.Files, func(file sidecar.SearchCacheFile) bool {
				return file.Kind == "record" && file.KeysKept && file.Key.RepoId == fixture.repoId && file.Key.RefId == fixture.refId
			}) {
			t.Fatalf("reader's synchronized encrypted index for repo %s: %+v, %v", fixture.repoId, held, err)
		}
		return held
	}
	for _, fixture := range repos {
		checkSynced(t, fixture)
	}

	network := world.networks[0].NetworkId().String()
	query := func(t *testing.T, term, scope string, selected []string, covered, wanted []indexedRepo, filters *sidecar.SearchToolFilters) map[string]string {
		t.Helper()
		result := &sidecar.SearchToolResult{}
		params := &urSearchParams{Network: network, SearchToolArgs: sidecar.SearchToolArgs{
			Query: term, Scope: scope, Repos: selected, Verify: "local", Filters: filters,
		}}
		if err := client.Call(world.ctx, sidecar.DaemonMethodSearch, params, false, result); err != nil {
			t.Fatalf("daemon search for %s: %v", term, err)
		}
		if !result.Status.Complete || result.Status.TooBroad || result.Status.NextCursor != "" || len(result.Hits) != len(wanted) {
			t.Fatalf("daemon search for %s in %v did not return its complete %d-hit set: %+v", term, selected, len(wanted), result)
		}
		coverage := map[string]*sidecar.SearchToolCoverage{}
		for _, row := range result.Coverage {
			if row.State == "searched" {
				if rowRepoId, err := sidecar.ParseId(row.RepoId); err != nil {
					t.Fatal(err)
				} else if scope != "repo" && reader.ConfigFollower().VerifiedState().Repo(rowRepoId).GetKind() == protocol.RepoKind_REPO_KIND_VAULT {
					// the reader's own record, which their device makes as it stands and searches once a first push is indexed
					continue
				}
				if _, exists := coverage[row.RepoId]; exists {
					t.Fatalf("daemon searched more than one ref in repo %s", row.RepoId)
				}
				coverage[row.RepoId] = row
			}
		}
		if len(coverage) != len(covered) || (scope == "repo" && len(result.Coverage) != len(covered)) {
			t.Fatalf("unexpected daemon coverage for %s in %v: %+v", term, selected, result.Coverage)
		}
		for _, fixture := range covered {
			row := coverage[fixture.repoId.String()]
			if row == nil || row.RefId != fixture.refId.String() || row.IndexedThrough != fixture.indexedThrough {
				t.Fatalf("daemon coverage for repo %s, want indexed through %d: %+v", fixture.repoId, fixture.indexedThrough, row)
			}
		}
		hits := map[string]string{}
		for _, hit := range result.Hits {
			index := slices.IndexFunc(wanted, func(fixture indexedRepo) bool { return fixture.repoId.String() == hit.RepoId })
			if index < 0 || hits[hit.RepoId] != "" {
				t.Fatalf("unexpected daemon hit for %s in %v: %+v", term, selected, hit)
			}
			fixture := wanted[index]
			hits[hit.RepoId] = checkDaemonSearchFileHit(t, hit, network, fixture.repoId, fixture.refId, fixture.path, fixture.commit.PathVersion)
			if !fixture.signedTime.IsZero() && hit.Time != fixture.signedTime.Format(time.RFC3339) {
				t.Fatalf("hit time for %s in repo %s is %q, want its signed time %s", fixture.path, fixture.repoId, hit.Time, fixture.signedTime)
			}
		}
		return hits
	}
	networkHits := query(t, sharedTerm, "network", nil, repos, repos, nil)
	if networkHits[repos[0].repoId.String()] == networkHits[repos[1].repoId.String()] {
		t.Fatal("two repos gave the same document key for their copies of the path")
	}
	for index, fixture := range repos {
		selected := []string{"id:" + fixture.repoId.String()}
		only := []indexedRepo{fixture}
		wantKey := networkHits[fixture.repoId.String()]
		for _, term := range []string{sharedTerm, fixture.term} {
			if hits := query(t, term, "repo", selected, only, only, nil); hits[fixture.repoId.String()] != wantKey {
				t.Fatalf("scoped query for %s changed repo %s's document identity", term, fixture.repoId)
			}
		}
		query(t, repos[1-index].term, "repo", selected, only, nil, nil)
	}

	// FS-80's ordinary filter clause, over the same two independently granted
	// indexes. One more file gives two hits for the same term on different
	// paths, at separate signed times, and with the term in a title or the body.
	{
		earlier, later := repos[1], repos[0]
		later.path = "evening-survey.txt"
		const content = "Evening count\n\nThe sanderling count covered the eastern bank.\n"
		world.net.Clock().Advance(5 * time.Second)
		commit, err := writerEvs.Repo(later.repoId).Write(world.ctx, &sidecar.EvsWriteArgs{
			Path: later.path, Content: strings.NewReader(content), Size: int64(len(content)),
		})
		if err != nil || commit == nil || commit.Version <= later.commit.Version || commit.PathVersion == 0 || commit.PushId == (sidecar.Id{}) {
			t.Fatalf("later content commit in repo %s: %+v, %v", later.repoId, commit, err)
		}
		later.commit = commit
		syncDaemonReaderRepo(t, world, client, pair.networkId, later.repoId)
		held := checkSynced(t, later)

		// A new head in the bucket can replace evidence of an earlier push.
		// Compare the wire coverage with the unfiltered local search's prefix
		// at the ref version that the reader's encrypted cache verified.
		_, progress := hostedSearchPage(t, world.ctx, reader, &sidecar.SearchRequest{
			Text: earlier.term, Scope: sidecar.SearchCached, Remote: sidecar.SearchRemoteOff,
		})
		index := slices.IndexFunc(progress.Coverage, func(row sidecar.SearchRepoCoverage) bool {
			return row.RepoId == later.repoId && row.RefId == later.refId && row.State == "searched"
		})
		if index < 0 {
			t.Fatalf("local search did not cover the synchronized ref in repo %s: %+v", later.repoId, progress.Coverage)
		}
		covered := progress.Coverage[index]
		if covered.PinVersion != held.RefVersion || covered.IndexedThrough > covered.PinVersion {
			t.Fatalf("local search coverage for verified ref version %d: %+v", held.RefVersion, covered)
		}
		later.indexedThrough = covered.IndexedThrough

		readerEvs, err := urDaemonEvsClient(reader)
		if err != nil {
			t.Fatal(err)
		}
		signedTime := func(fixture indexedRepo) time.Time {
			t.Helper()
			history, err := readerEvs.Repo(fixture.repoId).History(world.ctx, &sidecar.EvsReadArgs{
				RefId: &fixture.refId, Path: fixture.path, Version: fixture.commit.PathVersion, Fresh: true,
			})
			if err != nil || history == nil || history.RefId != fixture.refId || len(history.Versions) == 0 {
				t.Fatalf("reader's signed history for %s in repo %s: %+v, %v", fixture.path, fixture.repoId, history, err)
			}
			version := history.Versions[0]
			if version == nil || version.Removed || version.Ignored || version.Time.IsZero() ||
				version.Version != fixture.commit.PathVersion || version.CommitVersion != fixture.commit.Version ||
				version.PushId != fixture.commit.PushId || version.SignerSidecarId != writer.Identity().SidecarId {
				t.Fatalf("reader's signed content version for %s in repo %s: %+v", fixture.path, fixture.repoId, version)
			}
			return version.Time.UTC().Truncate(time.Second)
		}
		earlier.signedTime = signedTime(earlier)
		later.signedTime = signedTime(later)
		if !earlier.signedTime.Before(later.signedTime) {
			t.Fatalf("signed file times did not separate: %s and %s", earlier.signedTime, later.signedTime)
		}

		files := []indexedRepo{earlier, later}
		term := earlier.term
		keys := query(t, term, "network", nil, files, files, nil)
		earlierRepo, laterRepo := earlier.repoId.String(), later.repoId.String()
		if keys[earlierRepo] != networkHits[earlierRepo] {
			t.Fatalf("the unchanged file in repo %s changed document identity", earlierRepo)
		}
		if keys[laterRepo] == networkHits[laterRepo] || keys[laterRepo] == keys[earlierRepo] {
			t.Fatalf("the new path %s in repo %s reused an existing document key", later.path, laterRepo)
		}
		earlierTime := earlier.signedTime.Format(time.RFC3339)
		laterTime := later.signedTime.Format(time.RFC3339)
		for _, row := range []struct {
			name    string
			filters sidecar.SearchToolFilters
			want    []indexedRepo
		}{
			{name: "original_path_prefix", filters: sidecar.SearchToolFilters{PathPrefix: "survey."}, want: files[:1]},
			{name: "later_path_prefix", filters: sidecar.SearchToolFilters{PathPrefix: "evening-"}, want: files[1:]},
			{name: "missing_path_prefix", filters: sidecar.SearchToolFilters{PathPrefix: "absent/"}, want: nil},
			{name: "earlier_inclusive_time", filters: sidecar.SearchToolFilters{Since: earlierTime, Until: earlierTime}, want: files[:1]},
			{name: "later_inclusive_time", filters: sidecar.SearchToolFilters{Since: laterTime, Until: laterTime}, want: files[1:]},
			{name: "title_field", filters: sidecar.SearchToolFilters{Fields: map[string]string{"title": term}}, want: files[:1]},
			{name: "later_title", filters: sidecar.SearchToolFilters{Fields: map[string]string{"title": "Evening count"}}, want: files[1:]},
			{name: "prefix_and_title", filters: sidecar.SearchToolFilters{PathPrefix: "evening-", Fields: map[string]string{"title": term}}, want: nil},
		} {
			filtered := query(t, term, "network", nil, files, row.want, &row.filters)
			for _, fixture := range row.want {
				repo := fixture.repoId.String()
				if filtered[repo] != keys[repo] {
					t.Errorf("%s: filter gave %s a different document key in repo %s", row.name, fixture.path, repo)
				}
			}
		}
	}
}

// An indexed file at a known commit is named the same way in the match and
// in the daemon's open action.
func checkDaemonSearchFileHit(t *testing.T, hit *sidecar.SearchToolHit, network string, repoId, refId sidecar.Id, path string, pathVersion uint64) string {
	t.Helper()
	if hit == nil {
		t.Fatal("daemon returned a null file hit")
	}
	key, err := hex.DecodeString(hit.Doc.Key)
	if err != nil || len(key) != 16 || hit.Doc.Key == strings.Repeat("0", 32) || hit.Network != network ||
		hit.RepoId != repoId.String() || hit.Ref != refId.String() || hit.Version != pathVersion || hit.Doc.Type != "file" ||
		hit.Source != "index" || hit.Indexer != "" {
		t.Fatalf("daemon hit for repo %s lacks the indexed file's identity: %+v", repoId, hit)
	}
	if hit.Open == nil || hit.Open.Tool != "evs_read" || hit.Open.Arguments["repo"] != repoId.String() ||
		hit.Open.Arguments["path"] != path || hit.Open.Arguments["version"] != float64(pathVersion) {
		t.Fatalf("daemon open action for repo %s points away from its indexed file: %+v", repoId, hit.Open)
	}
	return hit.Doc.Key
}

// Host-wide scope (§16.10, FS-80) returns exactly the local verified indexes
// of both hosted networks, including when one control call cannot return both.
func TestDaemonSearchAllReadsSyncedIndexesAcrossHostedNetworks(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 2, true)
	client := dialDaemonSearchReaders(t, world, devices)
	defer client.Close()
	const path, term = "survey.txt", "flyway"

	type indexedRepo struct {
		repoId, refId sidecar.Id
		commit        *sidecar.EvsWriteResult
		docKey        string
	}
	networkIdRepos := map[string]indexedRepo{}
	query := func(params *urSearchParams) *sidecar.SearchToolResult {
		t.Helper()
		result := &sidecar.SearchToolResult{}
		if err := client.Call(world.ctx, sidecar.DaemonMethodSearch, params, false, result); err != nil {
			t.Fatalf("daemon search failed: %v", err)
		}
		return result
	}
	for index, pair := range devices {
		keys, err := urDaemonGkmClient(pair.writer)
		if err != nil {
			t.Fatal(err)
		}
		repoId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
			Sidecar: pair.writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		if err != nil {
			t.Fatal(err)
		}
		writerEvs, err := urDaemonEvsClient(pair.writer)
		if err != nil {
			t.Fatal(err)
		}
		writerRepo := writerEvs.Repo(repoId)
		text := fmt.Sprintf("The %s survey recorded a %s.\n", term, []string{"whimbrel", "sanderling"}[index])
		commit, err := writerRepo.Write(world.ctx, &sidecar.EvsWriteArgs{
			Path: path, Content: strings.NewReader(text), Size: int64(len(text)),
		})
		if err != nil || commit == nil || commit.Version == 0 || commit.PathVersion == 0 || commit.PushId == (sidecar.Id{}) {
			t.Fatalf("ordinary file commit in network %s: %+v, %v", pair.networkId, commit, err)
		}
		refId, err := writerRepo.RefIdOf(world.ctx, sidecar.EvsMainRefName)
		if err != nil || refId == (sidecar.Id{}) {
			t.Fatalf("writer's main ref in network %s: %s, %v", pair.networkId, refId, err)
		}
		readerRepo := testDaemonGitReader(t, world, engines, pair.writer, pair.reader, repoId).Repo(repoId)
		listing, err := readerRepo.List(world.ctx, &sidecar.EvsReadArgs{RefName: sidecar.EvsMainRefName, Fresh: true})
		if err != nil || listing == nil || listing.RefId != refId || listing.HeadVersion != commit.Version ||
			!slices.ContainsFunc(listing.Entries, func(entry *sidecar.EvsListEntry) bool { return string(entry.Name) == path }) {
			t.Fatalf("reader's signed listing in network %s: %+v, %v", pair.networkId, listing, err)
		}
		cache, err := pair.reader.SearchCache()
		if err != nil {
			t.Fatal(err)
		}
		if held, err := cache.Ref(repoId, refId); err != nil || held != nil {
			t.Fatalf("reader's cold search cache in network %s: %+v, %v", pair.networkId, held, err)
		}
		syncDaemonReaderRepo(t, world, client, pair.networkId, repoId)
		held, err := cache.Ref(repoId, refId)
		if err != nil || held == nil || held.RefVersion != commit.Version ||
			!slices.ContainsFunc(held.Files, func(file sidecar.SearchCacheFile) bool {
				return file.Kind == "record" && file.KeysKept && file.Key.RepoId == repoId && file.Key.RefId == refId
			}) {
			t.Fatalf("reader's synchronized encrypted index in network %s: %+v, %v", pair.networkId, held, err)
		}

		networkIdRepos[pair.networkId.String()] = indexedRepo{repoId: repoId, refId: refId, commit: commit}
	}
	if len(networkIdRepos) != 2 {
		t.Fatalf("expected two distinct hosted networks, got %d", len(networkIdRepos))
	}

	// Both indexes are already present when either individual network is searched.
	docKeys := map[string]bool{}
	for _, pair := range devices {
		network := pair.networkId.String()
		fixture := networkIdRepos[network]
		local := query(&urSearchParams{Network: network, SearchToolArgs: sidecar.SearchToolArgs{Scope: "network", Query: term, Verify: "local"}})
		if !local.Status.Complete || local.Status.TooBroad || local.Status.NextCursor != "" || len(local.Hits) != 1 {
			t.Fatalf("the complete one-network query in %s: %+v", network, local)
		}
		fixture.docKey = checkDaemonSearchFileHit(t, local.Hits[0], network, fixture.repoId, fixture.refId, path, fixture.commit.PathVersion)
		if docKeys[fixture.docKey] {
			t.Fatal("the two network controls returned the same document key for different files")
		}
		docKeys[fixture.docKey] = true
		networkIdRepos[network] = fixture
	}

	// the vaults of the readers' own members, by the newest log that each reader verified
	readerVaults := func() map[string]bool {
		vaults := map[string]bool{}
		for _, pair := range devices {
			state := pair.reader.ConfigFollower().VerifiedState()
			acl, err := state.Acl()
			if err != nil {
				t.Fatal(err)
			}
			memberId := state.Sidecar(pair.reader.Identity().SidecarId).MemberId
			for _, repoId := range acl.RepoIds() {
				if repo := acl.Repo(repoId); repo.GetKind() == protocol.RepoKind_REPO_KIND_VAULT && sidecar.Id(repo.GetOwnerMemberId()) == memberId {
					vaults[repoId.String()] = true
				}
			}
		}
		return vaults
	}
	params := &urSearchParams{SearchToolArgs: sidecar.SearchToolArgs{Scope: "all", Query: term, Verify: "local", Limit: 1}}
	seenNetworkIds := map[string]bool{}
	for pageNumber := range 8 {
		page := query(params)
		if page.Status.TooBroad || len(page.Hits) > 1 ||
			(pageNumber == 0 && (len(page.Hits) != 1 || page.Status.Complete)) {
			t.Fatalf("unexpected host-wide page %d: %+v", pageNumber, page)
		}
		for _, hit := range page.Hits {
			if hit == nil {
				t.Fatal("host-wide search returned a null hit")
			}
			fixture, ok := networkIdRepos[hit.Network]
			if !ok || seenNetworkIds[hit.Network] {
				t.Fatalf("unexpected or repeated host-wide hit: %+v", hit)
			}
			if key := checkDaemonSearchFileHit(t, hit, hit.Network, fixture.repoId, fixture.refId, path, fixture.commit.PathVersion); key != fixture.docKey {
				t.Fatalf("host-wide search changed the document key in network %s", hit.Network)
			}
			seenNetworkIds[hit.Network] = true
		}
		coveredNetworkIds := map[string]bool{}
		vaults := readerVaults()
		for _, row := range page.Coverage {
			if row == nil {
				t.Fatal("host-wide search returned a null coverage row")
			}
			fixture, ok := networkIdRepos[row.Network]
			if !ok {
				t.Fatalf("host-wide page %d included coverage for an unhosted network: %+v", pageNumber, row)
			}
			if row.State != "searched" {
				continue
			}
			if vaults[row.RepoId] {
				// the reader's own vault, which its device makes by itself, is searched too once it is there
				continue
			}
			if coveredNetworkIds[row.Network] || row.RepoId != fixture.repoId.String() ||
				row.RefId != fixture.refId.String() || row.IndexedThrough != fixture.commit.Version {
				t.Fatalf("unexpected host-wide coverage on page %d, beside %s at %d: %+v",
					pageNumber, fixture.repoId, fixture.commit.Version, row)
			}
			coveredNetworkIds[row.Network] = true
		}
		if len(coveredNetworkIds) != len(networkIdRepos) {
			t.Fatalf("host-wide page %d omitted verified coverage: %+v", pageNumber, page.Coverage)
		}
		if page.Status.Complete {
			if page.Status.NextCursor != "" || len(seenNetworkIds) != len(networkIdRepos) {
				t.Fatalf("host-wide query completed with hits in %v and status %+v", seenNetworkIds, page.Status)
			}
			return
		}
		if page.Status.NextCursor == "" {
			t.Fatalf("unfinished host-wide page %d had no cursor", pageNumber)
		}
		params = &urSearchParams{SearchToolArgs: sidecar.SearchToolArgs{Cursor: page.Status.NextCursor, Limit: 1}}
	}
	t.Fatalf("host-wide query did not complete, hits in %v", seenNetworkIds)
}
