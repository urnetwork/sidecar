//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a sign-out shows its person before it takes their only copies (identity_logout_review.go).

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// QD-1767's loss: the repos whose only copy this device holds. A store here holds every repo of the network but its own
// bookkeeping and a vault it holds nothing of. A hosted network's device holds none, save what an earlier store here has not moved out: a repo the
// destination verified is safe, one skipped is not until a later move takes it, and another device's store is not ours.
func TestLogoutReviewNamesTheOnlyCopies(t *testing.T) {
	thisId, otherId := testConfigId("logout review device"), testConfigId("logout review peer")
	notes, photos, bot := testConfigId("logout review notes"), testConfigId("logout review photos"), testConfigId("logout review bot")
	unused, passwords := testConfigId("logout review unused vault"), testConfigId("logout review vault")
	kinds := map[Id]protocol.RepoKind{
		notes: protocol.RepoKind_REPO_KIND_GENERAL, photos: protocol.RepoKind_REPO_KIND_GENERAL, bot: protocol.RepoKind_REPO_KIND_AGENT,
		unused: protocol.RepoKind_REPO_KIND_VAULT, passwords: protocol.RepoKind_REPO_KIND_VAULT,
		testConfigId("logout review config"):    protocol.RepoKind_REPO_KIND_CONFIG,
		testConfigId("logout review directory"): protocol.RepoKind_REPO_KIND_DIRECTORY,
		testConfigId("logout review listeners"): protocol.RepoKind_REPO_KIND_LISTENERS,
	}
	move := func(mode StorageMode, holderId *Id, steps map[Id]SidecarMigrationStep) *SidecarMigration {
		migration := &SidecarMigration{Source: StorageStoreRef{Mode: mode, HolderId: holderId}}
		for repoId, step := range steps {
			migration.Repos = append(migration.Repos, &SidecarMigrationRepo{RepoId: repoId, Step: step})
		}
		return migration
	}
	// the same into a store on holderId
	arrival := func(holderId *Id, state SidecarMigrationState, source *Id, steps map[Id]SidecarMigrationStep) *SidecarMigration {
		migration := move(StorageModeHosted, nil, steps)
		if source != nil {
			migration.Source = StorageStoreRef{Mode: StorageModeIsland, HolderId: source}
		}
		migration.State, migration.Destination = state, &StorageStoreRef{Mode: StorageModeIsland, HolderId: holderId}
		return migration
	}
	// that one from its change-over on
	changingOver := func(migration *SidecarMigration) *SidecarMigration {
		migration.LogHandedOver, migration.Home = true, &SidecarMigrationHome{Direction: StorageHomeFromServers, Stage: StorageHomeStageArrive, Committed: true}
		return migration
	}
	// one to our servers that only cleans up in the store here
	cleaning := func(migration *SidecarMigration) *SidecarMigration {
		migration.State, migration.Stage, migration.Upgrade = SidecarMigrationRunning, StorageMoveStageCleaning, &SidecarMigrationToHosted{}
		return migration
	}
	gone, freed := testConfigId("logout review deleted repo"), SidecarMigrationStepFreed
	for _, c := range []struct {
		name       string
		held       bool
		migrations []*SidecarMigration
		want       []Id
	}{
		{name: "a hosted network"},
		{name: "the store is here", held: true, want: []Id{notes, photos, bot, passwords}},
		{name: "an earlier store has not moved a vault out", held: true, want: []Id{notes, photos, bot, passwords, unused}, migrations: []*SidecarMigration{
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{unused: SidecarMigrationStepSkipped})}},
		{name: "an island waits to move", want: []Id{notes, photos}, migrations: []*SidecarMigration{nil,
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: SidecarMigrationStepNone, photos: SidecarMigrationStepCopied})}},
		{name: "the destination verified one", want: []Id{photos}, migrations: []*SidecarMigration{
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: SidecarMigrationStepVerified, photos: SidecarMigrationStepSkipped})}},
		{name: "a later move takes the skipped one", migrations: []*SidecarMigration{
			move(StorageModeNetwork, &thisId, map[Id]SidecarMigrationStep{photos: SidecarMigrationStepSkipped}),
			move(StorageModeNetwork, &thisId, map[Id]SidecarMigrationStep{photos: SidecarMigrationStepFreed})}},
		{name: "another device's island", migrations: []*SidecarMigration{
			move(StorageModeIsland, &otherId, map[Id]SidecarMigrationStep{notes: SidecarMigrationStepNone})}},
		{name: "a hosted store moving down", migrations: []*SidecarMigration{
			move(StorageModeHosted, nil, map[Id]SidecarMigrationStep{notes: SidecarMigrationStepNone})}},
		{name: "a store that moved away and came back", held: true, want: []Id{notes, photos, bot, passwords}, migrations: []*SidecarMigration{
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: freed, photos: freed, unused: freed, gone: freed}),
			arrival(&thisId, SidecarMigrationDone, nil, map[Id]SidecarMigrationStep{notes: freed, photos: freed, unused: freed, gone: freed})}},
		{name: "a store that came and moved away", migrations: []*SidecarMigration{
			arrival(&thisId, SidecarMigrationDone, nil, map[Id]SidecarMigrationStep{notes: freed}),
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: freed})}},
		{name: "a hosted store half here", want: []Id{notes}, migrations: []*SidecarMigration{
			arrival(&thisId, SidecarMigrationRunning, nil, map[Id]SidecarMigrationStep{notes: SidecarMigrationStepFreeing, photos: SidecarMigrationStepCopied})}},
		{name: "a store that moved away and is closed there for its way back", held: true, want: []Id{notes, photos, bot, passwords}, migrations: []*SidecarMigration{
			move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: freed, photos: freed, unused: freed}),
			changingOver(arrival(&thisId, SidecarMigrationRunning, nil, map[Id]SidecarMigrationStep{
				notes: SidecarMigrationStepFreeing, photos: SidecarMigrationStepCopied, unused: SidecarMigrationStepNone}))}},
		{name: "a store that came and that another device holds now", migrations: []*SidecarMigration{
			arrival(&thisId, SidecarMigrationDone, nil, map[Id]SidecarMigrationStep{notes: freed})}},
		{name: "an export read into the store here", held: true, want: []Id{notes, photos, bot, passwords}, migrations: []*SidecarMigration{
			arrival(&thisId, SidecarMigrationDone, &thisId, map[Id]SidecarMigrationStep{notes: freed})}},
		{name: "a store that moved to another device", migrations: []*SidecarMigration{
			arrival(&otherId, SidecarMigrationDone, &thisId, map[Id]SidecarMigrationStep{notes: freed})}},
		// the agent and the saved logins were made since, and are with our servers alone
		{name: "a store that is cleaned up after its move to our servers", held: true, want: []Id{photos}, migrations: []*SidecarMigration{
			cleaning(move(StorageModeIsland, &thisId, map[Id]SidecarMigrationStep{notes: freed, photos: SidecarMigrationStepNone}))}},
	} {
		got := logoutOnlyCopies(thisId, &SidecarStorageState{HolderThis: c.held}, kinds, c.migrations, func(vaultId Id) bool { return vaultId == unused })
		slices.SortFunc(c.want, Id.Cmp)
		same := slices.EqualFunc(got, c.want, func(repo SidecarLogoutRepo, want Id) bool { return repo.RepoId == want && repo.Kind == kinds[want] })
		if got == nil || !same {
			t.Errorf("%s: %+v, want %v", c.name, got, c.want)
		}
	}
}

// The reviewed sign-out takes only the person's confirmation, away from any harness, of the loss as it stands: a review
// made before the device held something unsent, and one of nothing, are refused before anything is signed.
func TestLogoutReviewedConfirmsTheLossShown(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "logout review", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	running.settings, running.log = DefaultSidecarSettings(), NewNoopLogger()
	running.eventCallbacks = NewCallbackList[func(sidecarQueuedEvent)]()
	queued := 0
	t.Cleanup(running.RegisterStorageStatusSource("logout review", func(state *SidecarStorageState) { state.Queued = queued }))

	shown, err := running.ReviewLogout()
	if err != nil {
		t.Fatal(err)
	}
	if shown.SidecarId != world.net.owner.sidecarId || shown.NetworkId != world.client.NetworkId() || shown.Queued != 0 || len(shown.OnlyCopies) != 0 {
		t.Fatalf("the review of an empty device: %+v", shown)
	}
	for _, args := range []*SidecarLogoutArgs{
		nil,
		{ReviewSha256: shown.ReviewSha256},
		{ReviewSha256: shown.ReviewSha256, Origin: SidecarActMcp},
		{ReviewSha256: shown.ReviewSha256, Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if err := running.LogoutReviewed(t.Context(), args); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("a sign-out no person confirmed, %+v: %v", args, err)
		}
	}
	if err := running.LogoutReviewed(t.Context(), &SidecarLogoutArgs{Origin: SidecarActConfirmed}); !errors.Is(err, ErrSidecarLogoutReviewStale) {
		t.Errorf("a sign-out that names no review: %v", err)
	}
	queued = 2
	confirmed := &SidecarLogoutArgs{ReviewSha256: shown.ReviewSha256, Origin: SidecarActConfirmed}
	if err := running.LogoutReviewed(t.Context(), confirmed); !errors.Is(err, ErrSidecarLogoutReviewStale) {
		t.Errorf("a sign-out that would lose unsent changes nobody saw: %v", err)
	}
	waiting, err := running.ReviewLogout()
	if err != nil || waiting.Queued != 2 {
		t.Fatalf("the review with two changes unsent: %+v, %v", waiting, err)
	}
	// the count moves on its own while the person reads
	queued = 1
	if again, err := running.ReviewLogout(); err != nil || again.ReviewSha256 != waiting.ReviewSha256 {
		t.Errorf("one change sent meanwhile asks the person again: %v", err)
	}
	// past the review the sign-out is Logout's own, which this Sidecar has no api for
	confirmed.ReviewSha256 = waiting.ReviewSha256
	if err := running.LogoutReviewed(t.Context(), confirmed); !errors.Is(err, ErrSidecarClosed) {
		t.Errorf("the confirmed sign-out did not reach Logout: %v", err)
	}
	if running.currentIdentity() == nil {
		t.Error("a refused sign-out signed the device out")
	}
}

// The review asks this device's own store what it holds of a vault. The vault that an app has just made has no key yet,
// which the store answers in place of a list, and nothing of it is lost; any other refusal leaves the vault named.
func TestLogoutReviewAsksItsStoreWhatAVaultHolds(t *testing.T) {
	unkeyed, refused := testConfigId("logout review unkeyed vault"), testConfigId("logout review refused vault")
	client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		refusal := &evsTestRefusal{status: http.StatusNotFound, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}}
		if strings.Contains(request.URL.Path, evsUrlId(unkeyed)) {
			refusal = &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING}}
		}
		evsTestRefuse(writer, refusal)
	}), newEvsTestStore(t)).client
	core := &Sidecar{settings: DefaultSidecarSettings()}
	core.leg = &sidecarConnectLeg{sidecar: core, components: []SidecarComponent{&EvsComponent{client: client}}}
	if !core.logoutVaultEmpty(unkeyed) {
		t.Error("a vault that has no key yet is named among the only copies")
	}
	if core.logoutVaultEmpty(refused) {
		t.Error("a vault that the store refused to list is said to hold nothing")
	}
}
