//go:build !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

// Git's history where a device merges none (storageMergeGitCheck): the clash of a move offers no merge and says why, and a
// part of picked files stays out at once, while a device with git, a scratch directory and a mount registry has both.

package sidecar

import (
	"errors"
	"net/http"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives engine and client what a git merge needs.
func storageGitTestReady(t *testing.T, engine *StorageMigrationEngine, client *EvsClient) {
	t.Helper()
	git := evsTestGitRunner(t)
	if _, err := NewEvsMounts(client, t.TempDir(), git); err != nil {
		t.Fatal(err)
	}
	engine.args.ScratchDir, engine.args.GitPath = t.TempDir(), git.gitPath
}

// A same-id repo of git's history, of which the source has a later version, and the destination too where isDiverged.
func newStorageGitSameIdTest(t *testing.T, isDiverged bool) *storageSameIdTest {
	t.Helper()
	test := newStorageSameIdTest(t, map[string]string{"notes/a.txt": "a at the fork"})
	test.write(test.source, "notes/a.txt", []byte("the source's a"))
	if isDiverged {
		test.write(test.destination, "notes/a.txt", []byte("the destination's a"))
	}
	// the meeting is judged by the heads and the logs alone
	for _, writer := range []*evsTestWriter{test.source, test.destination} {
		writer.world.stateLock.Lock()
		writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
		writer.world.stateLock.Unlock()
	}
	return test
}

// A clash of a git repo offers merge only where this device can make it. Elsewhere its reason is git, and what else it
// offers is what it offered before.
func TestStorageMigrateClashOffersNoGitMergeWithoutGit(t *testing.T) {
	keepBoth, merge, skip := SidecarMigrationKeepBoth, SidecarMigrationMerge, SidecarMigrationSkip
	for label, row := range map[string]struct {
		make       func(t *testing.T) (*storageClashTest, *StorageMigrationEngine)
		withGit    string
		choices    []SidecarMigrationResolution
		withoutGit []SidecarMigrationResolution
	}{
		"both changed it": {
			make: func(t *testing.T) (*storageClashTest, *StorageMigrationEngine) {
				test := newStorageGitSameIdTest(t, true)
				return test.storageClashTest, test.engine()
			},
			withGit: SidecarMigrationClashDiverged, choices: []SidecarMigrationResolution{merge, skip}, withoutGit: []SidecarMigrationResolution{skip},
		},
		"one of its name": {
			make: func(t *testing.T) (*storageClashTest, *StorageMigrationEngine) {
				test := newStorageClashTest(t)
				test.sourceRepo("code", protocol.RepoKind_REPO_KIND_GENERAL, "code", 1)
				test.heldRepo("code", protocol.RepoKind_REPO_KIND_GENERAL, "code")
				test.rename = true
				test.source.evs = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					refId := evsTestId("code main")
					body, _ := proto.Marshal(&protocol.EvsRefsReply{Format: 1, All: true, Refs: []*protocol.EvsHeadSummary{
						{RefId: refId.Bytes(), Version: 1, RefMode: protocol.EvsRefMode_EVS_REF_GIT},
					}})
					writer.WriteHeader(http.StatusOK)
					writer.Write(body)
				})
				return test, test.engine()
			},
			withGit: SidecarMigrationClashName, choices: []SidecarMigrationResolution{keepBoth, merge, skip}, withoutGit: []SidecarMigrationResolution{keepBoth, skip},
		},
	} {
		for _, hasGit := range []bool{true, false} {
			func() {
				defer nameTestCase(t, label)()
				test, engine := row.make(t)
				reason, choices := SidecarMigrationClashGit, row.withoutGit
				if hasGit {
					storageGitTestReady(t, engine, test.destinationClient)
					reason, choices = row.withGit, row.choices
				}
				if records, err := engine.List(); err != nil || len(records) == 0 {
					test.propose(engine)
				}
				clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
				if clash.Reason != reason || !slices.Equal(clash.Choices, choices) {
					t.Errorf("with git %t, the clash is %q with %v", hasGit, clash.Reason, clash.Choices)
				}
				if moves := test.source.moves(); len(moves) != 0 {
					t.Errorf("with git %t, the source changed before the answer: %v", hasGit, moves)
				}
			}()
		}
	}
}

// A git repo that only the source changed needs a git merge too. Without one the person is asked before anything moves, and
// it stays, whole and in use, where it was cut over and taken back before.
func TestStorageMigrateLeavesALaterGitHistoryWithoutGit(t *testing.T) {
	test := newStorageGitSameIdTest(t, false)
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	clash := storageClashTestClashOf(t, migration, test.repos[0])
	if clash.Reason != SidecarMigrationClashGit || !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationSkip}) ||
		migration.Repos[0].SameId != StorageMigrateSameIdExtends {
		t.Fatalf("the clash: %+v", clash)
	}
	done, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationSkip), SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || done.Repos[0].Step != SidecarMigrationStepSkipped {
		t.Fatalf("the skip: %+v, %v", done, err)
	}
	if moves := test.storageClashTest.source.moves(); len(moves) != 0 {
		t.Errorf("the source changed: %v", moves)
	}
}

// A computer whose git went away between the question and the answer: the merge refuses, and the clash asks again without it,
// saying why, the source in use again.
func TestStorageMigrateClashAsksAgainOnceGitIsGone(t *testing.T) {
	test := newStorageGitSameIdTest(t, true)
	engine := test.engine()
	storageGitTestReady(t, engine, test.destinationClient)
	test.propose(engine)
	clash := storageClashTestClashOf(t, test.startClashed(engine), test.repos[0])
	engine.args.GitPath = ""
	asked, err := engine.ResolveClash(t.Context(), *clash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if asked == nil || asked.State != SidecarMigrationClashed {
		t.Fatalf("the merge: %+v, %v", asked, err)
	}
	again := storageClashTestClashOf(t, asked, test.repos[0])
	if again.Reason != SidecarMigrationClashGit || !again.Open() || !slices.Equal(again.Choices, []SidecarMigrationResolution{SidecarMigrationSkip}) {
		t.Errorf("the clash that is asked again: %+v", again)
	}
	if calls := test.storageClashTest.source.callsOf(test.repos[0].RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE"}) {
		t.Errorf("the source: %v", calls)
	}
}

// Git's history among picked files can be chosen only where this device can bring it in. Elsewhere its line says why, and
// one that was chosen stays out at its first try.
func TestGitHistoryStaysInThePickedFilesWithoutGit(t *testing.T) {
	net := newStorageJoinTestNet(t, "network", "computer")
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	client := newEvsTestPublisher(t).writer.test.client
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{&EvsComponent{client: client}}}
	takeout := &storageBackTakeout{sizes: map[string]int64{"Repositories/tool.bundle": 40}}
	compare := &storageBackCompare{
		sidecar: device.sidecar, client: client, own: net.log.State(), sidecarId: net.owner.sidecarId, canName: true, names: map[Id]string{},
		record: &storageBackRecord{SourceKind: StorageBringBackTakeout, SourceId: NewId(), MadeAtMs: 1795162500000, Made: map[string]Id{}},
	}
	line := func() *storageBackPart {
		t.Helper()
		lines, err := compare.takeoutBundle(takeout, &storageBackPart{
			StorageBringBackPart: StorageBringBackPart{Key: "Repositories/tool.bundle", Kind: StorageBroughtRepositories, Name: "tool", State: StorageBringBackMissing, As: "tool (export 20 Nov)"},
			Folder:               "Repositories/tool.bundle", Way: storageBackWayGit,
		})
		if err != nil || len(lines) != 1 {
			t.Fatalf("the bundle's lines: %v, %v", lines, err)
		}
		return lines[0]
	}
	without := line()
	if without.CanChoose || without.Chosen || without.As != "" || without.Stayed != StorageStaysGitFile || without.State != StorageBringBackMissing {
		t.Errorf("without git: %+v", without)
	}

	// an export's git history is no file that git opens
	compare.record.SourceKind = StorageBringBackExport
	sealed := &storageBackPart{StorageBringBackPart: StorageBringBackPart{Kind: StorageBroughtRepositories, State: StorageBringBackDiffers}, Way: storageBackWayGit}
	if compare.offer(sealed, false); sealed.CanChoose || sealed.Stayed != StorageStaysGit {
		t.Errorf("an export's: %+v", sealed)
	}
	compare.record.SourceKind = StorageBringBackTakeout

	// chosen while git was here
	bringing, tries := &storageBackBringing{sidecar: device.sidecar, takeout: takeout}, 0
	stayed, err := device.sidecar.tryStorageBack(t.Context(), func() error {
		tries += 1
		return bringing.git(t.Context(), compare, without)
	})
	if err != nil || stayed != StorageStaysGit || tries != 1 {
		t.Errorf("it stays out as %q after %d tries: %v", stayed, tries, err)
	}
	if len(compare.record.Made) != 0 {
		t.Errorf("a repo was made for it: %v", compare.record.Made)
	}
	for err, want := range map[error]string{
		errors.Join(errStorageBackGitFile, ErrStorageMergeRefused, errStorageMergeNoGit): StorageStaysGitFile, ErrStorageMergeRefused: StorageStaysDiffers,
	} {
		if stays := storageBackStays(err); stays != want {
			t.Errorf("%v stays as %q, not %q", err, stays, want)
		}
	}

	storageGitTestReady(t, device.sidecar.StorageMigrations(), client)
	if with := line(); !with.CanChoose || !with.Chosen || with.Stayed != "" {
		t.Errorf("with git: %+v", with)
	}
}
