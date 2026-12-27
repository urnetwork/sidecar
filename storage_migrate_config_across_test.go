//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The settings a merge brings from one log to another (storage_migrate_config_across.go).

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// §11.13.1's settings row: a merge between two logs offers the source's settings the destination does not have, merge
// or skip; merged, they wait for their review alone and are signed as approved, the source's config neither cut nor
// freed; skipped, they keep no bar. A device that may not sign the destination's settings, and a source that holds
// nothing more, are asked nothing.
func TestStorageMigrateSettingsBetweenTwoLogs(t *testing.T) {
	type world struct {
		test   *storageClashTest
		run    *storageMigrationRun
		config *SidecarMigrationRepo
		seam   *storageClashTestConfig
	}
	open := func(change func(access *StorageMigrationMergeAccess, seam *storageClashTestConfig, sourceId Id, destinationId Id)) *world {
		test := newStorageClashTest(t)
		seam, sourceId, destinationId := storageConfigTestSeam()
		test.merges = StorageMerges()
		access := &StorageMigrationMergeAccess{
			SourceLabel: "Pixel", Config: seam,
			ConfigRepos: func(context.Context) (Id, Id, error) { return sourceId, destinationId, nil },
			Repos: func(context.Context) ([]*SidecarMigrationRepo, error) {
				return []*SidecarMigrationRepo{{RepoId: destinationId, Kind: protocol.RepoKind_REPO_KIND_CONFIG}}, nil
			},
		}
		if change != nil {
			change(access, seam, sourceId, destinationId)
		}
		run := &storageMigrationRun{engine: test.engine(), source: test.sourceClient, destination: test.destinationClient,
			migration: &SidecarMigration{MigrationId: test.migrationId, Source: StorageStoreRef{Mode: StorageModeIsland},
				Destination: &StorageStoreRef{Mode: StorageModeNetwork}}, mergeAccess: access}
		for range 2 {
			if err := run.offerConfig(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if err := run.detect(t.Context()); err != nil {
			t.Fatal(err)
		}
		return &world{test: test, run: run, config: run.migration.repo(sourceId), seam: seam}
	}

	offered := open(nil)
	if len(offered.run.migration.Repos) != 1 || offered.config == nil {
		t.Fatalf("the settings offered: %+v", offered.run.migration.Repos)
	}
	clash := storageClashTestClashOf(t, offered.run.migration, offered.config)
	if clash.Reason != SidecarMigrationClashSingleton || !slices.Equal(clash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) {
		t.Fatalf("the settings' clash: %+v", clash)
	}
	step := func(world *world) error {
		next, err := world.run.repoStep(t.Context(), world.config, world.run.routeOf(world.config))
		world.config.Step = next
		return err
	}
	offered.run.migration.clashOfRepo(offered.config.RepoId).Choice = SidecarMigrationMerge
	if err := step(offered); !errors.Is(err, errStorageMigrateReviewWait) || offered.config.Step != SidecarMigrationStepReview {
		t.Fatalf("before the review: %v at %s", err, offered.config.Step)
	}
	reviewed := offered.run.migration.clashOfRepo(offered.config.RepoId)
	ids := storageConfigTestItems(t, reviewed.ReviewItems)
	if !reviewed.Review || len(reviewed.ReviewItems) != 5 || len(offered.seam.signed) != 0 {
		t.Fatalf("the review: %+v", reviewed)
	}
	reviewed.Approved, reviewed.Reviewed, reviewed.Review = []string{ids["tag tag:ci"]}, true, false
	for _, want := range []SidecarMigrationStep{SidecarMigrationStepMerged, SidecarMigrationStepFreed} {
		if err := step(offered); err != nil || offered.config.Step != want {
			t.Fatalf("toward %s: %v at %s", want, err, offered.config.Step)
		}
	}
	if len(offered.seam.signed) != 1 || !strings.Contains(string(offered.seam.signed[0].Policy), "tag:ci") || len(offered.seam.signed[0].Names) != 0 {
		t.Fatalf("signed %+v", offered.seam.signed)
	}
	if calls := offered.test.source.callsOf(offered.config.RepoId); len(calls) != 0 {
		t.Fatalf("the source's config was touched: %v", calls)
	}

	skipped := open(nil)
	skipped.config.Step = SidecarMigrationStepSkipped
	skipped.run.migration.State = SidecarMigrationDone
	if bar := storageMigrationPending([]*SidecarMigration{skipped.run.migration}); len(bar) != 0 {
		t.Fatalf("settings left behind keep a bar: %+v", bar)
	}

	for name, change := range map[string]func(access *StorageMigrationMergeAccess, seam *storageClashTestConfig, sourceId Id, destinationId Id){
		"no signer of the destination's": func(access *StorageMigrationMergeAccess, _ *storageClashTestConfig, _ Id, _ Id) {
			access.Config, access.ConfigRepos = nil, nil
		},
		"nothing more in the source": func(_ *StorageMigrationMergeAccess, seam *storageClashTestConfig, sourceId Id, destinationId Id) {
			seam.configs[sourceId] = seam.configs[destinationId]
		},
	} {
		if world := open(change); len(world.run.migration.Repos) != 0 || len(world.run.migration.Clashes) != 0 {
			t.Errorf("%s: %+v", name, world.run.migration)
		}
	}
	// settings that stay unasked are said to stay
	for reason, change := range map[string]func(access *StorageMigrationMergeAccess, seam *storageClashTestConfig, sourceId Id, destinationId Id){
		StorageStaysDiffers: func(_ *StorageMigrationMergeAccess, seam *storageClashTestConfig, sourceId Id, _ Id) {
			seam.configs[sourceId] = &StorageConfigState{Policy: []byte("{" + strings.Repeat(" ", int(DefaultStorageMergeSettings().ConfigPolicyMaxByteCount)) + "}")}
		},
		StorageStaysRules: func(access *StorageMigrationMergeAccess, seam *storageClashTestConfig, _ Id, _ Id) {
			access.Config, access.ReadSettings = nil, seam
		},
	} {
		world := open(change)
		if len(world.run.migration.Repos) != 1 || len(world.run.migration.Clashes) != 0 || world.config == nil ||
			world.config.Step != SidecarMigrationStepSkipped || world.config.Stayed != reason || !storageBringStayed(world.config) {
			t.Errorf("settings left behind by %s: %+v", reason, world.run.migration)
		}
	}
}

// The settings are signed by this device's own config writer: names of devices the config does not name yet, a policy
// it can parse, and only over the policy the review was made on.
func TestStorageMigrateSettingsSignThroughTheConfigWriter(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "merged settings", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	ref := world.activationWriter(world.net.owner)
	running.sidecarApi = newTestSidecarApi(t, answerWith(200, `{"tier":"team","limits":{"acl_rules":5000},"enforced":true}`))
	policy := world.head.File(ConfigHeadPolicyPath)
	names := []*StorageConfigName{{ClientId: testConfigId("the phone"), Name: "phone"}}

	if err := running.signMergedSettings(t.Context(), policy, policy, nil); err != nil || len(ref.prepared) != 0 {
		t.Fatalf("nothing to sign prepared %d heads: %v", len(ref.prepared), err)
	}
	seam := &storageMigrationConfigSeam{sidecar: running}
	if err := seam.SignConfig(t.Context(), nil, []byte("{ \"grants\": [] }"), []byte("{}"), nil); !errors.Is(err, errStorageMigrateSourcePending) ||
		!errors.Is(err, ErrAclSaveStale) || errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("another writer's policy in between: %v", err)
	}
	if err := running.signMergedSettings(t.Context(), policy, []byte("{ not a policy"), nil); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a policy the writer refuses: %v", err)
	}
	if err := running.signMergedSettings(t.Context(), policy, policy, []*StorageConfigName{{ClientId: names[0].ClientId, Name: "Not A Name"}}); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a name the writer refuses: %v", err)
	}
	if len(ref.prepared) != 0 {
		t.Fatal("a refused signing prepared a head")
	}
	if err := running.signMergedSettings(t.Context(), policy, policy, names); !errors.Is(err, errStorageMigrateSourcePending) || len(ref.prepared) != 1 {
		t.Fatalf("the names prepared %d heads: %v", len(ref.prepared), err)
	}
	table := testConfigNameTable(t, ref.prepared[0])
	index := slices.IndexFunc(table.GetNames(), func(row *protocol.ConfigName) bool { return row.GetName() == "phone" })
	if index < 0 || string(table.GetNames()[index].GetSidecarId()) != string(names[0].ClientId.Bytes()) {
		t.Fatalf("the prepared names: %v", table)
	}
	if again, err := ref.prepared[0].withDeviceNames([]*StorageConfigName{{ClientId: names[0].ClientId, Name: "tablet"}}); err != nil || again != ref.prepared[0] {
		t.Fatalf("a device the config names was named again: %v", err)
	}
	if _, err := ref.prepared[0].withDeviceNames([]*StorageConfigName{{ClientId: testConfigId("another phone"), Name: "phone"}}); !errors.Is(err, ErrAclSaveStale) {
		t.Fatalf("a name another device took meanwhile: %v", err)
	}
}
