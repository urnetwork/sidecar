//go:build !ios_extension && !sidecar_http

// The config merge (storage-migrate-clash; §11.12's config row, DESIGN-UI ST9, D-EVS-78; FS-133): the source's device
// names, tags and rules the destination lacks offered for review, a name the destination gives another device coming
// over with the source's added; only what a config writer approves signed into the destination's policy, its
// comments and order kept and the result parsing as a policy; a rerun signing nothing twice; the engine's config
// clash waiting for its review alone while the other repos go on, the approval a person's confirmed act that a kill
// between it and its effect keeps.

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Pixel's island config: its policy and device names.
const storageConfigTestSource = `{
	// Pixel's island policy
	"tagOwners": {
		"tag:ci":     ["autogroup:admin"],
		"tag:shared": ["autogroup:admin"],
	},
	"grants": [
		{ "src": ["tag:ci"], "dst": ["evs:builds"], "allow": ["write"] },
		{ "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] },
	],
	"requests": [
		{ "src": ["tag:ci"], "dst": ["dns:*-preview"], "allow": ["publish"],
		  "approver": ["autogroup:sponsor"], "maxExpiry": "24h", "evidence": ["device", "presence"] },
	],
}`

// The hosted config the source's meets, its writer's comments among it.
const storageConfigTestDestination = `{
	// the hosted policy, as its writer keeps it
	"tagOwners": { "tag:shared": ["autogroup:admin"] },
	"grants": [
		// members dial themselves
		{"src":["autogroup:member"],"dst":["autogroup:self"],"allow":["dial"]},
	],
}`

// Both configs, by the ids of the two config repos.
func storageConfigTestSeam() (*storageClashTestConfig, Id, Id) {
	sourceId, destinationId := evsTestId("source config"), evsTestId("destination config")
	seam := &storageClashTestConfig{configs: map[Id]*StorageConfigState{
		sourceId: {Policy: []byte(storageConfigTestSource), Names: []*StorageConfigName{
			{ClientId: evsTestId("laptop client"), Name: "laptop"}, {ClientId: evsTestId("phone client"), Name: "phone"},
		}},
		destinationId: {Policy: []byte(storageConfigTestDestination), Names: []*StorageConfigName{
			{ClientId: evsTestId("desk client"), Name: "laptop"},
		}},
	}}
	return seam, sourceId, destinationId
}

// The review's ids by each item's kind and label, a tag's by its name alone.
func storageConfigTestItems(t *testing.T, items []*StorageConfigReviewItem) map[string]string {
	t.Helper()
	ids := map[string]string{}
	for _, item := range items {
		label := item.Label
		if item.Kind == StorageConfigItemTag {
			label, _, _ = strings.Cut(label, ", owned by ")
		}
		ids[item.Kind+" "+label] = item.Id
	}
	return ids
}

// The review offers what the destination lacks, and the sign takes only what was approved.
func TestStorageMigrateMergeConfigSignsOnlyWhatIsApproved(t *testing.T) {
	seam, sourceId, destinationId := storageConfigTestSeam()
	client := newEvsTestClient(t, newStorageClashTestStore(nil), newEvsTestStore(t)).client
	settings := DefaultStorageMergeSettings()
	planned, _, err := storageConfigPlanOf(t.Context(), seam, client.Repo(sourceId), client.Repo(destinationId), "Pixel", settings)
	if err != nil {
		t.Fatal(err)
	}
	offered := []*StorageConfigReviewItem{}
	for _, item := range planned {
		if !item.present {
			offered = append(offered, item.review)
		}
	}
	ids := storageConfigTestItems(t, offered)
	for _, label := range []string{
		"name laptop as laptop-pixel", "name phone", "tag tag:ci", "rule grant tag:ci", "rule request tag:ci",
	} {
		if ids[label] == "" && !strings.HasPrefix(label, "rule") {
			t.Fatalf("the review lacks %q: %v", label, ids)
		}
	}
	rules := 0
	for label := range ids {
		if strings.HasPrefix(label, "rule ") {
			rules += 1
		}
	}
	if len(offered) != 5 || rules != 2 {
		t.Fatalf("the review offers %d items, %d rules: %v", len(offered), rules, ids)
	}
	approved := []string{ids["name laptop as laptop-pixel"], ids["tag tag:ci"]}
	for label, id := range ids {
		if strings.HasPrefix(label, "rule grant") {
			approved = append(approved, id)
		}
	}
	args := &StorageMergeArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, Source: client.Repo(sourceId), Destination: client.Repo(destinationId),
		SourceLabel: "Pixel", Config: seam, Approved: approved, Settings: settings, KeepBoth: true,
	}
	result, err := storageMergeConfig(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 3 || len(seam.signed) != 1 {
		t.Fatalf("the merge: %+v, %d signs", result, len(seam.signed))
	}
	signed := seam.signed[0]
	text := string(signed.Policy)
	for _, kept := range []string{"// the hosted policy, as its writer keeps it", "// members dial themselves", `"tag:ci": ["autogroup:admin"]`, `"evs:builds"`} {
		if !strings.Contains(text, kept) {
			t.Fatalf("the signed policy lacks %q:\n%s", kept, text)
		}
	}
	if strings.Contains(text, "dns:*-preview") || strings.Contains(text, "Pixel's island policy") {
		t.Fatalf("the signed policy holds what was not approved:\n%s", text)
	}
	policy, err := ParseAclPolicy(signed.Policy)
	if err != nil {
		t.Fatalf("the signed policy does not parse: %v\n%s", err, text)
	}
	if len(policy.Grants) != 2 || len(policy.TagOwners) != 2 || len(policy.Requests) != 0 {
		t.Fatalf("the signed policy: %d grants, %d tags, %d requests", len(policy.Grants), len(policy.TagOwners), len(policy.Requests))
	}
	if len(signed.Names) != 1 || signed.Names[0].ClientId != evsTestId("laptop client") || signed.Names[0].Name != "laptop-pixel" {
		t.Fatalf("the signed names: %+v", signed.Names)
	}
	// a rerun after the sign finds each approved item held and signs nothing
	again, err := storageMergeConfig(t.Context(), args)
	if err != nil || again.Written != 0 || len(seam.signed) != 1 {
		t.Fatalf("a rerun: %+v, %v, %d signs", again, err, len(seam.signed))
	}
	// an approved item the source no longer holds refuses the merge
	args.Approved = append(args.Approved, "0123456789abcdef0123456789abcdef")
	if _, err := storageMergeConfig(t.Context(), args); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("an approved item the source lacks: %v", err)
	}
	// no seam refuses before anything is read
	args.Config = nil
	if _, err := storageMergeConfig(t.Context(), args); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("no seam: %v", err)
	}
}

// A device name's approval covers the source name and the destination spelling shown in review.
func TestStorageMigrateMergeConfigRefusesChangedDeviceName(t *testing.T) {
	for _, change := range []string{"source name", "destination spelling"} {
		seam, sourceId, destinationId := storageConfigTestSeam()
		client := newEvsTestClient(t, newStorageClashTestStore(nil), newEvsTestStore(t)).client
		args := &StorageMergeArgs{
			Kind: protocol.RepoKind_REPO_KIND_CONFIG, Source: client.Repo(sourceId), Destination: client.Repo(destinationId),
			SourceLabel: "Pixel", Config: seam, Settings: DefaultStorageMergeSettings(),
		}
		items, _, err := storageConfigPlanOf(t.Context(), seam, args.Source, args.Destination, args.SourceLabel, args.Settings)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.review.Kind == StorageConfigItemName && item.review.Label == "laptop as laptop-pixel" {
				args.Approved = []string{item.review.Id}
			}
		}
		if len(args.Approved) == 0 {
			t.Fatal("no device name was offered")
		}
		switch change {
		case "source name":
			seam.configs[sourceId].Names[0].Name = "replacement"
		case "destination spelling":
			seam.configs[destinationId].Names = append(seam.configs[destinationId].Names, &StorageConfigName{
				ClientId: evsTestId("another client"), Name: "laptop-pixel",
			})
		}
		if _, err := storageMergeConfig(t.Context(), args); !errors.Is(err, errStorageConfigReviewChanged) || len(seam.signed) != 0 {
			t.Errorf("%s changed after review: %v, signed %d times", change, err, len(seam.signed))
		}
	}
}

// Grants and requests have different effects even when their JSON is identical.
func TestStorageMigrateMergeConfigReviewDistinguishesPolicySections(t *testing.T) {
	contents := &StorageConfigState{Policy: []byte(`{"grants":[{}],"requests":[{}]}`)}
	items, err := storageConfigPlan(contents, &StorageConfigState{}, "Pixel", DefaultStorageMergeSettings())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].review.Id == items[1].review.Id {
		t.Fatalf("the grant and request need separate approvals, got %v", items)
	}
}

// A destination policy lacking a container takes it whole; an empty one becomes the containers alone.
func TestStorageMigrateMergeConfigAddsAMissingContainer(t *testing.T) {
	settings := DefaultStorageMergeSettings()
	for _, destination := range map[string]string{
		"empty":         "",
		"an empty doc":  "{ }",
		"no grants yet": "{\n\t// tags only\n\t\"tagOwners\": {},\n}",
	} {
		func(t *testing.T) {
			planned, err := storageConfigPlan(&StorageConfigState{Policy: []byte(storageConfigTestSource)}, &StorageConfigState{Policy: []byte(destination)}, "Pixel", settings)
			if err != nil {
				t.Fatal(err)
			}
			items := []*storageConfigItem{}
			for _, item := range planned {
				if !item.present && item.container != "" {
					items = append(items, item)
				}
			}
			if len(items) != 5 {
				t.Fatalf("%d items offered", len(items))
			}
			merged, err := storageConfigApply([]byte(destination), items, settings)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := ParseAclPolicy(merged)
			if err != nil {
				t.Fatalf("%v\n%s", err, merged)
			}
			if len(policy.Grants) != 2 || len(policy.TagOwners) != 2 || len(policy.Requests) != 1 {
				t.Fatalf("%d grants, %d tags, %d requests:\n%s", len(policy.Grants), len(policy.TagOwners), len(policy.Requests), merged)
			}
		}(t)
	}
}

// The merge's bounds are its settings: a review past its count of items, or a policy past its bytes, refuses.
func TestStorageMigrateMergeConfigHoldsItsBounds(t *testing.T) {
	source, destination := &StorageConfigState{Policy: []byte(storageConfigTestSource)}, &StorageConfigState{Policy: []byte(storageConfigTestDestination)}
	settings := DefaultStorageMergeSettings()
	settings.ConfigItemMaxCount = 3
	if _, err := storageConfigPlan(source, destination, "Pixel", settings); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("past the item bound: %v", err)
	}
	settings = DefaultStorageMergeSettings()
	settings.ConfigPolicyMaxByteCount = 64
	if _, err := storageConfigPlan(source, destination, "Pixel", settings); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("past the byte bound: %v", err)
	}
	// the seam is asked for no more than the bound, so a policy past it is never read whole
	seam, sourceId, destinationId := storageConfigTestSeam()
	client := newEvsTestClient(t, newStorageClashTestStore(nil), newEvsTestStore(t)).client
	if _, _, err := storageConfigPlanOf(t.Context(), seam, client.Repo(sourceId), client.Repo(destinationId), "Pixel", settings); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a seam's read past the byte bound: %v", err)
	}
	if 1024*1024 < DefaultStorageMergeSettings().ConfigPolicyMaxByteCount {
		t.Fatal("a config merge's two policies past a quarter of §11.15's working set each")
	}
	settings = DefaultStorageMergeSettings()
	settings.ConfigLabelMaxByteCount = 8
	if planned, err := storageConfigPlan(source, destination, "Pixel", settings); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a review whose lines would be cut: %d items, %v", len(planned), err)
	}
	if _, err := storageConfigPlan(&StorageConfigState{Policy: []byte("{ not json")}, destination, "Pixel", DefaultStorageMergeSettings()); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("a policy that does not parse: %v", err)
	}
}

// A line of the review says all that its approval signs: a tag with its owners, and a rule with whom it lets do what,
// whatever id the source's config gave it. One a screen would not show as it is refuses the review.
func TestStorageMigrateMergeConfigShowsWhatIsSigned(t *testing.T) {
	plan := func(policy string) ([]*storageConfigItem, error) {
		return storageConfigPlan(&StorageConfigState{Policy: []byte(policy)}, &StorageConfigState{Policy: []byte("{}")}, "Pixel", DefaultStorageMergeSettings())
	}
	items, err := plan(`{
		"tagOwners": {"tag:ci": ["autogroup:member", "tag:other"], "tag:none": []},
		"grants": [{"id":"harmless","src":["*"],"dst":["evs:payroll"],"allow":["write"]}],
	}`)
	if err != nil {
		t.Fatal(err)
	}
	labels := []string{}
	for _, item := range items {
		labels = append(labels, item.review.Label)
	}
	for _, want := range []string{
		"tag:ci, owned by autogroup:member, tag:other", "tag:none, owned by no one",
		`grant {"allow":["write"],"dst":["evs:payroll"],"id":"harmless","src":["*"]}`,
	} {
		if !slices.Contains(labels, want) {
			t.Errorf("the review lacks %q: %q", want, labels)
		}
	}
	if _, err := plan("{\"grants\": [{\"src\":[\"tag:ci\u202e\"],\"dst\":[\"evs:builds\"],\"allow\":[\"read\"]}]}"); !errors.Is(err, ErrStorageMergeRefused) {
		t.Errorf("a line that reads another way than it is written: %v", err)
	}
}

// A policy another writer signed while the merge ran is never put back to what the merge had read: nothing is signed,
// and the next run plans the approved items on the policy that stands.
func TestStorageMigrateMergeConfigKeepsAnotherWritersPolicy(t *testing.T) {
	seam, sourceId, destinationId := storageConfigTestSeam()
	client := newEvsTestClient(t, newStorageClashTestStore(nil), newEvsTestStore(t)).client
	settings := DefaultStorageMergeSettings()
	items, _, err := storageConfigPlanOf(t.Context(), seam, client.Repo(sourceId), client.Repo(destinationId), "Pixel", settings)
	if err != nil {
		t.Fatal(err)
	}
	tag := slices.IndexFunc(items, func(item *storageConfigItem) bool { return strings.HasPrefix(item.review.Label, "tag:ci, ") })
	if tag < 0 {
		t.Fatal("no tag to approve")
	}
	args := &StorageMergeArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, Source: client.Repo(sourceId), Destination: client.Repo(destinationId),
		SourceLabel: "Pixel", Config: seam, Approved: []string{items[tag].review.Id}, Settings: settings, KeepBoth: true,
	}
	seam.meanwhile = func() {
		seam.stateLock.Lock()
		defer seam.stateLock.Unlock()
		seam.configs[destinationId] = &StorageConfigState{
			Policy: []byte(`{"tagOwners": {"tag:shared": ["autogroup:admin"]}}`), Names: seam.configs[destinationId].Names,
		}
	}
	if _, err := storageMergeConfig(t.Context(), args); !errors.Is(err, errStorageMigrateSourcePending) || errors.Is(err, ErrStorageMergeRefused) || len(seam.signed) != 0 {
		t.Fatalf("over another writer's policy: %v, %d signs", err, len(seam.signed))
	}
	if _, err := storageMergeConfig(t.Context(), args); err != nil || len(seam.signed) != 1 {
		t.Fatalf("the next run: %v, %d signs", err, len(seam.signed))
	}
	if text := string(seam.signed[0].Policy); strings.Contains(text, "autogroup:self") || !strings.Contains(text, "tag:ci") {
		t.Fatalf("the grant the other writer took out is back:\n%s", text)
	}
}

// A device name the destination gives another device comes over with the source's name added, as an LDH label.
func TestStorageMigrateMergeConfigNameBeside(t *testing.T) {
	taken := map[string]bool{"laptop": true, "laptop-pixel": true}
	if got := storageConfigNameBeside("laptop", "Pixel", taken); got != "laptop-pixel-2" {
		t.Fatalf("beside a taken one: %q", got)
	}
	if got := storageConfigNameBeside("laptop", "export 20 Nov", map[string]bool{}); got != "laptop-export-20-nov" {
		t.Fatalf("an export's: %q", got)
	}
	if got := storageConfigNameBeside(strings.Repeat("a", 63), "Pixel", map[string]bool{}); len(got) != 63 || !strings.HasSuffix(got, "-pixel") {
		t.Fatalf("a long name: %q", got)
	}
}

// The engine's config clash: merge waits for its review while the other repos go on; the approval is a person's
// confirmed act naming only offered items, recorded before its effect so a kill keeps it; the run then signs it.
func TestStorageMigrateMergeConfigWaitsForItsReview(t *testing.T) {
	test := newStorageClashTest(t)
	seam, sourceId, destinationId := storageConfigTestSeam()
	test.config = seam
	test.merges = StorageMerges()
	test.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
		return &StorageMergeResult{}, nil
	})
	config := &SidecarMigrationRepo{RepoId: sourceId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true}
	test.repos = append(test.repos, config)
	test.held = append(test.held, &SidecarMigrationRepo{RepoId: destinationId, Kind: protocol.RepoKind_REPO_KIND_CONFIG})
	photos := test.sourceRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos", 10)
	test.heldRepo("photos", protocol.RepoKind_REPO_KIND_GENERAL, "photos")
	engine := test.engine()
	test.propose(engine)
	migration := test.startClashed(engine)
	configClash := storageClashTestClashOf(t, migration, config)
	if !slices.Equal(configClash.Choices, []SidecarMigrationResolution{SidecarMigrationMerge, SidecarMigrationSkip}) || configClash.Order != 1 {
		t.Fatalf("the config's clash offers %v at %d", configClash.Choices, configClash.Order)
	}
	if _, err := engine.ResolveClash(t.Context(), *storageClashTestClashOf(t, migration, photos).ClashId, string(SidecarMigrationMerge), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	waiting, err := engine.ResolveClash(t.Context(), *configClash.ClashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil || waiting.State != SidecarMigrationClashed {
		t.Fatalf("the merge's review: %v, %v", waiting, err)
	}
	review := storageClashTestClashOf(t, waiting, config)
	if !review.Review || review.Reviewed || len(review.ReviewItems) != 5 || storageClashTestRepoOf(t, waiting, config).Step != SidecarMigrationStepReview {
		t.Fatalf("the review: %v, %d items, step %s", review.Review, len(review.ReviewItems), storageClashTestRepoOf(t, waiting, config).Step)
	}
	if calls := test.source.callsOf(config.RepoId); len(calls) != 0 {
		t.Fatalf("the config's source moved before its review: %v", calls)
	}
	if step := storageClashTestRepoOf(t, waiting, photos).Step; step != SidecarMigrationStepFreed {
		t.Fatalf("the other repo waited at %s", step)
	}
	ids := storageConfigTestItems(t, review.ReviewItems)
	approved := []string{ids["tag tag:ci"], ids["name phone"]}
	if _, err := engine.ApproveConfigMerge(t.Context(), *configClash.ClashId, approved, SidecarActMcp); !errors.Is(err, ErrStorageRefused) {
		t.Fatalf("an agent's approval: %v", err)
	}
	if _, err := engine.ApproveConfigMerge(t.Context(), *configClash.ClashId, []string{"not offered"}, SidecarActConfirmed); !errors.Is(err, ErrStorageClashChoice) {
		t.Fatalf("an item not offered: %v", err)
	}
	test.kill = StorageMigrateBarrierResolve
	if _, err := engine.ApproveConfigMerge(t.Context(), *configClash.ClashId, approved, SidecarActConfirmed); !errors.Is(err, errStorageMigrateKill) {
		t.Fatalf("the approval killed before its effect: %v", err)
	}
	if len(seam.signed) != 0 {
		t.Fatal("a sign before the approval's effect")
	}
	restarted := test.engine()
	recorded, err := restarted.Get(test.migrationId)
	if err != nil {
		t.Fatal(err)
	}
	if kept := storageClashTestClashOf(t, recorded, config); !kept.Reviewed || kept.Review || !slices.Equal(kept.Approved, approved) {
		t.Fatalf("the approval after the kill: %v, %v, %v", kept.Reviewed, kept.Review, kept.Approved)
	}
	done, err := restarted.Resume(t.Context(), test.migrationId, SidecarActConfirmed)
	if err != nil || done.State != SidecarMigrationDone || storageClashTestRepoOf(t, done, config).Step != SidecarMigrationStepFreed {
		t.Fatalf("the approval's effect: %v, %v", done, err)
	}
	if len(seam.signed) != 1 || len(seam.signed[0].Names) != 1 || seam.signed[0].Names[0].Name != "phone" ||
		!strings.Contains(string(seam.signed[0].Policy), `"tag:ci"`) || strings.Contains(string(seam.signed[0].Policy), "evs:builds") {
		t.Fatalf("signed %d: %+v", len(seam.signed), seam.signed)
	}
	if calls := test.source.callsOf(config.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		t.Fatalf("the config's source: %v", calls)
	}
	if _, err := restarted.ApproveConfigMerge(t.Context(), *configClash.ClashId, approved, SidecarActConfirmed); !errors.Is(err, ErrStorageMigrationState) {
		t.Fatalf("an approval with no review waiting: %v", err)
	}
}

// A change to a tag's owners after review restores the source so the writer can review the new owners.
func TestStorageMigrateMergeConfigReopensChangedTagReview(t *testing.T) {
	test := newStorageClashTest(t)
	seam, sourceId, destinationId := storageConfigTestSeam()
	test.config = seam
	config := &SidecarMigrationRepo{RepoId: sourceId, Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true}
	test.repos = []*SidecarMigrationRepo{config}
	test.held = []*SidecarMigrationRepo{{RepoId: destinationId, Kind: protocol.RepoKind_REPO_KIND_CONFIG}}
	engine := test.engine()
	test.propose(engine)
	clashId := *storageClashTestClashOf(t, test.startClashed(engine), config).ClashId
	waiting, err := engine.ResolveClash(t.Context(), clashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	review := storageClashTestClashOf(t, waiting, config)
	tag := storageConfigTestItems(t, review.ReviewItems)["tag tag:ci"]
	seam.configs[sourceId].Policy = []byte(strings.Replace(storageConfigTestSource, "autogroup:admin", "autogroup:member", 1))
	reopened, err := engine.ApproveConfigMerge(t.Context(), clashId, []string{tag}, SidecarActConfirmed)
	if err != nil || reopened.State != SidecarMigrationClashed || len(seam.signed) != 0 {
		t.Fatalf("the stale review: %v, %v, signed %d times", reopened, err, len(seam.signed))
	}
	clash := storageClashTestClashOf(t, reopened, config)
	if clash.Choice != "" || !slices.Contains(clash.Choices, SidecarMigrationMerge) {
		t.Fatalf("the changed approval did not reopen the merge: %v, %s", clash.Choices, clash.Choice)
	}
	if calls := test.source.callsOf(sourceId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_ACTIVE"}) {
		t.Fatalf("the source: %v", calls)
	}
	waiting, err = engine.ResolveClash(t.Context(), clashId, string(SidecarMigrationMerge), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	currentTag := storageConfigTestItems(t, storageClashTestClashOf(t, waiting, config).ReviewItems)["tag tag:ci"]
	if currentTag == "" || currentTag == tag {
		t.Fatalf("changing the tag's owners kept its approval id %q", tag)
	}
}

// A device that gives its whole store over brings its own name alone (decision 1347): under the next free number
// where the destination gives the name to another device, with the policy left as it stands and nothing reviewed; a
// name the destination gave it already stays; and a comparing pass misses it until it is there.
func TestStorageMigrateMergeConfigWholeBringsTheDevicesNameAlone(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_CONFIG)
	clientId := test.destination.test.client.args.Identity().ClientId
	sourceClientId := test.source.test.client.args.Identity().ClientId
	args := *test.args
	args.LeaveBehind = true
	whole := func(compare bool) *StorageMergeResult {
		t.Helper()
		asked := args
		asked.Compare = compare
		result, err := storageMergeConfig(t.Context(), &asked)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	seam := &storageClashTestConfig{configs: map[Id]*StorageConfigState{
		args.Source.RepoId(): {Policy: []byte(storageConfigTestSource), Names: []*StorageConfigName{
			{ClientId: sourceClientId, Name: "laptop"}, {ClientId: evsTestId("phone client"), Name: "phone"},
		}},
		args.Destination.RepoId(): {Policy: []byte(storageConfigTestDestination), Names: []*StorageConfigName{
			{ClientId: evsTestId("desk client"), Name: "laptop"}, {ClientId: evsTestId("other client"), Name: "laptop-2"},
		}},
	}}
	args.Config = seam
	if result := whole(true); result.Missing != 1 || result.Behind != 0 || len(seam.signed) != 0 {
		t.Fatalf("the comparing pass: %+v, %d signed", result, len(seam.signed))
	}
	if result := whole(false); result.Written != 1 || result.Behind != 0 {
		t.Fatalf("the merge: %+v", result)
	}
	if len(seam.signed) != 1 || seam.signed[0].Policy != nil || len(seam.signed[0].Names) != 1 || *seam.signed[0].Names[0] != (StorageConfigName{ClientId: clientId, Name: "laptop-3"}) {
		t.Fatalf("signed: %+v", seam.signed)
	}
	if policy := seam.configs[args.Destination.RepoId()].Policy; string(policy) != storageConfigTestDestination {
		t.Fatalf("the destination's policy: %s", policy)
	}
	for _, compare := range []bool{false, true} {
		if result := whole(compare); result.Kept != 1 || result.Missing != 0 || len(seam.signed) != 1 {
			t.Fatalf("again: %+v, %d signed", result, len(seam.signed))
		}
	}
}

// Without a seam to sign a name with, a device that gives its whole store over leaves its name behind where the source
// names it and the destination doesn't, and nothing where the source names no device or only others: what stays behind
// keeps the config at home from being freed.
func TestStorageMigrateMergeConfigWholeWithoutASeam(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_CONFIG)
	args := *test.args
	args.LeaveBehind = true
	me := test.source.test.client.args.Identity().SidecarId
	names := func(sidecarIds ...Id) []byte {
		table := &protocol.ConfigNameTable{}
		for _, sidecarId := range sidecarIds {
			table.Names = append(table.Names, &protocol.ConfigName{SidecarId: sidecarId.Bytes(), Name: "laptop"})
		}
		return testConfigMarshal(t, table)
	}
	require := func(step string, want *StorageMergeResult) {
		t.Helper()
		for _, compare := range []bool{false, true} {
			args.Compare = compare
			posted := test.posted()
			result, err := storageMergeConfig(t.Context(), &args)
			if err != nil || !reflect.DeepEqual(result, want) || test.posted() != posted {
				t.Fatalf("%s: %+v, %v, %d pushes more", step, result, err, test.posted()-posted)
			}
		}
	}
	test.write(test.source, ConfigHeadPolicyPath, []byte("{}"))
	test.write(test.destination, ConfigHeadPolicyPath, []byte("{}"))
	require("no names", &StorageMergeResult{})
	test.write(test.source, ConfigHeadNamesPath, names(evsTestId("phone")))
	require("another device's", &StorageMergeResult{})
	test.write(test.source, ConfigHeadNamesPath, []byte{0xff})
	require("names that don't read", &StorageMergeResult{Behind: 1, BehindNames: []string{StorageMergeBehindDeviceName}})
	test.write(test.source, ConfigHeadNamesPath, names(evsTestId("phone"), me))
	require("this device's", &StorageMergeResult{Behind: 1, BehindNames: []string{StorageMergeBehindDeviceName}})
	test.write(test.destination, ConfigHeadNamesPath, names(test.destination.test.client.args.Identity().SidecarId))
	require("named there too", &StorageMergeResult{Kept: 1})
}

// A numbered name keeps the name's bound, no hyphen before its number.
func TestStorageConfigNameNumbered(t *testing.T) {
	if name := storageConfigNameNumbered("laptop", map[string]bool{"laptop": true, "laptop-2": true}); name != "laptop-3" {
		t.Fatalf("%q", name)
	}
	long := strings.Repeat("a", storageConfigLdhMaxByteCount-3) + "-bc"
	if name := storageConfigNameNumbered(long, nil); name != strings.Repeat("a", storageConfigLdhMaxByteCount-3)+"-2" || storageConfigLdhMaxByteCount < len(name) {
		t.Fatalf("%q, %d bytes", name, len(name))
	}
}
