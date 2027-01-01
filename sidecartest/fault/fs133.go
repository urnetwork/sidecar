//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-133 (§11.12's clash rows, D-UI-5, D-UI-6, D-EVS-78, D-TEST-20; owner decision 816; STORAGE-814 T21) on T2:
// clashes asked one at a time, through sidecar.StorageMigrationEngine over an island (Pixel) moving up to the hosted
// store, each store's lifecycle and listing routes a fake's:
//
//   - detection in D-UI-5's order: the config, mailcfg, then a files repo named notes on both sides, each with its
//     kind's choices: a singleton merge and skip, keep both absent; notes keep both as "notes (Pixel)", merge and skip;
//     nothing moves while one waits;
//   - keep both of a singleton refused by its clash (the call `ur storage migrate --resolve <clash> keep-both` and
//     Migrations().Resolve make) and by its repo, and an answer that is not the person's confirmed act refused;
//   - each answer recorded before its effect: a kill between the config's merge and its effect keeps the choice, the
//     restarted engine running it; notes' merge runs once, by the merge its kind registered, into the destination's
//     notes; mailcfg's skip leaves its source untouched;
//   - the config's merge waits for a config writer's review, only that repo waiting, and signs into the destination's
//     config only what the approval named, the approval kept across a kill between it and its effect.
//
// The twin, Fs133Answered: the same clashes answered with no refusal and no kill, every offered config item approved.
//
// Readings and gaps: the two-store world with evs's real routes lives in sidecartest's own tests and the root's
// stand-in evs in the root's, where this package cannot reach either, so the stores here are fakes that serve the
// routes that detection and a clash's effect call (refs, objects, move, place), and notes' files merge is a recording
// stand-in registered on the engine; the real files, mailcfg, agents and git merges, keep both's rename before its
// place, and D-TEST-20's same-id cases run over the root's stand-in evs (storage_migrate_clash_test.go,
// storage_migrate_merge_*_test.go). The config merge here is the real one, over a fake config writer's seam. `ur
// storage migrate --resolve` sends storage.migrate, whose daemon handler (daemon_storage_migrate.go) calls this
// engine's ResolveClash and Resolve, so the schedule calls the engine directly; the CLI and daemon legs are
// cli/cmd_storage_migrate_test.go's and daemon_storage_migrate_test.go's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs133 = Register("FS-133", "", []Tier{TierT2}, Twin(Fs133Clashes, Fs133Answered))

// One store's routes that detection and a clash's effect call, and every move and place in order.
type fs133Store struct {
	stateLock sync.Mutex
	calls     []string
}

func (self *fs133Store) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	rest, _ := strings.CutPrefix(request.URL.Path, "/evs/v1/repos/")
	repo, route, _ := strings.Cut(rest, "/")
	switch {
	case request.Method == http.MethodGet && route == "refs":
		// one ref of files: a repo with git's history is offered no merge (owner decision 1744)
		refId := sidecar.NewId()
		body, _ := proto.Marshal(&protocol.EvsRefsReply{All: true, Refs: []*protocol.EvsHeadSummary{
			{RefId: refId[:], Version: 1, RefMode: protocol.EvsRefMode_EVS_REF_FILE},
		}})
		recorder.WriteHeader(http.StatusOK)
		recorder.Write(body)
	case request.Method == http.MethodGet && route == "objects":
		body, _ := proto.Marshal(&protocol.EvsObjectsReply{Objects: []*protocol.EvsListedObject{{Key: "objects/" + repo, ByteCount: 1024}}})
		recorder.WriteHeader(http.StatusOK)
		recorder.Write(body)
	case request.Method == http.MethodPost && route == "move":
		body, _ := io.ReadAll(request.Body)
		move := &protocol.EvsMoveRequest{}
		if err := proto.Unmarshal(body, move); err != nil {
			recorder.WriteHeader(http.StatusBadRequest)
			break
		}
		self.record(repo + " move " + move.GetTo().String())
		recorder.WriteHeader(http.StatusOK)
	case request.Method == http.MethodPut && route == "":
		self.record(repo + " place")
		recorder.WriteHeader(http.StatusOK)
	default:
		recorder.WriteHeader(http.StatusNotFound)
	}
	return recorder.Result(), nil
}

func (self *fs133Store) record(call string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls = append(self.calls, call)
}

// The calls naming repoId.
func (self *fs133Store) callsOf(repoId sidecar.Id) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []string{}
	for _, call := range self.calls {
		if rest, ok := strings.CutPrefix(call, fmt.Sprintf("%x ", repoId[:])); ok {
			calls = append(calls, rest)
		}
	}
	return calls
}

// No call reaches gkm: the routes a clash's effect calls carry no keys.
type fs133Gkm struct {
	sidecar.GkmClient
}

// A config writer's seam over two fixed configs, recording what it signs and making it the destination's.
type fs133Seam struct {
	stateLock sync.Mutex
	configs   map[sidecar.Id]*sidecar.StorageConfigState
	signed    []*sidecar.StorageConfigState
}

func (self *fs133Seam) ReadConfig(ctx context.Context, repo *sidecar.EvsRepo, maxByteCount int64) (*sidecar.StorageConfigState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if config := self.configs[repo.RepoId()]; config != nil {
		if maxByteCount < int64(len(config.Policy)) {
			return nil, fmt.Errorf("%w: a policy past its bound", sidecar.ErrStorageMergeRefused)
		}
		return config, nil
	}
	return nil, errors.New("no config of the repo")
}

func (self *fs133Seam) SignConfig(ctx context.Context, destination *sidecar.EvsRepo, held []byte, policy []byte, names []*sidecar.StorageConfigName) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	config := self.configs[destination.RepoId()]
	if !bytes.Equal(config.Policy, held) {
		return errors.New("a sign over another policy than the config's")
	}
	self.signed = append(self.signed, &sidecar.StorageConfigState{Policy: bytes.Clone(policy), Names: slices.Clone(names)})
	names = append(slices.Clone(config.Names), names...)
	if policy == nil {
		// the destination's as it stands
		policy = config.Policy
	}
	self.configs[destination.RepoId()] = &sidecar.StorageConfigState{Policy: bytes.Clone(policy), Names: names}
	return nil
}

func (self *fs133Seam) signs() []*sidecar.StorageConfigState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.signed)
}

// Pixel's island config and the hosted one it meets.
const (
	fs133SourcePolicy = `{
	// Pixel's island
	"tagOwners": { "tag:ci": ["autogroup:admin"], "tag:shared": ["autogroup:admin"] },
	"grants": [ { "src": ["tag:ci"], "dst": ["evs:builds"], "allow": ["write"] } ],
}`
	fs133DestinationPolicy = `{
	// the hosted config, its writer's comments kept
	"tagOwners": { "tag:shared": ["autogroup:admin"] },
}`
)

type fs133World struct {
	records     sidecar.SidecarStore
	source      *fs133Store
	destination *fs133Store
	seam        *fs133Seam
	merges      *sidecar.StorageMergeRegistry

	stateLock sync.Mutex
	merged    map[sidecar.Id]int
	kill      sidecar.StorageMigrateBarrier
	// the kill the barrier last answered, which the engine hands back as it was
	killed error

	engine      *sidecar.StorageMigrationEngine
	clients     []*sidecar.EvsClient
	migrationId sidecar.Id
	pixel       sidecar.Id
	repos       []*sidecar.SidecarMigrationRepo
	held        []*sidecar.SidecarMigrationRepo
	config      *sidecar.SidecarMigrationRepo
	mailcfg     *sidecar.SidecarMigrationRepo
	notes       *sidecar.SidecarMigrationRepo
	heldNotes   *sidecar.SidecarMigrationRepo
	// the clashes as detection gave them, by repo
	clashes map[sidecar.Id]*sidecar.SidecarMigrationClash
}

func newFs133World() *fs133World {
	world := &fs133World{
		records: sidecartest.NewFakeStore().Root(), source: &fs133Store{}, destination: &fs133Store{},
		merged: map[sidecar.Id]int{}, migrationId: sidecar.NewId(), pixel: sidecar.NewId(),
		clashes: map[sidecar.Id]*sidecar.SidecarMigrationClash{},
	}
	world.notes = &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes", Admin: true}
	world.mailcfg = &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG, Admin: true}
	world.config = &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_CONFIG, Admin: true}
	world.repos = []*sidecar.SidecarMigrationRepo{world.notes, world.mailcfg, world.config}
	world.heldNotes = &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Name: "notes"}
	heldConfig := &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_CONFIG}
	world.held = []*sidecar.SidecarMigrationRepo{
		world.heldNotes, heldConfig, {RepoId: sidecar.NewId(), Kind: protocol.RepoKind_REPO_KIND_MAILCFG},
	}
	world.seam = &fs133Seam{configs: map[sidecar.Id]*sidecar.StorageConfigState{
		world.config.RepoId: {Policy: []byte(fs133SourcePolicy), Names: []*sidecar.StorageConfigName{{ClientId: sidecar.NewId(), Name: "phone"}}},
		heldConfig.RepoId:   {Policy: []byte(fs133DestinationPolicy)},
	}}
	// the files merge of notes, a recording stand-in; the config's the real one, over the seam
	world.merges = sidecar.StorageMerges()
	world.merges.Register(protocol.RepoKind_REPO_KIND_GENERAL, func(ctx context.Context, args *sidecar.StorageMergeArgs) (*sidecar.StorageMergeResult, error) {
		if args.Destination.RepoId() != world.heldNotes.RepoId || !args.KeepBoth || args.SourceLabel != "Pixel" {
			return nil, fmt.Errorf("notes' merge was given %s into %s", args.Source.RepoId(), args.Destination.RepoId())
		}
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.merged[args.Source.RepoId()] += 1
		return &sidecar.StorageMergeResult{Written: 1}, nil
	})
	return world
}

// The mover's client of a store: its routes, a signer that signs nothing.
func (self *fs133World) client(store *fs133Store) (*sidecar.EvsClient, error) {
	identity := &sidecar.SidecarIdentity{NetworkId: sidecar.NewId(), SidecarId: sidecar.NewId(), ClientId: sidecar.NewId()}
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId: identity.NetworkId,
		EvsUrl:    "https://evs.example",
		Transport: store,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			return "a token the fake store takes", nil
		},
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
			return nil, errors.New("a clash's effect signs nothing here")
		},
		Identity: func() *sidecar.SidecarIdentity { return identity },
		Gkm:      &fs133Gkm{},
		Store:    sidecartest.NewFakeStore().Root(),
		Log:      sidecar.NewNoopLogger(),
		Settings: sidecar.DefaultEvsSettings(),
	})
	if err != nil {
		return nil, err
	}
	self.clients = append(self.clients, client)
	return client, nil
}

// An engine from the records alone, as a restarted device's.
func (self *fs133World) restart() error {
	source, err := self.client(self.source)
	if err != nil {
		return err
	}
	destination, err := self.client(self.destination)
	if err != nil {
		return err
	}
	self.engine, err = sidecar.NewStorageMigrationEngine(&sidecar.StorageMigrationEngineArgs{
		Store: self.records,
		Client: func(ctx context.Context, ref sidecar.StorageStoreRef) (*sidecar.EvsClient, error) {
			if ref.Mode == sidecar.StorageModeHosted {
				return destination, nil
			}
			return source, nil
		},
		Repos: func(ctx context.Context, ref sidecar.StorageStoreRef) ([]*sidecar.SidecarMigrationRepo, error) {
			return self.held, nil
		},
		Barrier: func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if barrier != self.kill {
				return nil
			}
			self.kill = ""
			self.killed = sidecar.StorageMigrateKill(barrier)
			return self.killed
		},
		Rename: func(ctx context.Context, migrationId sidecar.Id, destination sidecar.StorageStoreRef, repoId sidecar.Id, name string) error {
			return errors.New("no keep both is answered here")
		},
		Merges: self.merges,
		Config: self.seam,
	})
	return err
}

func (self *fs133World) killAt(barrier sidecar.StorageMigrateBarrier) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kill = barrier
}

// Whether err is the kill the barrier last answered.
func (self *fs133World) isKill(err error) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.killed != nil && errors.Is(err, self.killed)
}

func (self *fs133World) mergedCount(repoId sidecar.Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.merged[repoId]
}

// Proposes the move up and starts it: detection's clashes in D-UI-5's order, each with its kind's choices, nothing
// moved.
func (self *fs133World) detect(ctx context.Context, net *Net) error {
	if err := self.restart(); err != nil {
		return err
	}
	pixel := self.pixel
	_, err := self.engine.Propose(ctx, &sidecar.StorageMigrationProposal{
		MigrationId: self.migrationId, Reason: sidecar.SidecarMigrationUpgrade,
		Source:       sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &pixel, Name: "Pixel"},
		Destinations: []sidecar.StorageStoreRef{{Mode: sidecar.StorageModeHosted}},
		Repos:        self.repos,
	})
	if err != nil {
		return err
	}
	migration, err := self.engine.Start(ctx, self.migrationId, sidecar.Id{}, sidecar.SidecarActConfirmed)
	if !errors.Is(err, sidecar.ErrStorageClashOpen) {
		return fmt.Errorf("the start: %v", err)
	}
	merge, skip, keepBoth := sidecar.SidecarMigrationMerge, sidecar.SidecarMigrationSkip, sidecar.SidecarMigrationKeepBoth
	want := []struct {
		repo    *sidecar.SidecarMigrationRepo
		choices []sidecar.SidecarMigrationResolution
		kept    string
	}{
		{repo: self.config, choices: []sidecar.SidecarMigrationResolution{merge, skip}},
		{repo: self.mailcfg, choices: []sidecar.SidecarMigrationResolution{merge, skip}},
		{repo: self.notes, choices: []sidecar.SidecarMigrationResolution{keepBoth, merge, skip}, kept: "notes (Pixel)"},
	}
	for _, clash := range migration.Clashes {
		self.clashes[clash.RepoId] = clash
	}
	if len(migration.Clashes) != len(want) {
		return fmt.Errorf("%d clashes", len(migration.Clashes))
	}
	for i, wanted := range want {
		clash := self.clashes[wanted.repo.RepoId]
		if clash == nil || clash.Order != i+1 || clash.ClashId == nil || !slices.Equal(clash.Choices, wanted.choices) || clash.KeepBothName != wanted.kept {
			return fmt.Errorf("clash %d of %s: %+v", i+1, wanted.repo.Kind, clash)
		}
	}
	return nil
}

// Keep both of a singleton, by its clash and by its repo, and an agent's answer: each refused, nothing recorded.
func (self *fs133World) refuse(ctx context.Context, net *Net) error {
	if _, err := self.engine.ResolveClash(ctx, *self.clashes[self.config.RepoId].ClashId, string(sidecar.SidecarMigrationKeepBoth), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageClashChoice) {
		return fmt.Errorf("keep both of the config: %v", err)
	}
	if _, err := self.engine.Resolve(ctx, self.migrationId, self.mailcfg.RepoId, sidecar.SidecarMigrationKeepBoth, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrStorageClashChoice) {
		return fmt.Errorf("keep both of mailcfg: %v", err)
	}
	if _, err := self.engine.ResolveClash(ctx, *self.clashes[self.notes.RepoId].ClashId, string(sidecar.SidecarMigrationMerge), sidecar.SidecarActMcp); !errors.Is(err, sidecar.ErrStorageRefused) {
		return fmt.Errorf("an agent's answer: %v", err)
	}
	migration, err := self.engine.Get(self.migrationId)
	if err != nil {
		return err
	}
	for _, clash := range migration.Clashes {
		if clash.Choice != "" {
			return fmt.Errorf("a refused answer was recorded: %s", clash.Choice)
		}
	}
	return nil
}

// Answers mailcfg skip and notes merge, by clash and by repo: the run waits for the config's answer.
func (self *fs133World) answer(ctx context.Context, net *Net) error {
	if _, err := self.engine.ResolveClash(ctx, *self.clashes[self.mailcfg.RepoId].ClashId, string(sidecar.SidecarMigrationSkip), sidecar.SidecarActConfirmed); err != nil {
		return err
	}
	migration, err := self.engine.Resolve(ctx, self.migrationId, self.notes.RepoId, sidecar.SidecarMigrationMerge, sidecar.SidecarActConfirmed)
	if err != nil {
		return err
	}
	if migration.State != sidecar.SidecarMigrationClashed {
		return fmt.Errorf("the run went on with the config's clash open: %s", migration.State)
	}
	return nil
}

// Answers the config's merge, killed between the answer and its effect when killed, then restarts.
func (self *fs133World) answerConfig(killed bool) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		if killed {
			self.killAt(sidecar.StorageMigrateBarrierResolve)
		}
		_, err := self.engine.ResolveClash(ctx, *self.clashes[self.config.RepoId].ClashId, string(sidecar.SidecarMigrationMerge), sidecar.SidecarActConfirmed)
		if !killed {
			return err
		}
		if !self.isKill(err) {
			return fmt.Errorf("the answer killed before its effect: %v", err)
		}
		if err := self.restart(); err != nil {
			return err
		}
		migration, err := self.engine.Get(self.migrationId)
		if err != nil {
			return err
		}
		for _, clash := range migration.Clashes {
			if clash.RepoId == self.config.RepoId && clash.Choice != sidecar.SidecarMigrationMerge {
				return errors.New("the kill lost the config's answer")
			}
		}
		// the restarted engine runs the recorded answers
		if _, err := self.engine.Resume(ctx, self.migrationId, sidecar.SidecarActConfirmed); err != nil {
			return err
		}
		return nil
	}
}

// The config's merge waits for its review, only that repo waiting: notes merged once and freed, mailcfg skipped.
func (self *fs133World) expectReview(ctx context.Context, net *Net) error {
	migration, err := self.engine.Get(self.migrationId)
	if err != nil {
		return err
	}
	if migration.State != sidecar.SidecarMigrationClashed {
		return fmt.Errorf("the migration is %s while the review waits", migration.State)
	}
	for _, clash := range migration.Clashes {
		if clash.RepoId == self.config.RepoId && (!clash.Review || len(clash.ReviewItems) != 3) {
			return fmt.Errorf("the config's review: %v with %d items", clash.Review, len(clash.ReviewItems))
		}
	}
	for _, repo := range migration.Repos {
		want := map[sidecar.Id]sidecar.SidecarMigrationStep{
			self.config.RepoId: sidecar.SidecarMigrationStepReview, self.notes.RepoId: sidecar.SidecarMigrationStepFreed,
			self.mailcfg.RepoId: sidecar.SidecarMigrationStepSkipped,
		}[repo.RepoId]
		if repo.Step != want {
			return fmt.Errorf("%s at %s, wanted %s", repo.Kind, repo.Step, want)
		}
	}
	if self.mergedCount(self.notes.RepoId) != 1 {
		return fmt.Errorf("notes merged %d times", self.mergedCount(self.notes.RepoId))
	}
	if calls := self.source.callsOf(self.notes.RepoId); !slices.Equal(calls, []string{"move EVS_REPO_MOVING", "move EVS_REPO_MOVED"}) {
		return fmt.Errorf("notes' source: %v", calls)
	}
	return nil
}

// A config writer approves the review's items whose label starts with one of prefixes, killed between the approval
// and its effect when killed; the restarted engine signs.
func (self *fs133World) approve(killed bool, prefixes ...string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		migration, err := self.engine.Get(self.migrationId)
		if err != nil {
			return err
		}
		approved := []string{}
		for _, clash := range migration.Clashes {
			if clash.RepoId != self.config.RepoId {
				continue
			}
			for _, item := range clash.ReviewItems {
				if slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(item.Kind+" "+item.Label, prefix) }) {
					approved = append(approved, item.Id)
				}
			}
		}
		clashId := *self.clashes[self.config.RepoId].ClashId
		if killed {
			self.killAt(sidecar.StorageMigrateBarrierResolve)
		}
		_, err = self.engine.ApproveConfigMerge(ctx, clashId, approved, sidecar.SidecarActConfirmed)
		if !killed {
			return err
		}
		if !self.isKill(err) {
			return fmt.Errorf("the approval killed before its effect: %v", err)
		}
		if len(self.seam.signs()) != 0 {
			return errors.New("a sign before the approval's effect")
		}
		if err := self.restart(); err != nil {
			return err
		}
		_, err = self.engine.Resume(ctx, self.migrationId, sidecar.SidecarActConfirmed)
		return err
	}
}

// The end: done, the config signed once with only what was approved, mailcfg's source untouched.
func (self *fs133World) expectSigned(policyHas []string, policyLacks []string, names int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		migration, err := self.engine.Get(self.migrationId)
		if err != nil {
			return err
		}
		if migration.State != sidecar.SidecarMigrationDone {
			return fmt.Errorf("the migration ended %s", migration.State)
		}
		signs := self.seam.signs()
		if len(signs) != 1 || len(signs[0].Names) != names {
			return fmt.Errorf("%d signs", len(signs))
		}
		policy := string(signs[0].Policy)
		if _, err := sidecar.ParseAclPolicy(signs[0].Policy); err != nil {
			return fmt.Errorf("the signed policy: %v", err)
		}
		for _, has := range append(policyHas, "// the hosted config, its writer's comments kept") {
			if !strings.Contains(policy, has) {
				return fmt.Errorf("the signed policy lacks %s", has)
			}
		}
		for _, lacks := range policyLacks {
			if strings.Contains(policy, lacks) {
				return fmt.Errorf("the signed policy holds %s, which was not approved", lacks)
			}
		}
		if calls := self.source.callsOf(self.mailcfg.RepoId); len(calls) != 0 {
			return fmt.Errorf("the skipped repo's source: %v", calls)
		}
		for _, client := range self.clients {
			client.Close()
		}
		return nil
	}
}

// FI-33's part the row needs: each answer's effect once, a skipped repo's source never moved, and the config's source
// unmoved while its clash waits for an answer or a review.
func (self *fs133World) effectsOnce() Invariant {
	return NewInvariant("FS-133 each answer's effect once", func(ctx context.Context, oracle *Oracle) error {
		if 1 < self.mergedCount(self.notes.RepoId) {
			return errors.New("notes merged twice")
		}
		if 1 < len(self.seam.signs()) {
			return errors.New("the config signed twice")
		}
		if calls := self.source.callsOf(self.mailcfg.RepoId); len(calls) != 0 {
			return fmt.Errorf("the skipped repo's source moved: %v", calls)
		}
		if self.engine == nil {
			return nil
		}
		migration, err := self.engine.Get(self.migrationId)
		if err != nil {
			return err
		}
		for _, clash := range migration.Clashes {
			if clash.RepoId == self.config.RepoId && clash.Open() && len(self.source.callsOf(self.config.RepoId)) != 0 {
				return errors.New("the config's source moved while its clash waited")
			}
		}
		return nil
	})
}

// See the file header.
func Fs133Clashes(net *Net) *Schedule {
	world := newFs133World()
	steps := []*Step{
		{Actor: "driver", Action: world.detect},
		{Actor: "person", Action: world.refuse},
		{Actor: "person", Action: world.answer},
		{Actor: "person", Action: world.answerConfig(true)},
		{Actor: "check", Action: world.expectReview},
		{Actor: "writer", Action: world.approve(true, "tag ")},
		{Actor: "check", Action: world.expectSigned([]string{`"tag:ci"`}, []string{"evs:builds", "Pixel's island"}, 0)},
	}
	return &Schedule{
		Id: "FS-133", Steps: steps, Check: []Invariant{world.effectsOnce()}, Tiers: []Tier{TierT2},
		Refuses: "keep both of a singleton, by its clash and by its repo, and an answer not the person's confirmed act",
	}
}

// See the file header.
func Fs133Answered(net *Net) *Schedule {
	world := newFs133World()
	steps := []*Step{
		{Actor: "driver", Action: world.detect},
		{Actor: "person", Action: world.answer},
		{Actor: "person", Action: world.answerConfig(false)},
		{Actor: "check", Action: world.expectReview},
		{Actor: "writer", Action: world.approve(false, "tag ", "rule ", "name ")},
		{Actor: "check", Action: world.expectSigned([]string{`"tag:ci"`, "evs:builds"}, nil, 1)},
	}
	return &Schedule{Id: "FS-133", Steps: steps, Check: []Invariant{world.effectsOnce()}, Tiers: []Tier{TierT2}}
}
