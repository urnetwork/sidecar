//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A merge into another log's repo whose key has not reached this device yet (DESIGN.md 11.13.1's clash row; HOME-4).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The keys of a device that its network's store just admitted: none of the repo, until another device hands them over.
type storageMergeTestLateKeys struct {
	*evsTestWriteGkm
	// what a read of the newest key answers for now, nil once the device holds it
	missing func() error
}

func (self *storageMergeTestLateKeys) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if err := self.missing(); err != nil {
		return nil, err
	}
	return self.evsTestWriteGkm.CurrentRepoKey(ctx, repoId)
}

func (self *storageMergeTestLateKeys) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	if err := self.missing(); err != nil {
		return nil, fmt.Errorf("%w: no delivery of generation 1 reached this device yet", ErrGkmKeyMissing)
	}
	return self.evsTestWriteGkm.EnsureWritable(ctx, repoId)
}

// A move of an island's mail addresses, one of them, into the network's, whose key this device is without for as long as
// missing says so of the count of the run's asks.
type storageMergeKeysTest struct {
	*storageMergeTest
	run     *storageMigrationRun
	repo    *SidecarMigrationRepo
	content []byte
	asks    int
	missing func(asks int) error
}

// The island's one address.
const storageMergeKeysTestPath = "addr/aa/sam@example.com"

// The move with its clash answered merge, before the run that cuts the island and merges it.
func newStorageMergeKeysTest(t *testing.T, retryTime time.Duration, missing func(asks int) error) *storageMergeKeysTest {
	t.Helper()
	const kind = protocol.RepoKind_REPO_KIND_MAILCFG
	test := &storageMergeKeysTest{storageMergeTest: newStorageMergeTest(t, kind), missing: missing}
	test.source.world.config.repo.Kind, test.destination.world.config.repo.Kind = kind, kind
	me, mailbox := test.source.world.signer.sidecarId, evsTestId("the mailbox")
	test.content = storageMergeTestRecord(t, &protocol.MailAddress{Mailbox: mailbox.Bytes(), Creator: me.Bytes()})
	test.write(test.source, storageMergeKeysTestPath, test.content)
	test.write(test.destination, "addr/bb/ann@example.com", test.content)
	test.destination.test.client.args.Gkm = &storageMergeTestLateKeys{evsTestWriteGkm: test.destination.gkm, missing: func() error {
		return test.missing(test.asks)
	}}

	clash := newStorageClashTest(t)
	clash.sourceClient, clash.destinationClient = test.source.test.client, test.destination.test.client
	engine := clash.engine()
	settings := *engine.settings
	settings.KeysRetryInterval, settings.KeysRetryTime = time.Millisecond, retryTime
	engine.settings = &settings
	test.repo = &SidecarMigrationRepo{RepoId: test.source.world.repoId, Kind: kind, Admin: true, Step: SidecarMigrationStepInventoried}
	held := []*SidecarMigrationRepo{{RepoId: test.destination.world.repoId, Kind: kind}}
	test.run = &storageMigrationRun{
		engine: engine, source: clash.sourceClient, destination: clash.destinationClient,
		migration: &SidecarMigration{
			MigrationId: clash.migrationId, Repos: []*SidecarMigrationRepo{test.repo}, State: SidecarMigrationRunning,
			Source: StorageStoreRef{Mode: StorageModeIsland}, Destination: &StorageStoreRef{Mode: StorageModeNetwork},
		},
		mergeAccess: &StorageMigrationMergeAccess{
			Repos:   func(ctx context.Context) ([]*SidecarMigrationRepo, error) { return held, nil },
			Readmit: func(ctx context.Context) ([]*StorageMigrateReadmit, error) { return nil, nil },
			TargetKeys: func(ctx context.Context, repoId Id) error {
				if repoId != test.destination.world.repoId {
					t.Errorf("the merge asks for the keys of %s", repoId)
				}
				test.asks += 1
				return nil
			},
		},
	}
	if err := test.run.drive(t.Context()); !errors.Is(err, ErrStorageClashOpen) || len(test.run.migration.Clashes) != 1 {
		t.Fatalf("the detection: %+v, %v", test.run.migration, err)
	}
	test.run.migration.Clashes[0].Choice = SidecarMigrationMerge
	return test
}

// Requires the run to end with the address in the network's repo and the island's released.
func (self *storageMergeKeysTest) requireDone(what string, err error, asks int) {
	self.t.Helper()
	if err != nil || self.run.migration.State != SidecarMigrationDone || self.repo.Step != SidecarMigrationStepFreed || self.asks != asks {
		self.t.Fatalf("%s: %s at %s after %d asks, %v", what, self.run.migration.State, self.repo.Step, self.asks, err)
	}
	self.require(storageMergeKeysTestPath, self.content)
}

// A device that its network's store just admitted moves its island there, and its key of the network's addresses is still
// on its way: the merge waits for it in the same run. It ended the move as failed for good, since the merge reads the
// repo before it writes, and a read says in other words than a write that no key is held.
func TestStorageMigrateMergeWaitsForItsKeyOfTheRepoItMergesInto(t *testing.T) {
	for _, onItsWay := range []error{
		fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable),
		fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, ErrGkmKeyMissing),
		fmt.Errorf("%w: generation 1", ErrGkmAuthAhead),
		fmt.Errorf("%w: generation 1", ErrGkmKeyMissing),
	} {
		test := newStorageMergeKeysTest(t, time.Minute, func(asks int) error {
			if asks < 3 {
				return onItsWay
			}
			return nil
		})
		test.requireDone(fmt.Sprintf("a key that comes at the third ask, after %q", onItsWay), test.run.drive(t.Context()), 3)
	}
}

// A key that does not come within the run's time leaves the move paused, not failed, its source whole and saying what it
// waits for, and the resume with the key there finishes it.
func TestStorageMigrateMergePausesWhereItsKeyDoesNotCome(t *testing.T) {
	missing := fmt.Errorf("%w: no generation of the repo is held", ErrGkmUnavailable)
	test := newStorageMergeKeysTest(t, 3*time.Millisecond, func(int) error { return missing })
	// the run's time is counted by its tries alone
	test.run.engine.args.Clock = func() time.Time { return time.Time{} }
	posted := test.posted()
	err := test.run.drive(t.Context())
	migration := test.run.migration
	if !errors.Is(err, errStorageMigrateSourcePending) || !errors.Is(err, ErrGkmUnavailable) || migration.State != SidecarMigrationPaused ||
		test.repo.Step != SidecarMigrationStepCut || test.asks != 4 {
		t.Fatalf("a key that never comes: %s at %s after %d asks, %v", migration.State, test.repo.Step, test.asks, err)
	}
	if !strings.Contains(migration.Error, "waits for its key of the repo it merges into") || test.posted() != posted {
		t.Fatalf("the paused move says %q, with %d writes", migration.Error, test.posted()-posted)
	}
	missing = nil
	test.requireDone("the resume with the key there", test.run.drive(t.Context()), 5)
}

// What is no key on its way is not waited for: a gkm that gives no answer stops the run at once, paused for its store, and
// another refusal ends it.
func TestStorageMigrateMergeWaitsForNoOtherError(t *testing.T) {
	refused := errors.New("the store refused")
	cases := []struct {
		err   error
		state SidecarMigrationState
	}{
		{err: gkmUnanswered("the generations"), state: SidecarMigrationPaused},
		{err: refused, state: SidecarMigrationFailed},
	}
	for _, c := range cases {
		test := newStorageMergeKeysTest(t, time.Minute, func(int) error { return c.err })
		err := test.run.drive(t.Context())
		if !errors.Is(err, c.err) || test.run.migration.State != c.state || test.asks != 1 {
			t.Errorf("%v: %s after %d asks, %v", c.err, test.run.migration.State, test.asks, err)
		}
		if test.repo.Step != SidecarMigrationStepCut {
			t.Errorf("%v: the repo is at %s", c.err, test.repo.Step)
		}
	}
}
