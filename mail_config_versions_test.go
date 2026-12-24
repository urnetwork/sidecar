package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A path's random history: the owner's two devices and two other members write, pause, redirect, remove and make the
// label again.
func commitRandomMailConfigVersions(t *testing.T, repo *mailConfigTestRepo, path string, random *rand.Rand, count int) {
	signerIds := []Id{testMailConfigPhoneId, testMailConfigDesktopId, testMailConfigOtherId, testMailConfigOtherId, testMailConfigOtherId, evsTestId("mailcfg third member")}
	states := []protocol.MailBurnerState{
		protocol.MailBurnerState_MAIL_BURNER_LIVE, protocol.MailBurnerState_MAIL_BURNER_LIVE, protocol.MailBurnerState_MAIL_BURNER_PAUSED,
		protocol.MailBurnerState_MAIL_BURNER_PAUSED, protocol.MailBurnerState_MAIL_BURNER_BURNED,
	}
	isStanding := false
	for range count {
		signerId := signerIds[random.IntN(len(signerIds))]
		if isStanding && random.IntN(4) == 0 {
			repo.commit(path, signerId, nil)
			isStanding = false
			continue
		}
		mailboxId := testMailConfigMailboxId
		if random.IntN(3) == 0 {
			mailboxId = testMailConfigOtherBoxId
		}
		content := testMailConfigBurnerBytes(t, mailboxId, states[random.IntN(len(states))])
		if random.IntN(12) == 0 {
			content = []byte("no record")
		}
		repo.commit(path, signerId, content)
		isStanding = true
	}
}

func sameMailConfigReplay(a *mailConfigReplay, b *mailConfigReplay) bool {
	if a.everStood != b.everStood || a.standing != b.standing || a.headVersion != b.headVersion || a.lifeVersion != b.lifeVersion ||
		a.lifeSignerId != b.lifeSignerId || !bytes.Equal(a.lifeContent, b.lifeContent) || (a.record == nil) != (b.record == nil) {
		return false
	}
	return a.record == nil || proto.Equal(a.record.burner, b.record.burner) && a.record.creatorSidecarId == b.record.creatorSidecarId &&
		a.record.createdVersion == b.record.createdVersion && a.record.mailboxRepoId == b.record.mailboxRepoId &&
		a.record.lifeHonored == b.record.lifeHonored && a.record.removedForever == b.record.removedForever
}

// A replay that keeps two versions a writer comes to what one that keeps them all does, or says it can't tell.
func TestMailConfigRunsCountAsTheirVersions(t *testing.T) {
	const historyCount = 3000
	random := rand.New(rand.NewPCG(17, 29))
	name, ok := mailConfigBurnerName("otter-4821")
	if !ok {
		t.Fatal("the label")
	}
	runCount, unreadCount := 0, 0
	for index := range historyCount {
		repo, authority := newMailConfigTestWorld(t)
		commitRandomMailConfigVersions(t, repo, name.path, random, 1+random.IntN(24))
		replayWith := func(maxCount int, held *mailConfigRecord) (*mailConfigReplay, error) {
			device := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
				args.Settings.ReplayVersionMaxCount = maxCount
			})
			return device.config.replay(context.Background(), name, held)
		}
		whole, err := replayWith(1000, nil)
		if err != nil {
			t.Fatal(err)
		}
		if index%2 == 1 {
			// a reader that honored a record before, and reads on after more versions
			held := whole.record
			commitRandomMailConfigVersions(t, repo, name.path, random, 1+random.IntN(12))
			if whole, err = replayWith(1000, held); err != nil {
				t.Fatal(err)
			}
			var bounded *mailConfigReplay
			if bounded, err = replayWith(2, held); err == nil && !sameMailConfigReplay(bounded, whole) {
				t.Fatalf("history %d, read on: %+v, unbounded %+v", index, bounded, whole)
			}
		}
		if index%2 == 0 {
			var bounded *mailConfigReplay
			if bounded, err = replayWith(2, nil); err == nil && !sameMailConfigReplay(bounded, whole) {
				t.Fatalf("history %d: %+v, unbounded %+v", index, bounded, whole)
			}
		}
		if err != nil && !errors.Is(err, ErrMailConfigReplayBound) {
			t.Fatal(err)
		}
		device := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, nil)
		versions, versionsErr := device.config.store.Versions(context.Background(), name.path, 2)
		if versionsErr != nil {
			t.Fatal(versionsErr)
		}
		switch {
		case err != nil:
			unreadCount += 1
		case slices.ContainsFunc(versions, func(version *mailConfigVersion) bool { return version.run != nil }):
			runCount += 1
		}
	}
	if runCount < historyCount/20 || unreadCount < historyCount/20 {
		t.Fatalf("of %d histories %d were judged by runs and %d unread: too few to tell", historyCount, runCount, unreadCount)
	}
}

// Stretches walked apart join to the versions one walk notes.
func TestMailConfigVersionsJoin(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 5))
	for range 500 {
		repo := newMailConfigTestRepo()
		path := testMailConfigBurnerPath(t, "otter-4821")
		commitRandomMailConfigVersions(t, repo, path, random, 2+random.IntN(30))
		all := []*mailConfigVersion{}
		for _, version := range slices.Backward(repo.pathVersions[path]) {
			all = append(all, &mailConfigVersion{
				Version: version.version, SignerSidecarId: version.signerId, Removed: version.removed, Created: random.IntN(4) == 0,
			})
		}
		whole, newer, older := newMailConfigVersions(3), newMailConfigVersions(3), newMailConfigVersions(3)
		split := random.IntN(len(all))
		for index, version := range all {
			whole.add(version)
			// noted twice, as a walk whose next step failed does
			whole.add(version)
			if index < split {
				newer.add(version)
			} else {
				older.add(version)
			}
		}
		newer.joinBelow(older)
		if !reflect.DeepEqual(newer.list(), whole.list()) || newer.count != len(all) || whole.count != len(all) {
			t.Fatalf("%d versions split at %d: %+v, whole %+v", len(all), split, newer.list(), whole.list())
		}
	}
}

// Until a path is read to its first version, mail for it is a temporary failure and no unknown recipient, the record
// honored before is kept, and a Sync reads on though the path didn't move.
func TestMailConfigReadsAnUnfinishedPathOn(t *testing.T) {
	repo, authority := newMailConfigTestWorld(t)
	const address = "shop@otter-4821.acme.root.example"
	path := testMailConfigBurnerPath(t, "otter-4821")
	repo.commit(path, testMailConfigPhoneId, testMailConfigBurnerBytes(t, testMailConfigMailboxId, protocol.MailBurnerState_MAIL_BURNER_LIVE))
	phone := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
		args.Settings.MissRefreshInterval = time.Hour
	})
	phone.sync(t)
	repo.commit(path, testMailConfigOtherId, testMailConfigBurnerBytes(t, testMailConfigMailboxId, protocol.MailBurnerState_MAIL_BURNER_PAUSED))
	repo.unwalked = map[string]bool{path: true}
	phone.sync(t)
	if lookup, err := phone.config.Resolve(context.Background(), testMailConfigRecipient(t, address)); lookup.Known || !errors.Is(err, ErrMailConfigReplayUnfinished) {
		t.Fatalf("a path with versions left to walk: %+v, %v", lookup, err)
	}
	name, _ := mailConfigBurnerName("otter-4821")
	if held := phone.config.burnerEntries[name.key].honored(); held == nil || held.createdVersion != 1 {
		t.Fatalf("the record honored before: %+v", held)
	}
	repo.unwalked = nil
	phone.sync(t)
	if lookup := phone.resolve(t, address); !lookup.Known || lookup.MailboxRepoId != testMailConfigMailboxId {
		t.Fatalf("read to its first version: %+v", lookup)
	}
}

// Over evs, a read of more versions than one walks says so, and the next goes on: each version is read once, and one
// written meanwhile is found.
func TestMailConfigEvsVersionsGoOnWhereTheyStopped(t *testing.T) {
	const maxCount = 4
	ownerWriter := newEvsTestWriter(t)
	otherWriter := ownerWriter.otherWriter(t, "mailcfg other member")
	path := testMailConfigBurnerPath(t, "otter-4821")
	ownerWriter.server.know(path)
	ownerId := ownerWriter.test.client.args.Identity().SidecarId
	otherId := otherWriter.test.client.args.Identity().SidecarId
	ctx := context.Background()
	write := func(store *mailConfigEvsStore, version uint64) {
		t.Helper()
		content := testMailConfigBurnerBytes(t, testMailConfigMailboxId, protocol.MailBurnerState_MAIL_BURNER_LIVE)
		if _, err := store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: version}}); err != nil {
			t.Fatal(err)
		}
	}
	ownerStore, otherStore := newMailConfigEvsStore(ownerWriter.repo), newMailConfigEvsStore(otherWriter.repo)
	// a page of one version, so the walk is kept past its end
	ownerWriter.repo.client.settings.HistoryVersionCount = 1
	write(ownerStore, 0)
	for version := range uint64(9) {
		write(otherStore, version+1)
	}
	for range 2 {
		if _, err := ownerStore.Versions(ctx, path, maxCount); !errors.Is(err, ErrMailConfigReplayUnfinished) {
			t.Fatalf("a read of more versions than one walks: %v", err)
		}
	}
	check := func(newestVersion uint64) {
		t.Helper()
		versions, err := ownerStore.Versions(ctx, path, maxCount)
		if err != nil || len(versions) != 2 || versions[0].run == nil || versions[0].Version != newestVersion || versions[0].run.oldest.Version != 2 ||
			len(versions[0].run.signerVersions) != 1 || versions[0].run.signerVersions[otherId] == nil ||
			versions[1].Version != 1 || versions[1].SignerSidecarId != ownerId || !versions[1].Created {
			t.Fatalf("the path read to its first version: %+v, %v", versions, err)
		}
	}
	check(10)
	write(otherStore, 10)
	check(11)
	check(11)
}
