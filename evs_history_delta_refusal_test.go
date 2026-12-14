//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A history diff that does not apply refuses its version (owner decision 815): ErrEvsGitDeltaInvalid and
// ErrEvsGitDeltaTooLarge are a version's own fault, as other malformed content is, so export, the bundled git's fetch
// and the desktop sync each refuse the version, alarm version_rule once and stop the ref at the version before it, and
// a replay after that ends with no error. Before, each ended its replay with the delta's error, every time again.

package sidecar

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A history diff that does not apply: its body, on main's first blob, and the error that refuses its version.
type evsTestMalformedHistoryDiff struct {
	label string
	delta []byte
	err   error
}

// The base and the middle blob every malformed diff is between, and the tip's content.
func evsTestHistoryDiffContents() (base []byte, middle []byte, tip []byte) {
	return []byte("one\n"), []byte("one and a half\n"), []byte("two\n")
}

// A base size that is not the base's, and a result past EvsFileMaxByteCount.
func evsTestMalformedHistoryDiffs() []*evsTestMalformedHistoryDiff {
	base, middle, _ := evsTestHistoryDiffContents()
	return []*evsTestMalformedHistoryDiff{
		{
			label: "another base size",
			delta: evsGitDeltaAppendSize(evsGitDeltaAppendSize(nil, int64(len(base))+1), int64(len(middle))),
			err:   ErrEvsGitDeltaInvalid,
		},
		{
			label: "a result past the bound",
			delta: evsGitDeltaAppendSize(evsGitDeltaAppendSize(nil, int64(len(base))), EvsFileMaxByteCount+1),
			err:   ErrEvsGitDeltaTooLarge,
		},
	}
}

// main's c1, then one push carrying c2a and c2, c2a's blob the malformed diff on c1's; and c1, where every replay
// leaves main.
func newEvsTestHistoryDiffWorld(t *testing.T, malformed *evsTestMalformedHistoryDiff) (*evsTestWorld, EvsGitOid) {
	t.Helper()
	base, middle, tip := evsTestHistoryDiffContents()
	world := newEvsTestWorld(t)
	email := evsTestId("world client").String() + evsCommitterDomain
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email}
	c1, sealed1 := history.commit(history.tree(map[string]EvsGitOid{"a": history.blob(string(base))}, nil), email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: EvsMainRefName, newTip: &c1, commits: []*protocol.EvsSealedCommit{sealed1},
		// the root's entry as well as a's: the sync engine holds a push to its tree's change (8.2.4)
		changes: []*evsTestChange{{path: "", children: []string{"a"}}, {path: "a", content: base}},
	})
	c2a, sealed2a := history.commit(history.tree(map[string]EvsGitOid{"a": history.blob(string(middle))}, nil), email, c1)
	c2, sealed2 := history.commit(history.tree(map[string]EvsGitOid{"a": history.blob(string(tip))}, nil), email, c2a)
	world.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &c1, newTip: &c2, commits: []*protocol.EvsSealedCommit{sealed2a, sealed2},
		history: []*evsTestHistoryBlob{{content: middle, base: base, delta: malformed.delta}},
		changes: []*evsTestChange{{path: "a", content: tip}},
	})
	return world, c1
}

// The reader's alarms: version_rule, count times.
func evsTestHistoryDiffAlarmed(t *testing.T, label string, reader *evsTestClient, count int) {
	t.Helper()
	alarms := reader.eventsOf(SidecarEventEvsAlarm)
	if len(alarms) != count {
		t.Fatalf("%s: alarms %v", label, alarms)
	}
	for _, alarm := range alarms {
		if alarm.EvsAlarm != SidecarEvsAlarmVersionRule {
			t.Fatalf("%s: alarms %v", label, alarms)
		}
	}
}

// Export refuses version 2, the delta's error its reason, and leaves main at c1; a second export refuses it again, each
// with no error.
func TestEvsExportRefusesAHistoryDiffThatDoesNotApply(t *testing.T) {
	for _, malformed := range evsTestMalformedHistoryDiffs() {
		world, c1 := newEvsTestHistoryDiffWorld(t, malformed)
		reader := world.reader(t, evsTestId("exporter"))
		for attempt := range 2 {
			result, err := reader.client.Repo(world.repoId).Export(context.Background(), &EvsExportArgs{Dir: filepath.Join(t.TempDir(), "export.git")})
			if err != nil {
				t.Fatalf("%s: export %d: %v", malformed.label, attempt, err)
			}
			if len(result.Refs) != 1 || result.Refs[0].Tip != c1 || len(result.Refs[0].Refused) != 1 ||
				result.Refs[0].Refused[0].Version != 2 || !strings.Contains(result.Refs[0].Refused[0].Reason, malformed.err.Error()) {
				t.Fatalf("%s: export %d: %+v", malformed.label, attempt, result.Refs)
			}
		}
		evsTestHistoryDiffAlarmed(t, malformed.label, reader, 2)
	}
}

// A fetch refuses version 2, the delta's error its reason, and leaves main at c1; a second goes on past it, each with no
// error.
func TestEvsFetchRefusesAHistoryDiffThatDoesNotApply(t *testing.T) {
	ctx := context.Background()
	for _, malformed := range evsTestMalformedHistoryDiffs() {
		world, c1 := newEvsTestHistoryDiffWorld(t, malformed)
		reader := world.reader(t, evsTestId("fetcher"))
		repository := gitTestEvsRepository(t, world.repoId, reader, "")
		fetched, err := repository.Fetch(ctx, []string{string(EvsMainRefName)})
		if err != nil {
			t.Fatalf("%s: %v", malformed.label, err)
		}
		if len(fetched.Refs) != 1 || fetched.Refs[0].Tip == nil || *fetched.Refs[0].Tip != c1 || fetched.Refs[0].ToVersion != 2 ||
			len(fetched.Refs[0].Refused) != 1 || fetched.Refs[0].Refused[0].Version != 2 ||
			!strings.Contains(fetched.Refs[0].Refused[0].Reason, malformed.err.Error()) {
			t.Fatalf("%s: the fetch: %+v", malformed.label, fetched.Refs)
		}
		// the next fetch resumes past the refused version, which the worktree kept stopped
		again, err := repository.Fetch(ctx, []string{string(EvsMainRefName)})
		if err != nil {
			t.Fatalf("%s: %v", malformed.label, err)
		}
		if len(again.Refs) != 1 || again.Refs[0].Tip == nil || *again.Refs[0].Tip != c1 || again.Refs[0].FromVersion != 2 ||
			again.Refs[0].ToVersion != 2 || len(again.Refs[0].Refused) != 0 {
			t.Fatalf("%s: the fetch after: %+v", malformed.label, again.Refs)
		}
		evsTestHistoryDiffAlarmed(t, malformed.label, reader, 1)
	}
}

// Device B's sync refuses version 2 and leaves main at c1; a second replay goes on past it, each with no error.
func TestEvsSyncRefusesAHistoryDiffThatDoesNotApply(t *testing.T) {
	ctx := context.Background()
	for _, malformed := range evsTestMalformedHistoryDiffs() {
		world, c1 := newEvsTestHistoryDiffWorld(t, malformed)
		reader := world.reader(t, evsTestId("device b"))
		mounts, err := NewEvsMounts(reader.client, t.TempDir(), evsTestGitRunner(t))
		if err != nil {
			t.Fatalf("%s: %v", malformed.label, err)
		}
		mount, err := mounts.Add(ctx, world.repoId, &EvsMountArgs{AgentLabel: "device b"})
		if err != nil {
			t.Fatalf("%s: %v", malformed.label, err)
		}
		for attempt := range 2 {
			if err := mount.Sync().Replay(ctx, world.refId); err != nil {
				t.Fatalf("%s: replay %d: %v", malformed.label, attempt, err)
			}
			ref, err := mount.Sync().GitRef(ctx, world.refId)
			if err != nil || ref.Version != 2 || ref.StuckAt != 2 || !evsOidEqual(ref.Tip, &c1) || !evsOidEqual(ref.AppliedTip, &c1) {
				t.Fatalf("%s: replay %d: the record %+v, %v", malformed.label, attempt, ref, err)
			}
		}
		if local, err := mount.localRef(ctx, "refs/heads/main"); err != nil || local == nil || *local != c1 {
			t.Fatalf("%s: main is %v, %v", malformed.label, local, err)
		}
		evsTestHistoryDiffAlarmed(t, malformed.label, reader, 1)
	}
}
