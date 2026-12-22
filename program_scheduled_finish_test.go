//go:build !ios_extension && !sidecar_http && !js

// Exercise completion and failure of scheduled program runs.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// A command string does not prove that this run put a commit on the named branch.
func TestProgramFinishCommitObservation(t *testing.T) {
	remote := (&GitRemoteUrl{Network: "test", RepoId: NewId()}).String()
	const branch = "nightly"
	first, last := EvsGitOid{1}, EvsGitOid{2}
	for _, name := range []string{"verified", "wrong branch", "unowned commit", "wrong tip", "taint", "replaced", "unpushed", "lost fetch", "already there", "duplicate", "later commit", "missing statement", "wrong order"} {
		observations := &programScheduledThreads{}
		for _, oid := range []EvsGitOid{first, last} {
			observations.observe(remote, branch, &GitCommitResult{Oid: oid, Branch: branch}, nil, false)
		}
		push := &GitPushResult{Branch: branch, RemoteBranch: branch, NewTip: &last, Created: true, PushId: NewId(), Version: 1, Commits: []EvsGitOid{first, last}}
		switch name {
		case "wrong branch":
			push.RemoteBranch = "elsewhere"
		case "wrong tip":
			push.NewTip = &first
		case "unowned commit":
			push.Commits = []EvsGitOid{{8}, first, last}
		case "replaced":
			push.OldTip = &first
		case "lost fetch":
			push.RefetchErr = errors.New("no current head")
		case "already there":
			push.UpToDate = true
		case "missing statement":
			push.Version = 0
		case "wrong order":
			push.Commits = []EvsGitOid{last, first}
		}
		if name != "unpushed" {
			observations.observe(remote, branch, nil, push, name == "taint")
		}
		if name == "duplicate" {
			observations.observe(remote, branch, nil, push, false)
		}
		if name == "later commit" {
			observations.observe(remote, branch, &GitCommitResult{Oid: EvsGitOid{3}, Branch: branch}, nil, false)
		}
		rows := observations.take()
		if len(rows) != 1 || len(observations.take()) != 0 {
			t.Fatal(name, "branch attribution was lost or reused")
		}
		row := rows[0]
		verified := !row.uncertain && row.tip != nil && *row.tip == last
		if verified != (name == "verified") {
			t.Fatal(name, "wrong decision", verified)
		}
	}
}

// The branch a run pushed is one thread, the program's own. What the scan of its workspace finds beside it stays, and so
// does the branch once a later commit has moved it.
func TestProgramFinishOneThreadForABranch(t *testing.T) {
	remote := (&GitRemoteUrl{Network: "test", RepoId: NewId()}).String()
	pushed, later := EvsGitOid{1}, EvsGitOid{2}
	observations := &programScheduledThreads{}
	observations.observe(remote, "nightly", &GitCommitResult{Oid: pushed, Branch: "nightly"}, nil, false)
	found := func(what ThreadWhat, branch string, tip EvsGitOid) *Thread {
		return &Thread{Kind: ThreadKindWork, What: what, Where: ThreadWhere{Repository: "/work/notes", Branch: branch, Oid: &tip}}
	}
	unpushed := []*Thread{found(ThreadWhatUnpushed, "nightly", pushed)}
	if left := observations.others(unpushed); len(left) != 1 {
		t.Fatal("a branch that was never pushed was left out")
	}
	observations.observe(remote, "nightly", nil, &GitPushResult{Branch: "nightly", RemoteBranch: "nightly", NewTip: &pushed, Created: true, PushId: NewId(),
		Version: 1, Commits: []EvsGitOid{pushed}}, false)
	findings := []*Thread{found(ThreadWhatUnmerged, "nightly", pushed), found(ThreadWhatUnmerged, "ideas", pushed), found(ThreadWhatUnmerged, "nightly", later),
		{Kind: ThreadKindWork, What: ThreadWhatUncommitted, Where: ThreadWhere{Repository: "/work/notes"}}}
	if left := observations.others(findings); len(left) != 3 || left[0] != findings[1] || left[1] != findings[2] || left[2] != findings[3] || len(findings) != 4 {
		t.Fatalf("the scan's findings are now %d of %d", len(left), len(findings))
	}
}

// Commits beside the branch the approval names are said to be on another one, whether or not each was verified.
func TestProgramFinishNamesTheWrongBranch(t *testing.T) {
	remote, other := (&GitRemoteUrl{Network: "test", RepoId: NewId()}).String(), (&GitRemoteUrl{Network: "test", RepoId: NewId()}).String()
	threads := &programScheduledThreads{grants: []ProgramStandingFinish{{Repository: remote, Branch: "nightly"}}}
	for _, c := range []struct {
		repository, branch string
		verified           bool
		want               string
	}{
		{repository: remote, branch: "nightly", verified: true, want: "Review the program's branch"},
		{repository: remote, branch: "nightly", want: "Check this branch. The run's commits could not all be verified there."},
		{repository: remote, branch: "main-notes", verified: true, want: "Check this branch. The run's commits are on it, not on nightly."},
		{repository: remote, branch: "main-notes", want: "Check this branch. The run's commits are on it, not on nightly."},
		{repository: other, branch: "main-notes", verified: true, want: "Review the program's branch"},
	} {
		if next := threads.next(&programBranchObservation{name: c.branch, repository: c.repository}, c.verified, DefaultThreadSettings().NextMaxCharCount); next != c.want {
			t.Errorf("%s in %s, verified %t: %q", c.branch, c.repository, c.verified, next)
		}
	}
}

// A held claim needs a complete signed predecessor on this same manifest and runner.
func TestProgramFinishClaimContinuity(t *testing.T) {
	runner, prior, now := NewId(), NewId(), NewId()
	manifest := sha256.Sum256([]byte("nightly"))
	for _, name := range []string{"verified", "changed owner", "changed manifest", "changed approval", "no claim", "different run", "stopped", "paused", "other runner", "wrong state", "changed program"} {
		original := &programScheduleVersion{entryId: NewId(), writer: runner, body: &protocol.ProgramScheduleBody{
			ProgramId: NewId().Bytes(), ScheduleId: NewId().Bytes(), ApprovalId: NewId().Bytes(),
			ManifestSha256: manifest[:], RunnerSidecarId: runner.Bytes(), State: programScheduleStateActive}}
		versions := map[Id]*programScheduleVersion{original.entryId: original}
		next := func(prev *programScheduleVersion, run Id, outcome string, ms int64) *programScheduleVersion {
			body := proto.Clone(prev.body).(*protocol.ProgramScheduleBody)
			body.Replaces = prev.entryId.Bytes()
			body.LastRunId = run.Bytes()
			body.LastOutcome = outcome
			body.LastTimeMillis = ms
			version := &programScheduleVersion{body: body, writer: runner, entryId: NewId()}
			versions[version.entryId] = version
			return version
		}
		claim := next(original, prior, ProgramScheduleRunning, 1)
		result := next(claim, prior, ProgramScheduleCompleted, 2)
		latest := next(result, now, ProgramScheduleRunning, 3)
		switch name {
		case "changed owner":
			result.writer = NewId()
		case "changed manifest":
			latest.body.ManifestSha256 = make([]byte, len(manifest))
		case "changed approval":
			latest.body.ApprovalId = NewId().Bytes()
		case "no claim":
			delete(versions, claim.entryId)
		case "different run":
			result.body.LastRunId = NewId().Bytes()
		case "stopped":
			result.body.LastOutcome = ProgramScheduleStopped
		case "paused":
			result.body.LastOutcome = ProgramSchedulePausedTimeout
		case "other runner":
			claim.writer = NewId()
		case "wrong state":
			result.body.State = 0
		case "changed program":
			latest.body.ProgramId = NewId().Bytes()
		}
		history := &programScheduleHistory{entries: versions}
		if got := history.finishedBranchRun(latest, runner, prior); got != (name == "verified") {
			t.Fatal(name, "wrong predecessor decision", got)
		}
		if history.finishedBranchRun(latest, runner, now) {
			t.Fatal(name, "current run is not a predecessor")
		}
	}
}

// The runtime scope is the immutable intersection. A changed scope, source, revision,
// signer, runner or evidence keeps the branch open even when its display name matches.
func TestProgramFinishExactBranch(t *testing.T) {
	testProgramFinishExactBranch(t, "verified")
}

// Adding the permission after invocation cannot grant it retroactively.
func TestProgramFinishExactBranchOmitted(t *testing.T) {
	testProgramFinishExactBranch(t, "omitted")
}

// A different branch at invocation cannot authorize the original branch.
func TestProgramFinishExactBranchNarrowed(t *testing.T) {
	testProgramFinishExactBranch(t, "narrowed")
}

// A rewritten work item no longer proves the approved branch.
func TestProgramFinishExactBranchRewritten(t *testing.T) {
	testProgramFinishExactBranch(t, "rewritten")
}

// Pending work cannot provide the final push proof.
func TestProgramFinishExactBranchPending(t *testing.T) {
	testProgramFinishExactBranch(t, "pending")
}

// Forked work needs an unambiguous successor.
func TestProgramFinishExactBranchForked(t *testing.T) {
	testProgramFinishExactBranch(t, "forked")
}

// The update needs the signed push itself.
func TestProgramFinishExactBranchMissingPush(t *testing.T) {
	testProgramFinishExactBranch(t, "missing push")
}

// The push provenance must identify the agent that owns the work.
func TestProgramFinishExactBranchDifferentAgent(t *testing.T) {
	testProgramFinishExactBranch(t, "different agent")
}

// Tainted evidence cannot close a branch.
func TestProgramFinishExactBranchTaintedEvidence(t *testing.T) {
	testProgramFinishExactBranch(t, "tainted evidence")
}

// Changing the target repository invalidates the permission.
func TestProgramFinishExactBranchChangedDestination(t *testing.T) {
	testProgramFinishExactBranch(t, "changed destination")
}

// Another source cannot inherit this permission.
func TestProgramFinishExactBranchChangedSource(t *testing.T) {
	testProgramFinishExactBranch(t, "changed source")
}

// A run cannot serve as its own predecessor.
func TestProgramFinishExactBranchCurrentRun(t *testing.T) {
	testProgramFinishExactBranch(t, "current run")
}

// A replaced work item cannot prove the original branch.
func TestProgramFinishExactBranchReplaced(t *testing.T) {
	testProgramFinishExactBranch(t, "replaced")
}

// An unverified statement cannot establish ownership.
func TestProgramFinishExactBranchUnverified(t *testing.T) {
	testProgramFinishExactBranch(t, "unverified")
}

// The source work item must actually be found.
func TestProgramFinishExactBranchInvented(t *testing.T) {
	testProgramFinishExactBranch(t, "invented")
}

// A pull alone cannot establish a push.
func TestProgramFinishExactBranchPullOnly(t *testing.T) {
	testProgramFinishExactBranch(t, "pull only")
}

// Only the designated holder may write the evidence.
func TestProgramFinishExactBranchForeignWriter(t *testing.T) {
	testProgramFinishExactBranch(t, "foreign writer")
}

// A signature by another holder cannot attest this push.
func TestProgramFinishExactBranchOtherSigner(t *testing.T) {
	testProgramFinishExactBranch(t, "other signer")
}

// A zero statement version cannot establish the update order.
func TestProgramFinishExactBranchChangedClock(t *testing.T) {
	testProgramFinishExactBranch(t, "changed clock")
}

// Evidence for a later version cannot close the original work.
func TestProgramFinishExactBranchLaterVersion(t *testing.T) {
	testProgramFinishExactBranch(t, "later version")
}

// The commit count must agree with the proof.
func TestProgramFinishExactBranchWrongCount(t *testing.T) {
	testProgramFinishExactBranch(t, "wrong count")
}

// A signed import cannot replace an observed update.
func TestProgramFinishExactBranchSignedImport(t *testing.T) {
	testProgramFinishExactBranch(t, "signed import")
}

// An update of a different reference cannot qualify.
func TestProgramFinishExactBranchOtherRef(t *testing.T) {
	testProgramFinishExactBranch(t, "other ref")
}

// A tainted run cannot use its standing permission.
func TestProgramFinishExactBranchSelfTaint(t *testing.T) {
	testProgramFinishExactBranch(t, "self taint")
}

// A flagged source cannot support automatic closure.
func TestProgramFinishExactBranchTaintedSource(t *testing.T) {
	testProgramFinishExactBranch(t, "tainted source")
}

// Each test owns a separate run store. Its instance closes when the test ends.
func testProgramFinishExactBranch(t *testing.T, name string) {
	t.Helper()
	remote := (&GitRemoteUrl{Network: "test", RepoId: NewId()}).String()
	original := ProgramStandingFinish{Repository: remote, Destination: remote, Branch: "nightly", Target: string(EvsMainRefName), Remote: "origin", Practice: ThreadFinishMerge}
	scope := &ProgramStandingScope{}
	if name != "omitted" {
		scope.FinishThreads = []ProgramStandingFinish{original}
	}
	if name == "narrowed" {
		scope.FinishThreads[0].Branch = "different"
	}
	ctx, call := testScheduledInvocation(t, HarnessToolGit, scope)
	if name == "omitted" {
		scope.FinishThreads = []ProgramStandingFinish{original}
	}
	if name == "narrowed" {
		scope.FinishThreads[0] = original
	}
	place := threadArchivePlace{Member: NewId(), Holder: NewId(), Vault: NewId()}
	old, agent, tip := NewId(), NewId(), EvsGitOid{4}
	item := &Thread{Id: NewId(), Found: true, Kind: ThreadKindWork, What: ThreadWhatChildBranch, State: ThreadStateOpen,
		WaitsOn: ThreadWaitsOnPerson, Where: ThreadWhere{Repository: remote, Branch: original.Branch, Oid: &tip, Count: 1},
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &old, AgentId: &agent}}
	row := &ThreadVersion{WriterSidecarId: place.Holder, EntryId: NewId(), Thread: item}
	proof := &programBranchProof{running: call.run, owner: place, grant: original, version: row}
	push := &protocol.EvsPush{SignerSidecarId: place.Holder.Bytes()}
	statement := &EvsVerifiedStatement{Statement: &EvsStatement{Push: push}, Version: 1}
	meta := &protocol.EvsSealedMetadata{RefName: []byte(original.Branch), Provenance: &protocol.EvsProvenance{AgentId: agent.Bytes()},
		Git: &protocol.EvsGitUpdate{NewTip: tip[:]}, Commits: []*protocol.EvsSealedCommit{{Object: []byte("commit")}}}
	switch name {
	case "rewritten":
		item.Where.Branch = "unrelated"
	case "pending":
		row.Pending = true
	case "forked":
		row.Forked = true
	case "missing push":
		statement.Statement.Push = nil
	case "different agent":
		meta.Provenance.AgentId = NewId().Bytes()
	case "tainted evidence":
		meta.Provenance.Tainted = true
	case "changed destination":
		proof.grant.Destination = "ur://other"
	case "changed source":
		item.Source.Kind = ThreadSourceFolder
	case "current run":
		old = call.run.Id()
	case "replaced":
		previous := NewId()
		row.Replaces = &previous
	case "unverified":
		item.Unverified = true
	case "invented":
		item.Found = false
	case "pull only":
		proof.grant.Practice = ThreadFinishPull
	case "foreign writer":
		row.WriterSidecarId = NewId()
	case "other signer":
		push.SignerSidecarId = NewId().Bytes()
	case "changed clock":
		statement.Version = 0
	case "later version":
		statement.Version = 2
	case "wrong count":
		item.Where.Count = 2
	case "signed import":
		meta.SignedImport = []byte("import")
	case "other ref":
		meta.RefName = []byte("other")
	case "self taint":
		if err := call.run.Taint(ctx, RunTaintUntrustedData); err != nil {
			t.Fatal(err)
		}
	case "tainted source":
		row.Flagged = true
	}
	if got := proof.checkPush(statement, meta) == nil; got != (name == "verified") {
		t.Fatal("wrong admitted branch", got)
	}
	if proof.current(ctx) == nil {
		t.Fatal("a command fixture cannot stand in for the verified current reader")
	}
}

// Group exactly once even when a display label tries to imitate another group.
func TestProgramFinishReviewGroup(t *testing.T) {
	program, agent, holder, run := NewId(), NewId(), NewId(), NewId()
	message := &protocol.SessionEntryBody{ProgramId: program.Bytes(), ScheduleId: NewId().Bytes()}
	encoded, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	header := &protocol.RecordHeader{Source: uint32(RecordSourceObserved), WriterSidecarId: holder.Bytes(), AgentId: agent.Bytes(), RunId: run.Bytes()}
	row := &RecordReadEntry{State: RecordEntryLive, Header: &StoredRecordHeader{Header: header}, Body: encoded}
	root := &programThreadRoot{agent: agent, holder: holder}
	root.observe(row)
	if root.refused || root.program != program {
		t.Fatal("lost signed root")
	}
	root.observe(row)
	if !root.refused {
		t.Fatal("accepted duplicate root")
	}
	wrong := &programThreadRoot{agent: NewId(), holder: holder}
	wrong.observe(row)
	if !wrong.refused {
		t.Fatal("accepted another agent")
	}
	message.ProgramId = append(program.Bytes(), 0)
	row.Body, err = proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	malformed := &programThreadRoot{agent: agent, holder: holder}
	malformed.observe(row)
	if !malformed.refused {
		t.Fatal("accepted ambiguous id")
	}
	work := &ThreadVersion{EntryId: NewId(), Thread: &Thread{Id: NewId(), Kind: ThreadKindWork, What: ThreadWhatChildBranch,
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, State: ThreadStateOpen,
		WaitsOn: ThreadWaitsOnPerson, Where: ThreadWhere{Repository: "folder", Branch: "nightly"}}}
	spoof := work.clone()
	spoof.EntryId = NewId()
	spoof.Thread.Id = NewId()
	spoof.Thread.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: "folder"}
	name := "Program " + threadReviewId(program) + " · folder"
	spoof.Thread.Where.Repository = name
	rows := []*ThreadVersion{work, spoof, work}
	review := threadReviewForPrograms(rows, nil, time.Unix(100, 0), DefaultThreadSettings(), nil, map[Id]Id{run: program})
	if len(review.Groups) != 2 || review.Work != 2 || review.Groups[0].Name != name || len(review.Groups[0].Rows) != 1 ||
		review.Groups[0].Rows[0].Id != threadReviewId(work.Thread.Id) || review.Groups[0].Rows[0].Repository != "folder" {
		t.Fatal("display merged an unrelated folder or counted work twice")
	}
	plain := threadReviewGroups(rows, nil, time.Unix(100, 0), DefaultThreadSettings(), nil)
	if plain.Cursor == review.Cursor {
		t.Fatal("stale display after the program link changed")
	}
}

// Reading the badge may not fetch a deferred session. Only a complete,
// unambiguous occurrence by the same holder can provide the display key.
func TestProgramFinishColdGroup(t *testing.T) {
	for _, test := range []string{"deferred", "no approval", "approver claim", "incomplete", "no header", "held", "missing", "other run", "other writer", "wrong agent", "other program", "duplicate", "other log"} {
		catalog, _, claim, _ := testProgramRunnerChain()
		program, run, holder, agent := recordIdOf(claim.body.ProgramId), recordIdOf(claim.body.LastRunId), claim.writer, NewId()
		root := &programThreadRoot{agent: agent, holder: holder}
		row := &RecordReadEntry{State: RecordEntryDeferred, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Source: uint32(RecordSourceObserved), WriterSidecarId: holder.Bytes(), AgentId: agent.Bytes(), RunId: run.Bytes()}}}
		switch test {
		case "no approval":
			catalog.versions[1].actionId = nil
		case "approver claim":
			claim.actionId = make([]byte, sha256.Size)
		case "incomplete":
			catalog.complete = false
		case "no header":
			row.Header = nil
		case "held":
			row.State = RecordEntryWithheld
		case "missing":
			catalog.versions = nil
		case "other run":
			run = NewId()
		case "other writer":
			claim.writer = NewId()
		case "wrong agent":
			row.Header.Header.AgentId = NewId().Bytes()
		case "other program":
			root.program = NewId()
		case "duplicate":
			other, _, next, done := testProgramRunnerChain()
			next.body.LastRunId, done.body.LastRunId = run.Bytes(), run.Bytes()
			catalog.versions = append(catalog.versions, other.versions...)
		case "other log":
			row.LogId = NewId()
		}
		for i, version := range catalog.versions {
			kind := RecordSourceObserved
			if len(version.actionId) > 0 {
				kind = RecordSourceApprover
			}
			data, err := proto.Marshal(version.body)
			if err != nil {
				t.Fatal(test, err)
			}
			entry := &RecordReadEntry{EntryId: version.entryId, State: RecordEntryLive, Body: data, Header: &StoredRecordHeader{
				Header: &protocol.RecordHeader{Kind: uint32(RecordKindProgramSchedule), Source: uint32(kind), ActionId: version.actionId,
					WriterSidecarId: version.writer.Bytes(), TimeMillis: version.writtenMillis}, programRunner: version.enclaveWriter}}
			parsed := programThreadScheduleEntry(entry)
			if parsed == nil {
				t.Fatal(test, "ordinary schedule version did not parse")
			}
			catalog.versions[i] = parsed
			entry.Header.Header.Source = uint32(RecordSourceAgent)
			if programThreadScheduleEntry(entry) != nil {
				t.Fatal(test, "unverified assertion passed as a schedule")
			}
		}
		root.observe(row)
		programThreadLabels(map[Id]*programThreadRoot{run: root}, catalog)
		if got := !root.refused && !root.deferred && root.program == program; got != (test == "deferred") {
			t.Fatal(test, "wrong display membership", got)
		}
	}
}
