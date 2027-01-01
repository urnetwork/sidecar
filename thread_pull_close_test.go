//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The connection is an in-memory fixture. No credential, HTTP client or live service is consulted.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type threadTestPull struct {
	threadRecordedRunner
	member     Id
	holder     Id
	connection Id
	revision   string
	offline    bool
	writes     int
}

func (self *threadTestPull) ResolveThreadClose(ctx context.Context, scope ThreadPullScope) (*ThreadPullWrite, error) {
	if self.offline || scope.Member != self.member || scope.Holder != self.holder || scope.Repository != "work" ||
		scope.PullRequest != "#12" || scope.Branch != "topic" {
		return nil, ErrSidecarApprovalAuthority
	}
	return &ThreadPullWrite{Scope: scope, Revision: self.revision, Effect: self,
		Call: ServiceCall{RepoId: self.connection, Label: "work", Service: "github", Account: "member@example.invalid",
			Host: "git.example", Method: "PATCH", Path: "/repos/owner/work/pulls/12", Class: ServiceRuleSend,
			Body: `{"state":"closed"}`, HasBody: true}}, nil
}

func (self *threadTestPull) Run(ctx context.Context, key []byte) ([]byte, error) {
	if self.offline || len(key) == 0 {
		return nil, ErrSidecarEffectNotDone
	}
	self.writes++
	return key, nil
}

// A separately confirmed close may write once through the reviewed connection.
func TestThreadPullCloseAsksSeparatelyAndNeverFollowsAnUnverifiedConnection(t *testing.T) {
	checkThreadPullClose(t, "confirmed")
}

// The default action leaves the remote pull request open.
func TestThreadPullCloseRequiresExplicitAction(t *testing.T) {
	checkThreadPullClose(t, "default")
}

// Refuse a remote write when the connection is offline.
func TestThreadPullCloseOffline(t *testing.T) {
	checkThreadPullClose(t, "offline")
}

// A different member cannot close the pull request.
func TestThreadPullCloseWrongMember(t *testing.T) {
	checkThreadPullClose(t, "wrong member")
}

// Refuse a write against an outdated revision.
func TestThreadPullCloseStaleRevision(t *testing.T) {
	checkThreadPullClose(t, "stale")
}

// Refusing the service write leaves the pull request open.
func TestThreadPullCloseDenied(t *testing.T) {
	checkThreadPullClose(t, "denied")
}

// Recheck the connection when authority is withdrawn after approval.
func TestThreadPullCloseRevoked(t *testing.T) {
	checkThreadPullClose(t, "revoked")
}

// A pull request that its host has closed already is not said to stay open.
func TestThreadDropOfAClosedPullRequestDoesNotSayItStaysOpen(t *testing.T) {
	for _, closed := range []bool{false, true} {
		h, store, _ := threadDropFixture(t, t.TempDir())
		thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatPullRequest, Title: "Check PR", WaitsOn: ThreadWaitsOnPerson,
			Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "work"}, Where: ThreadWhere{Repository: "work", Branch: "topic", PullRequest: "#12"}}
		v := threadActionFixture(t, store, thread)
		if closed {
			gone, err := store.Change(t.Context(), v.Thread.Id, RecordSourceObserved, func(held *Thread) error {
				held.State, held.Close = ThreadStateGoneUnmerged, &ThreadClose{By: ThreadCloserSomeoneElse, Who: "marc", AtMillis: store.Now().UnixMilli(), Text: threadPullClosedText}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			v = gone
		}
		p, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)})
		if err != nil {
			t.Fatal(err)
		}
		said := slices.ContainsFunc(p.Notes, func(note ThreadNote) bool { return note.Id == ThreadNotePullOpen })
		if said == closed || strings.Contains(strings.Join(p.Lines, "\n"), "stay open") == closed {
			t.Errorf("closed %t: the sheet reads %q with the facts %+v", closed, p.Lines, p.Notes)
		}
	}
}

// Count approval requests and remote writes for one connection state.
func checkThreadPullClose(t *testing.T, scenario string) {
	t.Helper()
	h, store, evs := threadDropFixture(t, t.TempDir())
	store.log.(*threadTestLog).held = true
	ctx := t.Context()
	v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatPullRequest, Title: "Check PR", WaitsOn: ThreadWaitsOnReviewer,
		Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "work"}, Where: ThreadWhere{Repository: "work", Branch: "topic", PullRequest: "#12"}})
	host := &threadTestPull{member: evs.place.Member, holder: evs.place.Holder, connection: NewId(), revision: "a"}
	h.threads.work.runner = host
	approvals := 0
	h.threads.work.approve = func(ctx context.Context, action *SidecarAction) error {
		approvals++
		if action.Kind != SidecarActionServiceWrite || action.AgentId != nil || action.RunId != nil {
			t.Fatal("expected one separate connection write")
		}
		if scenario == "denied" {
			return ErrSidecarApprovalAuthority
		}
		if _, err := action.Effect.Run(ctx, nil); !errors.Is(err, ErrSidecarEffectNotDone) {
			t.Fatal("spent without a key")
		}
		id := NewId()
		key := ApprovalEffectKey(id, ApprovalActionId(id, action.Canonical))
		ctx = withApprovalSpend(ctx, &ApprovalSpend{ApprovalId: id, Action: action.Canonical})
		if _, err := action.Effect.Run(ctx, []byte("other")); !errors.Is(err, ErrSidecarEffectNotDone) {
			t.Fatal("spent another key")
		}
		if scenario == "revoked" {
			host.offline = true
		}
		ref, err := action.Effect.Run(ctx, key[:])
		if err == nil {
			action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
		}
		return err
	}
	c := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(v.Thread.Id)}
	if scenario == "offline" {
		host.offline = true
	}
	if scenario == "wrong member" {
		host.member = NewId()
	}
	p, err := h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "offline" || scenario == "wrong member" {
		if p.ClosePullAvailable {
			t.Fatal("unverified close")
		}
		c.ClosePull = true
		if _, err = h.PreviewThread(ctx, c); err == nil {
			t.Fatal("forced a close")
		}
		c.ClosePull = false
	} else {
		if !p.ClosePullAvailable || approvals != 0 || host.writes != 0 {
			t.Fatal("wrong default")
		}
		if scenario != "default" {
			c.ClosePull = true
			if err = h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err == nil {
				t.Fatal("old digest enabled extra write")
			}
			p, err = h.PreviewThread(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if scenario == "stale" {
		host.revision = "b"
	}
	err = h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed)
	if scenario == "stale" {
		if !errors.Is(err, ErrThreadReviewChanged) || approvals != 0 || host.writes != 0 {
			t.Fatal("new revision accepted", err)
		}
		return
	}
	if scenario == "denied" || scenario == "revoked" {
		if err == nil || approvals != 1 || host.writes != 0 {
			t.Fatal("declined service write ran", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if scenario == "confirmed" {
		if approvals != 1 || host.writes != 1 {
			t.Fatal("confirmed close missing")
		}
	} else if host.writes != 0 || !c.ClosePull && approvals != 0 {
		t.Fatal("unselected close")
	}
	saved, err := store.Get(ctx, v.Thread.Id)
	if err != nil || saved.Thread.State != ThreadStateDropped || len(evs.body) > 0 {
		t.Fatal("wrong Drop scope", err)
	}
	c.Verb, c.ClosePull = ThreadRestore, false
	p, err = h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.ApplyThread(ctx, c, p.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Get(ctx, v.Thread.Id)
	if err != nil || reopened.Thread.State != ThreadStateOpen || reopened.Thread.WaitsOn != ThreadWaitsOnReviewer {
		t.Fatal("Restore changed the reviewer", err)
	}
}

func TestThreadReviewOnlyAgesQuestionsWaitingOnThePerson(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	settings := DefaultThreadSettings()
	old := now.Add(-settings.AmberAfter - time.Hour)
	row := threadReviewOf(&ThreadVersion{EntryId: NewId(), Thread: &Thread{Id: NewId(), Kind: ThreadKindWork, What: ThreadWhatPullRequest, State: ThreadStateOpen,
		WaitsOn: ThreadWaitsOnReviewer, OpenedMillis: old.UnixMilli(), ActivityMillis: old.UnixMilli()}}, now, settings)
	if row == nil || row.AgeMillis != 0 || row.Amber {
		t.Fatal("reviewer age", row)
	}
	q := &HarnessQuestionRequest{Id: NewId(), RunId: NewId(), AskedAt: old, Questions: []HarnessQuestion{{Question: "Which version?"}}}
	review := threadReviewGroups(nil, []*HarnessQuestionRequest{q}, now, settings, nil)
	if !review.Amber || review.Groups[0].Rows[0].AgeMillis != now.Sub(old).Milliseconds() {
		t.Fatal("open question age")
	}
}
