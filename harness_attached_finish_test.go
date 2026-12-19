//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A registered session supplies identity, never the command or approval.
package sidecar

import (
	"context"
	"testing"
)

// A trusted local observer with no real checkout or process access.
type testAttachedFinish struct {
	edit   func(*attachedFinishProof)
	refuse bool
	begun  int
	closed int
	used   map[Id]bool
}

// A repeated lookup of the same thread has the same next id.
func (self *testAttachedFinish) inspect(ctx context.Context, target attachedFinishTarget, binding attachedFinishBinding) (*attachedFinishProof, error) {
	proof := &attachedFinishProof{Run: testConfigId("next run " + target.Thread.String()), Session: binding.Session,
		Directory: binding.Directory, Where: "local test checkout", Source: binding, Target: target}
	if binding.Fresh {
		proof.Session = "fresh"
	}
	if self.edit != nil {
		self.edit(proof)
	}
	if self.used[proof.Run] {
		return nil, errAttachedStale
	}
	return proof, nil
}

// An independently invalidated checkout cannot be used again.
func (self *testAttachedFinish) current(ctx context.Context, proof attachedFinishProof) error {
	if self.refuse {
		return errAttachedStale
	}
	return nil
}

// Consume a receipt exactly once, without executing anything.
func (self *testAttachedFinish) begin(ctx context.Context, proof attachedFinishProof) error {
	if self.used[proof.Run] {
		return errAttachedStale
	}
	self.used[proof.Run] = true
	self.begun++
	return nil
}

// Count releases so a competing preview cannot close a live grant.
func (self *testAttachedFinish) close(attachedFinishProof) {
	self.closed++
}

// Exercise a real signed offer from a registered card. A simulated checkout
// observer is the sole source of the next-run id.
func testAttachedFinishHost(t *testing.T, idle bool) (*testAttachedDispatch, attachedFinishTarget) {
	t.Helper()
	row := testAttachedSession()
	row.Idle = idle
	d := testAttachedDispatchFor(t, row)
	d.session.registration = testConfigId("registered host")
	d.relay.Process = ProcessIdentity{Pid: 999, StartMillis: 900}
	d.relay.Client = "claude-code"
	hook := &d.session.hook
	hook.Directory = t.TempDir()
	hook.NetworkId = d.relay.NetworkId
	hook.Process = d.relay.Process
	hook.Session = row.Session
	hook.Binary = row.Harness
	if err := d.local.publish(t.Context(), "laptop", []*attachedSession{row}); err != nil {
		t.Fatal(err)
	}
	target := attachedFinishTarget{Thread: testConfigId("t"), Version: testConfigId("v"), Device: d.local.place.sidecarId, Harness: row.Harness, Session: row.Session, Repository: hook.Directory}
	return d, target
}

// Register one synthetic checkout observer on the verified host.
func newTestAttachedFinish(t *testing.T, idle bool) (*testAttachedDispatch, *testAttachedFinish, attachedFinishTarget) {
	t.Helper()
	d, target := testAttachedFinishHost(t, idle)
	observer := &testAttachedFinish{used: map[Id]bool{}}
	if _, err := d.host.reserveFinish(t.Context(), target); err == nil {
		t.Fatal("inspection without observer")
	}
	if d.host.bindFinish(observer) != nil || d.host.bindFinish(observer) == nil {
		t.Fatal("observer registration")
	}
	return d, observer, target
}

// Previewing has no queue effect. Exactly one confirmation can take a
// receipt. An independent preview for a later branch survives that use.
func TestAttachedFinishReceipt(t *testing.T) {
	ctx := t.Context()
	d, observer, target := newTestAttachedFinish(t, true)
	reserve := func(item attachedFinishTarget) *attachedFinishReservation {
		t.Helper()
		r, err := d.host.reserveFinish(ctx, item)
		if err != nil || r.current(ctx) != nil {
			t.Fatal(err)
		}
		return r
	}
	one, again := reserve(target), reserve(target)
	other := target
	other.Thread = testConfigId("second thread")
	second := reserve(other)
	if one.Run != again.Run || one.Run == second.Run || one.Session != target.Session || one.Directory != d.session.hook.Directory ||
		len(d.host.finishing) != 0 || len(d.session.tasks) != 0 || observer.begun != 0 {
		t.Fatal("unstable or active preview")
	}
	if one.begin(ctx) != nil || again.begin(ctx) == nil || again.current(ctx) == nil || one.begin(ctx) == nil ||
		one.current(ctx) != nil || observer.begun != 1 || observer.closed != 0 {
		t.Fatal("receipt not exclusive")
	}
	if d.next(t, true) != nil || len(d.origins) != 0 || len(d.session.tasks) != 0 {
		t.Fatal("concurrent dispatch on a claimed session")
	}
	if _, err := d.host.reserveFinish(ctx, target); err == nil {
		t.Fatal("new inspection on an occupied session")
	}
	one.close()
	one.close()
	if one.current(ctx) == nil || observer.closed != 1 || second.begin(ctx) != nil {
		t.Fatal("release affected a distinct receipt")
	}
	second.close()
	if _, err := d.host.reserveFinish(ctx, target); err == nil {
		t.Fatal("reused spent receipt")
	}
	if d.next(t, true) == nil || len(d.origins) != 1 {
		t.Fatal("queue stayed blocked")
	}
}

// Each substituted fact must fail before the observer can begin work.
func TestAttachedFinishRechecks(t *testing.T) {
	ctx := t.Context()
	d, observer, target := newTestAttachedFinish(t, false)
	for _, edit := range []func(*attachedFinishProof){
		func(p *attachedFinishProof) { p.Session = target.Session },
		func(p *attachedFinishProof) { p.Directory += "/other" },
		func(p *attachedFinishProof) { p.Target.Version = Id{} },
		func(p *attachedFinishProof) { p.Source.Process.StartMillis++ },
		func(p *attachedFinishProof) { p.Source.Offer = "replayed" },
		func(p *attachedFinishProof) { p.Source.Network = Id{} },
		func(p *attachedFinishProof) { p.Run = Id{} },
	} {
		observer.edit = edit
		if _, err := d.host.reserveFinish(ctx, target); err == nil {
			t.Fatal("substitution accepted")
		}
	}
	observer.edit = nil
	reserve := func() *attachedFinishReservation {
		t.Helper()
		r, err := d.host.reserveFinish(ctx, target)
		if err != nil || r.Session != "fresh" || !r.proof.Source.Fresh {
			t.Fatal("busy fallback", err)
		}
		return r
	}
	r := reserve()
	d.session.hook.Process.StartMillis++
	if r.current(ctx) == nil {
		t.Fatal("changed process")
	}
	d.session.hook.Process.StartMillis--
	if r.begin(ctx) == nil {
		t.Fatal("stale inspection revived")
	}
	r = reserve()
	d.allowed = false
	if r.begin(ctx) == nil || observer.begun != 0 {
		t.Fatal("policy changed before begin")
	}
	d.allowed = true
	r = reserve()
	if r.begin(ctx) != nil {
		t.Fatal("fresh session not claimed")
	}
	observer.refuse = true
	if r.current(ctx) == nil || len(d.host.finishing) != 0 {
		t.Fatal("lost checkout still usable")
	}
}

// A disconnect or cancellation cannot transfer a claim to a replacement.
func TestAttachedFinishRevocation(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		d, observer, target := newTestAttachedFinish(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		r, err := d.host.reserveFinish(ctx, target)
		if err != nil || r.begin(ctx) != nil {
			cancel()
			t.Fatal(err)
		}
		if disconnect {
			d.host.stateLock.Lock()
			d.host.forget(target.Session)
			d.host.stateLock.Unlock()
		}
		cancel()
		if r.current(ctx) == nil || r.current(t.Context()) == nil || observer.closed != 1 || len(d.host.finishing) != 0 {
			t.Fatal("claim still live")
		}
	}
}

// A scanned folder is not a request to choose an arbitrary active session.
func TestAttachedFinishFolder(t *testing.T) {
	ctx := t.Context()
	d, observer, target := newTestAttachedFinish(t, true)
	target.Session = ""
	if _, err := d.host.reserveFinish(ctx, target); err == nil {
		t.Fatal("partial session selector")
	}
	target.Harness = ""
	r, err := d.host.reserveFinish(ctx, target)
	if err != nil || r.Session != d.session.session.Session {
		t.Fatal("unique folder", err)
	}
	d.host.sessions["another"] = d.session
	if _, err := d.host.reserveFinish(ctx, target); err == nil || r.current(ctx) == nil {
		t.Fatal("ambiguous folder")
	}
	delete(d.host.sessions, "another")
	r, err = d.host.reserveFinish(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	d.session.registration = testConfigId("restarted session")
	if r.begin(ctx) == nil || observer.begun != 0 {
		t.Fatal("new registration inherited approval")
	}
}
