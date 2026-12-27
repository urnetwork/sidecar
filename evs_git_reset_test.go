//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Setting a stopped branch back (evs_git_reset.go), over the stand-in evs: on a computer with a mount, and through the
// bundled git as a phone or a browser does it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// The admin's device of a git repo under rules, with a mount or without one.
func newEvsTestResetDevice(t *testing.T, mounted bool) (*evsTestGitRules, *EvsRepo) {
	t.Helper()
	rules := newEvsTestGitRules(t)
	if mounted {
		newEvsTestReceiver(t, rules.publisher)
	}
	return rules, rules.publisher.writer.repo
}

func testEvsStops(t *testing.T, repo *EvsRepo) []*EvsPrefixStop {
	t.Helper()
	stops, err := repo.client.PrefixStopped(repo.repoId)
	if err != nil {
		t.Fatal(err)
	}
	return stops
}

// One act sets the branch back to its tip before the refused push: what that push changed and planted is as it was for a
// computer that follows the branch and for whoever reads a file, somebody else's push after it included.
func TestResetStoppedBranch(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		rules, repo := newEvsTestResetDevice(t, mounted)
		ctx := context.Background()
		good := rules.commitAs(rules.admin, map[string]string{"README": "readme\n", "agents/build/out": "built\n"})
		rules.mustPublish(rules.admin, false, "main", &good)
		breach := rules.commitAs(rules.held, map[string]string{"README": "breach\n", "planted.txt": "planted\n", "agents/build/out": "built\n"}, good)
		rules.mustPublish(rules.held, true, "main", &breach)
		device := rules.device("device b")
		device.replay("main")
		rules.stopped(device, "main", 2, &good, rules.held)
		if stops := testEvsStops(t, device.engine.repo); len(stops) != 1 || stops[0].Version != 2 || stops[0].SignerSidecarId != rules.held.sidecarId || string(stops[0].Name) != "main" {
			t.Errorf("mounted %t: device b notes %+v", mounted, stops)
		}

		result, err := repo.ResetStoppedBranch(ctx, []byte("main"))
		if err != nil {
			t.Fatalf("mounted %t: %v", mounted, err)
		}
		if !evsOidEqual(result.Tip, &good) {
			t.Errorf("mounted %t: set back to %v, not %v", mounted, result.Tip, good)
		}
		device.replay("main")
		rules.applied(device, "main", 4, good)
		if stops := testEvsStops(t, device.engine.repo); len(stops) != 0 {
			t.Errorf("mounted %t: device b still notes %+v", mounted, stops)
		}
		if stops := testEvsStops(t, repo); len(stops) != 0 {
			t.Errorf("mounted %t: the admin's device still notes %+v", mounted, stops)
		}
		for path, want := range map[string]string{"README": "readme\n", "agents/build/out": "built\n", "planted.txt": ""} {
			out := &bytes.Buffer{}
			_, err := device.engine.repo.ReadHead(ctx, &EvsReadArgs{Path: path}, out)
			if want == "" && err == nil || want != "" && err != nil || out.String() != want {
				t.Errorf("mounted %t: %s reads %q, %v", mounted, path, out, err)
			}
		}
		if _, err := repo.ResetStoppedBranch(ctx, []byte("main")); !errors.Is(err, ErrEvsGitNotStopped) {
			t.Errorf("mounted %t: a branch that goes on: %v", mounted, err)
		}
	}
}

// A branch whose first push was refused has nothing to go back to: it is gone, and the name is free.
func TestResetStoppedBranchThatHadNothing(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		rules, repo := newEvsTestResetDevice(t, mounted)
		breach := rules.commitAs(rules.held, map[string]string{"README": "breach\n"})
		rules.mustPublish(rules.held, true, "main", &breach)
		result, err := repo.ResetStoppedBranch(context.Background(), []byte("main"))
		if err != nil || result.Tip != nil {
			t.Fatalf("mounted %t: %+v, %v", mounted, result, err)
		}
		device := rules.device("device b")
		device.replay("main")
		if ref := device.ref("main"); !ref.Deleted || ref.StuckAt != 0 {
			t.Errorf("mounted %t: %+v", mounted, ref)
		}
		if stops := testEvsStops(t, repo); len(stops) != 0 {
			t.Errorf("mounted %t: it still notes %+v", mounted, stops)
		}
	}
}

// An act that ended between the deletion and the push that makes the branch again is finished by the next one.
func TestResetStoppedBranchGoesOn(t *testing.T) {
	for _, mounted := range []bool{true, false} {
		rules, repo := newEvsTestResetDevice(t, mounted)
		good := rules.commitAs(rules.admin, map[string]string{"README": "readme\n"})
		rules.mustPublish(rules.admin, false, "main", &good)
		breach := rules.commitAs(rules.held, map[string]string{"README": "breach\n"}, good)
		rules.mustPublish(rules.held, true, "main", &breach)
		if err := repo.client.prefixJudge().noteAgain(repo.repoId, rules.publisher.ref("main").refId, good); err != nil {
			t.Fatal(err)
		}
		rules.publisher.ref("main").tip = &good
		rules.publisher.mount.evsTip(rules.publisher.ref("main").refId, good)
		rules.mustPublish(rules.admin, false, "main", nil)
		if stops := testEvsStops(t, repo); len(stops) != 1 || stops[0].Again != good.String() {
			t.Fatalf("mounted %t: between the two it notes %+v", mounted, stops)
		}
		result, err := repo.ResetStoppedBranch(context.Background(), []byte("main"))
		if err != nil || !evsOidEqual(result.Tip, &good) {
			t.Fatalf("mounted %t: %+v, %v", mounted, result, err)
		}
		device := rules.device("device b")
		device.replay("main")
		rules.applied(device, "main", 4, good)
	}
}

// No ref but a branch is set back, and nothing is asked of evs for one.
func TestResetStoppedBranchTakesABranch(t *testing.T) {
	rules, repo := newEvsTestResetDevice(t, false)
	posted := rules.publisher.posted()
	for _, name := range []string{"refs/tags/v1", "ur/index", "a..b"} {
		if _, err := repo.ResetStoppedBranch(context.Background(), []byte(name)); !errors.Is(err, ErrEvsWriteInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if rules.publisher.posted() != posted {
		t.Error("something was posted")
	}
}

// An admin's device without a mount binds a git branch to the rules too, by a push that changes nothing.
func TestPinPushWithoutAMount(t *testing.T) {
	rules, repo := newEvsTestResetDevice(t, false)
	good := rules.commitAs(rules.admin, map[string]string{"README": "readme\n"})
	rules.mustPublish(rules.admin, false, "main", &good)
	result, err := repo.PinPush(context.Background(), []byte("main"))
	if err != nil || result.Skipped != "" || result.Version != 2 {
		t.Fatalf("the pin push: %+v, %v", result, err)
	}
	device := rules.device("device b")
	device.replay("main")
	rules.applied(device, "main", 2, good)
	breach := rules.commitAs(rules.held, map[string]string{"README": "breach\n"}, good)
	rules.publisher.ref("main").version, rules.publisher.ref("main").chain = 2, device.ref("main").Chain
	rules.mustPublish(rules.held, true, "main", &breach)
	if result, err := repo.PinPush(context.Background(), []byte("main")); err != nil || result.Skipped != EvsPinPushSkipStopped {
		t.Errorf("a stopped branch: %+v, %v", result, err)
	}
}

// What a phone reads against the rules is noted for its person to put back, once, and forgotten once it was put back.
func TestPrefixSeenWithoutAMirror(t *testing.T) {
	test := newEvsPrefixWriterTest(t)
	if _, err := test.writer.write(t, "src/main.go", []byte("good")); err != nil {
		t.Fatal(err)
	}
	test.breach("src/main.go", []byte("bad"))
	reader := test.ruledReader("a phone")
	units := func() []*EvsPrefixIgnored {
		t.Helper()
		units, err := reader.client.PrefixIgnored(&test.world.repoId)
		if err != nil {
			t.Fatal(err)
		}
		return units
	}
	for range 2 {
		if content, _, err := test.read(reader, "src/main.go"); err != nil || content != "good" {
			t.Fatalf("it reads %q, %v", content, err)
		}
	}
	if seen := units(); len(seen) != 1 || seen[0].Path != "src/main.go" || !seen[0].Named || seen[0].Kind != EvsPrefixIgnoredWrite || seen[0].SignerSidecarId != test.held.sidecarId {
		t.Fatalf("it notes %+v", seen)
	}
	if _, err := test.writer.write(t, "src/main.go", []byte("good again")); err != nil {
		t.Fatal(err)
	}
	if content, _, err := test.read(reader, "src/main.go"); err != nil || content != "good again" {
		t.Fatalf("it reads %q, %v", content, err)
	}
	if seen := units(); len(seen) != 0 {
		t.Errorf("it still notes %+v", seen)
	}
}
