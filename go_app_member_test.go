//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The signer of the newest version at a path, the zero id where nothing was written.
func (self *goAppTestStorage) newestSigner(path string) Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versions := self.pathVersions[path]
	if len(versions) == 0 {
		return Id{}
	}
	return versions[len(versions)-1].signerId
}

// CO-200: what a Go app writes is signed by the run and never by the person's device. A run joins once, at its first
// need, by the hash of its very file, and leaves as it ends.
func TestGoAppSignsForItself(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		if joined := len(device.network.joinedMembers()); joined != 0 {
			t.Errorf("%d joined before the first call", joined)
		}
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "writing", 0)
		program.call("evs.read", map[string]any{"path": "notes/a"}, "").want(t, "reading it back", 0)
		program.call("evs.write", map[string]any{"path": "notes/b"}, "two").want(t, "writing again", 0)
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	members := device.network.joinedMembers()
	if len(members) != 1 || members[0].args.sha256 != sha256 || members[0].args.appKey != world.key || members[0].args.name != "notes-api" {
		t.Fatalf("the run joined as %+v", members)
	}
	for _, path := range []string{"notes-api/notes/a", "notes-api/notes/b"} {
		if signerId := world.storage.newestSigner(path); signerId != members[0].id || signerId == device.id {
			t.Errorf("%s was signed by %s, not by the run %s", path, signerId, members[0].id)
		}
	}
	if closed, ended := members[0].over(); !closed || ended {
		t.Errorf("after the run its sidecar left: %v, and its Delegation ended: %v", closed, ended)
	}
}

// Where a run can't join, offline or at an older server, its write fails with a word for it, nothing is written under
// the person's name, and the next call tries again.
func TestGoAppThatCannotSignWritesNothing(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.network.setJoinErr(goAppJoinError(errors.New("no route")))
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		write := func(what string, code GoAppCode) {
			program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, what, code)
		}
		write("writing offline", GoAppCodeOffline)
		device.network.setJoinErr(goAppJoinError(errGoAppOldServer))
		write("writing at an older server", GoAppCodeRefused)
		if signerId := world.storage.newestSigner("notes-api/notes/a"); signerId != (Id{}) {
			t.Errorf("the write that failed was signed by %s", signerId)
		}
		device.network.setJoinErr(nil)
		write("writing once it can", 0)
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	if signerId := world.storage.newestSigner("notes-api/notes/a"); signerId == (Id{}) || signerId == device.id {
		t.Errorf("the write was signed by %s", signerId)
	}
}

// A run that the network let go of, as after a long sleep, joins again by itself, and both sidecars are the run's own.
func TestGoAppJoinsAgainAfterALapse(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "writing", 0)
		device.network.joinedMembers()[0].lapse()
		program.call("evs.write", map[string]any{"path": "notes/b"}, "two").want(t, "writing after the lapse", 0)
		members, run := device.network.joinedMembers(), device.liveRun()
		if len(members) != 2 || !run.joinedAs(members[0].id) || !run.joinedAs(members[1].id) || run.joinedAs(device.id) {
			t.Errorf("after the lapse %d joined", len(members))
		}
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	for i, member := range device.network.joinedMembers() {
		if closed, _ := member.over(); !closed {
			t.Errorf("sidecar %d of the run is still in the network", i)
		}
	}
}

// What a run signs by ends when the person takes its permission back, and when the file was rebuilt: the new file asks,
// and joins by its own hash.
func TestGoAppSignsByItsExactFileAndPermission(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	write := func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/" + program.run.Sha256}, "x").want(t, "writing", 0)
		return 0
	}
	runOnce := func() {
		device.run()
		device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
		device.awaitState(GoAppStateFinished)
	}
	first := device.build(goAppTestSource, write)
	runOnce()
	device.apps.settle(t.Context())
	if _, ended := device.network.joinedMembers()[0].over(); ended {
		t.Fatal("the Delegation ended with the run, though the permission stands")
	}
	second := device.build(goAppTestSource+"// changed\n", write)
	device.apps.settle(t.Context())
	if _, ended := device.network.joinedMembers()[0].over(); !ended {
		t.Error("the Delegation of the file before the rebuild stands")
	}
	runOnce()
	members := device.network.joinedMembers()
	if len(members) != 2 || members[0].args.sha256 != first || members[1].args.sha256 != second {
		t.Fatalf("the two files joined as %+v", members)
	}
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil || len(page.Permissions) != 1 {
		t.Fatalf("the page: %+v, %v", page, err)
	}
	if err := device.apps.Withdraw(t.Context(), world.key, page.Permissions[0].Key); err != nil {
		t.Fatal(err)
	}
	if _, ended := members[1].over(); !ended {
		t.Error("the Delegation stands after the permission was withdrawn")
	}
}

// The run's side of the storage holds each call to the folders that the person allowed, whatever the call before it let
// through, and to the main ref.
func TestGoAppHeldRepoStaysInItsFolders(t *testing.T) {
	storageRepo := newGoAppTestRepo(&goAppTestStorage{pathVersions: map[string][]*goAppTestVersion{}}, NewId())
	repoId := NewId()
	held := &goAppHeldRepo{repo: storageRepo, repoId: repoId, allows: func(askedId Id, path string, isFile bool, write bool) bool {
		return askedId == repoId && isFile && (path == "notes/a" || path == "plans/a" && !write)
	}}
	refId := NewId()
	for name, err := range map[string]error{
		"another folder":         held.check("payroll/a", true, false, nil, nil),
		"writing where it reads": held.check("plans/a", true, true, nil, nil),
		"a path with dots":       held.check("payroll/../notes/a", true, false, nil, nil),
		"another branch":         held.check("notes/a", true, false, []byte("branch"), nil),
		"another ref":            held.check("notes/a", true, false, nil, &refId),
	} {
		if !errors.Is(err, errGoAppOutside) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := errors.Join(held.check("notes/a", true, true, nil, nil), held.check("plans/a", true, false, nil, nil)); err != nil {
		t.Errorf("what it may do: %v", err)
	}
	_, listErr := held.List(t.Context(), &EvsReadArgs{Path: "notes/a"})
	_, followErr := held.FollowFolder(t.Context(), &EvsFollowArgs{Folder: "notes/a"})
	if !errors.Is(listErr, errGoAppOutside) || !errors.Is(followErr, errGoAppOutside) {
		t.Errorf("a file's name as a folder: %v, %v", listErr, followErr)
	}
	if _, err := held.Write(t.Context(), &EvsWriteArgs{Path: "payroll/a"}); !errors.Is(err, errGoAppOutside) || len(storageRepo.writes) != 0 {
		t.Errorf("writing elsewhere: %v", err)
	}
}

// Why a run couldn't join reads as what the program can do about it.
func TestGoAppJoinErrorsSayWhy(t *testing.T) {
	codes := []GoAppCode{}
	for _, err := range []error{errGoAppUnshared, errGoAppOldServer, ErrSidecarActRefused, &SidecarApiError{Status: 403}, &SidecarApiError{Status: 429}, &SidecarApiError{Status: 503}, ErrSidecarActPending} {
		refusal := &GoAppError{}
		if !errors.As(goAppJoinError(err), &refusal) {
			t.Fatalf("%v is no word for the program", err)
		}
		codes = append(codes, refusal.Code)
	}
	if want := []GoAppCode{GoAppCodeRefused, GoAppCodeRefused, GoAppCodeRefused, GoAppCodeRefused, GoAppCodeOffline, GoAppCodeOffline, GoAppCodeOffline}; !slices.Equal(codes, want) {
		t.Errorf("the codes are %v, want %v", codes, want)
	}
	if goAppGrantRole(true) != protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER || goAppGrantRole(false) != protocol.RepoGrantRole_REPO_GRANT_ROLE_READER {
		t.Error("the roles of a grant are mixed up")
	}
}
