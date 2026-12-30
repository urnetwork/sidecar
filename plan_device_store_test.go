//go:build !ios_extension && !sidecar_http

// The place of a plan's login on one device (plan_device_store.go): what holds one, what never does, and what is left of
// it on another device, on the shared store and after a restart or a restored backup.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// The store every other connection is shared through refuses a plan's login before it reads or sends anything, and one
// that does not read; a service's record passes this check.
func TestPlanLoginNeverReachesARepo(t *testing.T) {
	_, _, _, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("canary-renewal", "canary-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	login, err := json.Marshal(entry.Connection)
	if err != nil {
		t.Fatal(err)
	}
	service, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "work", []byte("a service's token")))
	if err != nil {
		t.Fatal(err)
	}
	other, err := json.Marshal(service.Connection)
	if err != nil {
		t.Fatal(err)
	}
	shared := &deviceSealSidecarStore{}
	for name, content := range map[string][]byte{
		"a login": login, "a plan under another kind": []byte(`{"kind":"service","plan":{"id":"chatgpt"}}`), "one that does not read": []byte(`{"kind":`),
	} {
		writes := []*deviceSealWrite{{Path: "ask.json", Content: []byte("{}")}, {Path: connectionFileName, Content: content}}
		if err := shared.write(t.Context(), NewId(), writes, nil); !errors.Is(err, ErrPlanDeviceOnly) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if planDeviceOnly(&deviceSealWrite{Path: connectionFileName, Content: other}) || planDeviceOnly(&deviceSealWrite{Path: connectionFileName, Remove: true}) {
		t.Error("a service's record or a removal was taken for a login")
	}
	// and the device's own place takes a login alone, at its own path
	repos := desktop.plans.connections.repos.(*planDeviceRepos)
	for name, writes := range map[string][]*deviceSealWrite{
		"another path": {{Path: "ask.json", Content: login}},
		"two files":    {{Path: connectionFileName, Content: login, IfVersion: 1}, {Path: "ask.json", Content: login}},
	} {
		if err := repos.write(t.Context(), entry.RepoId, writes, nil); !errors.Is(err, ErrPlanDeviceOnly) {
			t.Errorf("%s on the device: %v", name, err)
		}
	}
	if err := repos.write(t.Context(), entry.RepoId, []*deviceSealWrite{{Path: connectionFileName, Content: other, IfVersion: 1}}, nil); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("a service on the device's plan place: %v", err)
	}
}

// A login that stands in a repo all the same is nobody's to share: the keeper seals it for no device.
func TestPlanLoginInARepoIsSealedForNobody(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("canary-renewal", "canary-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	service, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "work", []byte("a service's token")))
	if err != nil {
		t.Fatal(err)
	}
	content, err := json.Marshal(entry.Connection)
	if err != nil {
		t.Fatal(err)
	}
	world.putAs(service.RepoId, connectionFileName, content, desktop.id)
	laptop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	if result := laptop.syncConnection(t, service.RepoId); result.Asked {
		t.Fatal("a device asked for a plan's login")
	}
	desktop.syncConnection(t, service.RepoId)
	for _, standing := range world.everything() {
		if bytes.Contains(standing, []byte(laptop.id.String())) {
			t.Fatal("a plan's login was sealed for another device")
		}
	}
}

// Which device may hold a login: see planDeviceHolder. The kinds of device that approve nothing are the roster's, held by
// the tests of AclState.ApprovalCapable.
func TestPlanDeviceHolder(t *testing.T) {
	member := NewId()
	own := &deviceSealSelf{SidecarId: NewId(), MemberId: &member, Platform: DeviceSealPlatformDesktop}
	for name, test := range map[string]struct {
		me               *deviceSealSelf
		capable, enclave bool
		holds            bool
	}{
		"the person's own device":                {me: own, capable: true, holds: true},
		"one that approves nothing":              {me: own},
		"an enclave of theirs":                   {me: own, capable: true, enclave: true},
		"a machine with no member":               {me: &deviceSealSelf{SidecarId: NewId()}, capable: true},
		"a device that does not know itself yet": {capable: true},
	} {
		if me, err := planDeviceHolder(test.me, test.capable, test.enclave); (err == nil) != test.holds || (me != nil) != test.holds || err != nil && !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("%s: %v %v", name, me, err)
		}
	}
	// on a device that may no longer hold one, the login it had does not open
	_, _, _, desktop := newTestPlanWorld(t)
	if _, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	repos := desktop.plans.connections.repos.(*planDeviceRepos)
	repos.self = func() (*deviceSealSelf, error) { return planDeviceHolder(own, false, false) }
	if opened, err := desktop.plans.Open(t.Context(), PlanIdChatGpt); opened != nil || err == nil {
		t.Fatal("a device that became tagged or read-only opened its login")
	}
}

// A person's other device may be making a repo at the moment of a sign-in here, or have left one half made or deleted. The
// sign-in, the list and the renewal of a plan's login read none of them, so none of them holds one up: a login is this
// device's own file. The one timer they set is the bound on the save as a whole, and no wait for a repo.
func TestPlanLoginMeetsNoRepoOfAnotherDevice(t *testing.T) {
	unformed, unkeyed, keying, deleted := testPlanRepoErrors()
	for name, answer := range map[string]error{
		"no group yet": unformed, "a key on its way": unkeyed, "not activated yet": keying, "deleted": deleted, "not heard of": ErrGkmNoRepo,
	} {
		world, member, _, desktop := newTestPlanWorld(t)
		half, reads := world.newRepo(member), 0
		desktop.repos.failReads(func(repoId Id) error {
			reads += 1
			return answer
		})
		timeouts := []time.Duration{}
		world.clock.onAfter = func(timeout time.Duration) { timeouts = append(timeouts, timeout) }
		// and one that the other device files while this one writes its login
		desktop.state.beforeWrite = func() { world.newRepo(member) }
		entry, err := desktop.plans.Save(t.Context(), testPlanGrokSave("renewal", "access", testPlanHostIdDesktop))
		if err != nil {
			t.Fatalf("%s: the sign-in: %v", name, err)
		}
		desktop.state.beforeWrite = nil
		entries, err := desktop.plans.List(t.Context())
		if err != nil || len(entries) != 1 || entries[0].RepoId != entry.RepoId {
			t.Errorf("%s: %d logins, %v", name, len(entries), err)
		}
		opened, err := desktop.plans.Open(t.Context(), PlanIdGrok)
		if err != nil || string(opened.RefreshToken()) != "renewal" {
			t.Fatalf("%s: the login: %v", name, err)
		}
		opened.Clear()
		// the one timer is the save's own bound, which nothing waits for
		if reads != 0 || len(desktop.repos.created) != 0 || len(desktop.repos.deleted) != 0 || !slices.Equal(timeouts, []time.Duration{desktop.plans.connections.settings.SaveTimeout}) {
			t.Errorf("%s: a plan's login read %d repos, made %d, deleted %d and set timers of %v", name, reads, len(desktop.repos.created), len(desktop.repos.deleted), timeouts)
		}
		if _, err := desktop.repos.readFile(t.Context(), half, connectionFileName, 1<<20); !errors.Is(err, answer) {
			t.Fatalf("%s: the other device's repo reads: %v", name, err)
		}
	}
}

// The files of one device copied to another, as from a backup, or left there by another member, are no login there, with
// or without the first device's key.
func TestPlanLoginCopiedToAnotherDeviceIsNone(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	if _, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	other := NewId()
	for name, args := range map[string]*testDeviceSealDeviceArgs{
		"the person's other device":   {member: &member, consented: true},
		"another member's own device": {member: &other, consented: true},
	} {
		device := newTestPlanDevice(t, world, args, definitions, nil, false)
		for file, content := range desktop.state.files {
			device.state.files[file] = bytes.Clone(content)
		}
		for key, value := range desktop.state.secrets.values {
			device.state.secrets.values[key] = bytes.Clone(value)
		}
		if entries, err := device.plans.List(t.Context()); err != nil || len(entries) != 0 {
			t.Errorf("%s lists %d copied logins: %v", name, len(entries), err)
		}
		if _, err := device.plans.Save(t.Context(), testPlanChatGptSave("own-renewal", "own-access", testPlanHostIdLaptop)); err != nil {
			t.Errorf("%s can't sign in for itself: %v", name, err)
		}
	}
}

// The login opens again after a restart. Without this device's key it does not, and signing out and in again makes a new
// one; a file that does not read is no login and keeps nobody out.
func TestPlanLoginAfterARestartAndALostKey(t *testing.T) {
	_, _, definitions, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	reopen := func() *PlanStore {
		t.Helper()
		notes := newSearchMemoryStore()
		plans, err := newPlanStore(&planStoreArgs{Connections: newTestPlanConnections(t, desktop.repos, desktop.state, nil, nil, true),
			Definitions: definitions, Enclave: func() bool { return false }, Notes: func() (SidecarStore, error) { return notes, nil }})
		if err != nil {
			t.Fatal(err)
		}
		return plans
	}
	opened, err := reopen().Open(t.Context(), PlanIdChatGpt)
	if err != nil || string(opened.AccessToken()) != "access" {
		t.Fatalf("after a restart: %v", err)
	}
	opened.Clear()
	if err := desktop.state.secrets.Delete(planDeviceSealKeyName); err != nil {
		t.Fatal(err)
	}
	plans := reopen()
	if opened, err := plans.Open(t.Context(), PlanIdChatGpt); opened != nil || err == nil {
		t.Fatal("the login opened without its key")
	}
	if err := plans.connections.repos.deleteRepo(t.Context(), entry.RepoId); err != nil {
		t.Fatal(err)
	}
	desktop.state.files[NewId().String()+planDeviceFileSuffix] = []byte("{")
	if _, err := plans.Save(t.Context(), testPlanChatGptSave("renewal-2", "access-2", testPlanHostIdDesktop)); err != nil {
		t.Fatalf("a new sign-in after a lost key: %v", err)
	}
	if entries, err := plans.List(t.Context()); err != nil || len(entries) != 1 {
		t.Fatalf("%d logins: %v", len(entries), err)
	}
}

// A write held to a version that moved, or to a login that was ended, changes nothing.
func TestPlanLoginWritesAreHeldToTheirVersion(t *testing.T) {
	_, member, _, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	repos := desktop.plans.connections.repos.(*planDeviceRepos)
	file, err := repos.readFile(context.Background(), entry.RepoId, connectionFileName, 1<<20)
	if err != nil || file == nil {
		t.Fatal(err)
	}
	write := func(version uint64) error {
		return repos.write(t.Context(), entry.RepoId, []*deviceSealWrite{{Path: connectionFileName, Content: file.Content, IfVersion: version}}, nil)
	}
	if err := write(file.Version); err != nil {
		t.Fatal(err)
	}
	if err := write(file.Version); !errors.Is(err, errDeviceSealConflict) {
		t.Fatalf("a write at the version before: %v", err)
	}
	changes := desktop.state.changeCount
	if err := repos.deleteRepo(t.Context(), entry.RepoId); err != nil || desktop.state.changeCount != changes+1 {
		t.Fatalf("ending it: %v", err)
	}
	if err := write(file.Version + 1); !errors.Is(err, errDeviceSealConflict) || desktop.state.changeCount != changes+1 {
		t.Fatalf("a write after its end: %v", err)
	}
	if _, err := repos.createRepo(t.Context(), member, false); !errors.Is(err, ErrConnectionUnconfirmed) {
		t.Fatalf("a login nobody confirmed: %v", err)
	}
	if _, err := repos.createRepo(t.Context(), NewId(), true); !errors.Is(err, ErrConnectionUnconfirmed) {
		t.Fatalf("a login for another member: %v", err)
	}
}
