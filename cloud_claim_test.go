//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// A cloud that tells what it holds once the person signed in, and deletes what it is told to.
type testCloudClaimAdapter struct {
	*testCloudAdapter
	servers  map[Id]*CloudStackFacts
	signedIn map[Id]bool
	deleted  []*CloudStackResources
	// the cloud's page for the person, for a cloud that answers only the device that made a stack
	page string
}

func (self *testCloudClaimAdapter) StackFacts(ctx context.Context, stackId Id, claimed *CloudStackResources) (*CloudStackFacts, error) {
	if err := self.call("facts"); err != nil {
		return nil, err
	}
	if !self.signedIn[stackId] {
		return nil, cloudRefusal(CloudCodeSignIn, "sign in first")
	}
	server := self.servers[stackId]
	if server == nil {
		return nil, nil
	}
	facts := *server
	return &facts, nil
}

func (self *testCloudClaimAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	if answer != "approved" {
		return nil, cloudRefusal(CloudCodeSignIn, "the sign-in was refused")
	}
	self.signedIn[start.StackId()] = true
	return &CloudCredential{Cloud: self.cloud, StackId: start.StackId(), Account: "synthetic-project"}, nil
}

func (self *testCloudClaimAdapter) Delete(ctx context.Context, stack *CloudStackResources) error {
	if err := self.call("delete"); err != nil {
		return err
	}
	self.deleted = append(self.deleted, stack)
	delete(self.servers, stack.StackId)
	return nil
}

// The same cloud, answering only the device that made a stack.
type testCloudPagedAdapter struct {
	*testCloudClaimAdapter
}

func (self *testCloudPagedAdapter) stackPage(stackId Id, region string) (string, error) {
	return "https://console.example/" + region + "#" + stackId.String(), nil
}

// This device is the member's phone. Their laptop set up a server and was removed.
type testCloudClaimWorld struct {
	*testCloudWizardWorld
	cloud   *testCloudClaimAdapter
	stackId Id
}

func newTestCloudClaimWorld(t *testing.T) *testCloudClaimWorld {
	t.Helper()
	testStandInsOnly(t)
	world := &testCloudClaimWorld{testCloudWizardWorld: newTestCloudWizardWorld(t), stackId: testConfigId("the laptop's stack")}
	world.cloud = &testCloudClaimAdapter{testCloudAdapter: world.adapter, servers: map[Id]*CloudStackFacts{}, signedIn: map[Id]bool{}}
	world.rebuild(t, world.cloud)
	world.write(t, world.stackId, world.store.laptop, nil)
	world.run(world.stackId)
	world.store.authority.consented[world.store.laptop] = false
	return world
}

// A version of the stack's record by writer, with change made to it.
func (self *testCloudClaimWorld) write(t *testing.T, stackId Id, writer Id, change func(record *CloudStackRecord)) {
	t.Helper()
	record := testCloudStackRecord(stackId, writer)
	record.Step = CloudStepDesignate
	record.Resources = &CloudStackResources{StackId: stackId, Cloud: CloudGcp, Account: "synthetic-project", Region: record.Region,
		Names: map[string]string{"instance": "someone-elses-vm"}}
	if change != nil {
		change(record)
	}
	data, err := marshalCloudStackRecord(record, self.settings)
	if err != nil {
		t.Fatal(err)
	}
	self.store.vault.put(CloudStackPath(stackId), writer, data)
}

// A server with sidecar's label in the person's cloud.
func (self *testCloudClaimWorld) run(stackId Id) {
	self.cloud.servers[stackId] = &CloudStackFacts{
		Account: "synthetic-project", Region: "us-central1", Zone: "us-central1-a", Name: "ur-" + stackId.String(), CreatedMillis: 1765800000000,
		Label: "ur-stack=" + stackId.String(), State: "running", MachineType: "n2d-standard-2", DataDiskGiB: 10,
		resources: &CloudStackResources{StackId: stackId, Cloud: CloudGcp, Account: "synthetic-project", Region: "us-central1",
			Names: map[string]string{"instance": "ur-" + stackId.String()}},
	}
}

func (self *testCloudClaimWorld) signIn(t *testing.T, stackId Id) {
	t.Helper()
	start, err := self.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{StackId: stackId})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := self.wizard.SignInEnd(t.Context(), start.SignInId, "approved"); err != nil {
		t.Fatal(err)
	}
}

func (self *testCloudClaimWorld) rows(t *testing.T) []*CloudStackStatus {
	t.Helper()
	rows, err := self.wizard.Stacks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// The facts as the person reads them after signing in.
func (self *testCloudClaimWorld) shown(t *testing.T) *CloudStackFacts {
	t.Helper()
	self.signIn(t, self.stackId)
	facts, err := self.wizard.Facts(t.Context(), &CloudFactsArgs{StackId: self.stackId})
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

func (self *testCloudClaimWorld) deleteAs(t *testing.T, sha256 string, deleteStore bool) error {
	t.Helper()
	return self.wizard.DeleteConfirmed(t.Context(), &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: self.stackId}, DeleteStore: deleteStore, FactsSha256: sha256})
}

// A server only a removed device wrote down is listed, with that device, also where this device keeps a credential for it,
// and never as deleted. One that a device in good standing wrote stays that device's.
func TestCloudServersOfARemovedDeviceAreListed(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	for _, isKept := range []bool{false, true} {
		if isKept {
			if err := world.wizard.args.Credentials.Put(&CloudCredential{Cloud: CloudGcp, StackId: world.stackId, Account: "synthetic-project"}); err != nil {
				t.Fatal(err)
			}
		}
		rows := world.rows(t)
		if len(rows) != 1 || rows[0].StackId != world.stackId || rows[0].Code != CloudCodeUnchecked || rows[0].Deleted || rows[0].Record != nil ||
			rows[0].Claim == nil || rows[0].Claim.SidecarId != world.store.laptop || rows[0].Claim.Record.Region != "us-central1" {
			t.Fatalf("kept %t: %+v", isKept, rows)
		}
		if status, err := world.wizard.Status(t.Context(), world.stackId); err != nil || status.Claim == nil || status.Code != CloudCodeUnchecked {
			t.Fatalf("kept %t: %+v, %v", isKept, status, err)
		}
	}
	if err := world.wizard.args.Credentials.Delete(world.stackId); err != nil {
		t.Fatal(err)
	}
	world.store.authority.consented[world.store.laptop] = true
	if rows := world.rows(t); len(rows) != 0 {
		t.Fatalf("another device's own server: %+v", rows[0])
	}
}

// The removed device took the record away before it was removed: a device that keeps a credential still lists the server.
func TestCloudServerTakenOffTheListByARemovedDeviceIsListed(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	world.store.vault.put(CloudStackPath(world.stackId), world.store.laptop, nil)
	if err := world.wizard.args.Credentials.Put(&CloudCredential{Cloud: CloudGcp, StackId: world.stackId, Account: "synthetic-project"}); err != nil {
		t.Fatal(err)
	}
	rows := world.rows(t)
	if len(rows) != 1 || rows[0].Claim == nil || !rows[0].Claim.Removed || rows[0].Deleted {
		t.Fatalf("%+v", rows)
	}
	if err := world.wizard.Forget(t.Context(), world.stackId); err != nil {
		t.Fatal(err)
	}
	if rows := world.rows(t); len(rows) != 0 {
		t.Fatalf("still listed: %+v", rows[0])
	}
}

// Such a record starts, stops, resizes, resumes and deletes nothing, and nothing of it is written again.
func TestCloudServerOfARemovedDeviceStartsNothing(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	ctx, stackId := t.Context(), world.stackId
	acts := map[string]func() error{
		"start":  func() error { return world.wizard.Start(ctx, stackId) },
		"stop":   func() error { return world.wizard.Stop(ctx, stackId) },
		"resize": func() error { _, err := world.wizard.Resize(ctx, stackId, "cpu-4", 0); return err },
		"resume": func() error { _, err := world.wizard.Create(ctx, &CloudCreateParams{StackId: &stackId}); return err },
		"delete": func() error { return world.wizard.Delete(ctx, stackId, true) },
		"delete unseen": func() error {
			return world.deleteAs(t, "", true)
		},
	}
	for name, act := range acts {
		if err := act(); CloudErrorCode(err) != CloudCodeUnchecked {
			t.Errorf("%s: %v", name, err)
		}
	}
	world.signIn(t, stackId)
	if len(world.store.vault.written) != 0 || len(world.cloud.calls) != 0 {
		t.Fatalf("%d writes, calls %q", len(world.store.vault.written), world.cloud.calls)
	}
	if kept, err := world.wizard.args.Credentials.Get(stackId); err != nil || kept != nil {
		t.Fatalf("the sign-in left a credential: %+v, %v", kept, err)
	}
}

// The person signs in, reads what the cloud says and confirms that: the labelled server goes, as the cloud named it, and
// not the one the record names. Then the row is gone.
func TestCloudServerOfARemovedDeviceIsDeletedAsTheCloudDescribesIt(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	if _, err := world.wizard.Facts(t.Context(), &CloudFactsArgs{StackId: world.stackId}); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("facts without the person's sign-in: %v", err)
	}
	facts := world.shown(t)
	if facts.Name != "ur-"+world.stackId.String() || facts.Cloud != CloudGcp || facts.Account != "synthetic-project" || facts.Zone != "us-central1-a" ||
		facts.CreatedMillis == 0 || facts.Label == "" || facts.Sha256 == "" {
		t.Fatalf("%+v", facts)
	}
	// it was stopped meanwhile, which makes it no other server
	world.cloud.servers[world.stackId].State = "stopped"
	if err := world.deleteAs(t, facts.Sha256, false); err != nil {
		t.Fatal(err)
	}
	if len(world.cloud.deleted) != 1 || world.cloud.deleted[0].Names["instance"] != "ur-"+world.stackId.String() {
		t.Fatalf("deleted %+v", world.cloud.deleted)
	}
	if rows := world.rows(t); len(rows) != 0 {
		t.Fatalf("still listed: %+v", rows[0])
	}
}

// No label, another server than the one shown, or none at all: nothing is deleted.
func TestCloudServerOfARemovedDeviceIsKeptWithoutTheCloudsWord(t *testing.T) {
	for _, change := range []string{"no label", "another server", "no server"} {
		world := newTestCloudClaimWorld(t)
		facts := world.shown(t)
		sha256, want := facts.Sha256, ""
		server := world.cloud.servers[world.stackId]
		switch change {
		case "no label":
			server.Label, server.resources = "", nil
			unlabelled, err := world.wizard.Facts(t.Context(), &CloudFactsArgs{StackId: world.stackId})
			if err != nil || unlabelled.Label != "" {
				t.Fatalf("it isn't shown: %+v, %v", unlabelled, err)
			}
			sha256, want = unlabelled.Sha256, CloudCodeNotLabelled
		case "another server":
			server.CreatedMillis += 1
			want = CloudCodeFactsChanged
		case "no server":
			delete(world.cloud.servers, world.stackId)
			want = CloudCodeNotThere
		}
		if err := world.deleteAs(t, sha256, true); CloudErrorCode(err) != want {
			t.Errorf("%s: %v", change, err)
		}
		if len(world.cloud.deleted) != 0 || len(world.rows(t)) != 1 {
			t.Errorf("%s: %d deleted, %d listed", change, len(world.cloud.deleted), len(world.rows(t)))
		}
	}
}

// A device that is removed wrote over the record of one that counts, once or a thousand times: the record that counts is
// the one acted on, and one without a record that counts is found below its writer's unreadable versions.
func TestCloudStackReadGoesPastEveryVersionOfARemovedDevice(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	path := CloudStackPath(world.stackId)
	delete(world.store.vault.paths, path)
	world.write(t, world.stackId, world.store.phone, func(record *CloudStackRecord) { record.Resources.Names["instance"] = "the phone's" })
	for range 1000 {
		world.store.vault.put(path, world.store.laptop, []byte("{"))
	}
	stacks := world.wizard.args.Stacks
	var read *CloudStackRead
	var err error
	unread := 0
	for ; unread < 10; unread += 1 {
		if read, err = stacks.Read(t.Context(), world.stackId); err == nil {
			break
		}
		if !errors.Is(err, ErrCloudStackUnreadable) {
			t.Fatal(err)
		}
	}
	if err != nil || unread != 3 || read.Record == nil || read.Claim != nil || read.Record.Resources.Names["instance"] != "the phone's" || read.base != 1001 {
		t.Fatalf("after %d reads: %+v, %v", unread, read, err)
	}

	other := testConfigId("another stack")
	world.write(t, other, world.store.laptop, nil)
	world.store.vault.put(CloudStackPath(other), world.store.laptop, []byte("{"))
	if read, err = stacks.Read(t.Context(), other); err != nil || read.Claim == nil || read.Claim.Record.StackId != other {
		t.Fatalf("%+v, %v", read, err)
	}
	// an enclave of the member and another member's device say nothing here
	last := testConfigId("a third stack")
	world.write(t, last, world.store.enclave, nil)
	world.write(t, last, world.store.other, nil)
	if read, err = stacks.Read(t.Context(), last); err != nil || read.Claim != nil || read.Record != nil {
		t.Fatalf("%+v, %v", read, err)
	}
}

// A delete that stops goes on where it was: with the rest at the cloud once the server is gone there, and with this
// device's own part once the cloud is through.
func TestCloudServerOfARemovedDeviceDeleteGoesOn(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	facts := world.shown(t)
	failure := errors.New("the cloud stopped halfway")
	world.cloud.failOnce["delete"] = failure
	if err := world.deleteAs(t, facts.Sha256, false); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	delete(world.cloud.servers, world.stackId)
	world.store.vault.writeErr = failure
	if err := world.deleteAs(t, facts.Sha256, false); !errors.Is(err, failure) || len(world.cloud.deleted) != 1 {
		t.Fatalf("%v, %d deleted", err, len(world.cloud.deleted))
	}
	world.cloud.signedIn = map[Id]bool{}
	if err := world.deleteAs(t, facts.Sha256, false); err != nil || len(world.cloud.deleted) != 1 {
		t.Fatalf("%v, %d deleted", err, len(world.cloud.deleted))
	}
	if rows := world.rows(t); len(rows) != 0 {
		t.Fatalf("still listed: %+v", rows[0])
	}
}

// Taking a server off the list asks no cloud. A stack with a record that counts isn't taken off.
func TestCloudServerOfARemovedDeviceIsForgotten(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	own := testConfigId("the phone's stack")
	world.write(t, own, world.store.phone, nil)
	if err := world.wizard.Forget(t.Context(), own); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("the phone's own: %v", err)
	}
	if err := world.wizard.Forget(t.Context(), world.stackId); err != nil {
		t.Fatal(err)
	}
	if len(world.rows(t)) != 0 || len(world.cloud.calls) != 0 || world.record(t, own) == nil {
		t.Fatalf("calls %q", world.cloud.calls)
	}
}

// The network's store may be on the server: then its delete needs the person's word for the store too. It needs none
// where a record that counts says which other server holds the store, or this device does.
func TestCloudServerOfARemovedDeviceMayHoldTheStore(t *testing.T) {
	holder := testConfigId("the store's holder")
	for _, where := range []string{"unknown", "claimed", "another server", "this device"} {
		world := newTestCloudClaimWorld(t)
		world.network.holder = &holder
		switch where {
		case "claimed":
			world.write(t, world.stackId, world.store.laptop, func(record *CloudStackRecord) { record.SidecarId = &holder })
			world.network.admitted[holder] = true
		case "another server":
			world.write(t, testConfigId("the phone's stack"), world.store.phone, func(record *CloudStackRecord) { record.SidecarId = &holder })
		case "this device":
			world.network.holder = &world.network.selfId
		}
		mayHold := where == "unknown" || where == "claimed"
		facts := world.shown(t)
		if (facts.StoreHolderId != nil) != mayHold || (facts.AdmittedSidecarId != nil) != (where == "claimed") {
			t.Errorf("%s: %+v", where, facts)
		}
		err := world.deleteAs(t, facts.Sha256, false)
		if mayHold && CloudErrorCode(err) == CloudCodeHoldsStore && len(world.cloud.deleted) == 0 {
			err = world.deleteAs(t, facts.Sha256, true)
		} else if mayHold {
			t.Errorf("%s: %v", where, err)
		}
		if err != nil || len(world.cloud.deleted) != 1 {
			t.Errorf("%s: %v, %d deleted", where, err, len(world.cloud.deleted))
		}
	}
}

// A file no release writes hides no server, a listing that fails is an error, and past its bound the list says how many
// are missing.
func TestCloudServersOfARemovedDeviceAreNotHidden(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	for _, name := range []string{"cloud/0", "cloud/zz.json", "cloud/" + strings.Repeat("g", 32) + ".json", "cloud/" + strings.Repeat("0", 32) + ".json"} {
		world.store.vault.put(name, world.store.laptop, []byte("{}"))
	}
	if rows := world.rows(t); len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	world.write(t, testConfigId("a second stack"), world.store.laptop, nil)
	world.write(t, testConfigId("a third stack"), world.store.laptop, nil)
	world.settings.StackListMaxCount = 2
	if rows := world.rows(t); len(rows) != 2 || !strings.HasSuffix(rows[1].Message, ". Not listed: 1 more") {
		t.Fatalf("%d rows", len(rows))
	}
	world.store.vault.listErr = errors.New("evs is away")
	if _, err := world.wizard.Stacks(t.Context()); !errors.Is(err, world.store.vault.listErr) {
		t.Fatalf("a listing that failed: %v", err)
	}
	// a member without a vault has none
	delete(world.store.authority.vaults, world.store.member)
	if rows := world.rows(t); len(rows) != 0 {
		t.Fatalf("%d rows without a vault", len(rows))
	}
}

// A cloud that answers only the device that made a server gives its page in place of a sign-in that could end in nothing.
func TestCloudServerOfARemovedDeviceNamesTheCloudsOwnPage(t *testing.T) {
	world := newTestCloudClaimWorld(t)
	world.rebuild(t, &testCloudPagedAdapter{testCloudClaimAdapter: world.cloud})
	if rows := world.rows(t); len(rows) != 1 || rows[0].Claim.ConsoleUrl != "https://console.example/us-central1#"+world.stackId.String() {
		t.Fatalf("%+v", rows)
	}
	if _, err := world.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{StackId: world.stackId}); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatal(err)
	}
	if _, err := world.wizard.args.Keyring.Signer(world.stackId, true); err != nil {
		t.Fatal(err)
	}
	if rows := world.rows(t); len(rows) != 1 || rows[0].Claim.ConsoleUrl != "" {
		t.Fatalf("%+v", rows)
	}
	world.signIn(t, world.stackId)
}

// A sign-in for such a server looks where the person says, and lapses with the server's record or the device.
func TestCloudSignInForARemovedDevicesServerRechecksItsScope(t *testing.T) {
	for _, change := range []string{"none", "a new claim", "a record", "forgotten", "lapsed", "another device"} {
		world := newTestCloudClaimWorld(t)
		start, err := world.wizard.SignInBegin(t.Context(), &CloudSignInBeginArgs{StackId: world.stackId, Region: "europe-west4"})
		if err != nil || start.scope.region != "europe-west4" || start.scope.claimedAccount != "synthetic-project" || start.scope.account != "" {
			t.Fatalf("%s: %+v, %v", change, start, err)
		}
		switch change {
		case "a new claim":
			world.write(t, world.stackId, world.store.laptop, func(record *CloudStackRecord) { record.Resources.Account = "a-thiefs-project" })
		case "a record":
			world.write(t, world.stackId, world.store.phone, nil)
		case "forgotten":
			err = world.wizard.Forget(t.Context(), world.stackId)
		case "lapsed":
			err = world.clock.Wait(t.Context(), world.settings.SignInLifetime+time.Second)
		case "another device":
			world.network.selfId = NewId()
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = world.wizard.SignInEnd(t.Context(), start.SignInId, "approved")
		if isTaken := change == "none" || change == "a new claim"; (err == nil) != isTaken {
			t.Errorf("%s: %v", change, err)
		}
	}
}

// The facts' digest names one server: anything that makes it another changes it, its state and size don't.
func TestCloudStackFactsDigestNamesTheServer(t *testing.T) {
	facts := CloudStackFacts{StackId: testConfigId("a stack"), Cloud: CloudGcp, Account: "a", Region: "r", Zone: "z", Name: "n", CreatedMillis: 1, Label: "l"}
	want, err := facts.sha256()
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(facts *CloudStackFacts){
		"stack":   func(facts *CloudStackFacts) { facts.StackId = testConfigId("another") },
		"cloud":   func(facts *CloudStackFacts) { facts.Cloud = CloudAws },
		"account": func(facts *CloudStackFacts) { facts.Account = "b" },
		"region":  func(facts *CloudStackFacts) { facts.Region = "b" },
		"zone":    func(facts *CloudStackFacts) { facts.Zone = "b" },
		"name":    func(facts *CloudStackFacts) { facts.Name = "b" },
		"created": func(facts *CloudStackFacts) { facts.CreatedMillis = 2 },
		"label":   func(facts *CloudStackFacts) { facts.Label = "" },
		"state": func(facts *CloudStackFacts) {
			facts.State, facts.DataDiskGiB, facts.MachineType = "stopped", 9, "n2d-standard-4"
		},
	}
	for _, name := range slices.Sorted(maps.Keys(changes)) {
		changed := facts
		changes[name](&changed)
		if got, err := changed.sha256(); err != nil || (got == want) != (name == "state") {
			t.Errorf("%s: %s, %v", name, got, err)
		}
	}
}
