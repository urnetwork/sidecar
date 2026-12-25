//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A branch's pushes past a tip that an import set aside: that tip is delivered nowhere, and what follows it is.

import (
	"testing"
)

// A tip of a branch that an import set aside is delivered nowhere, also where the store it was made for is in use again.
// The pushes made after it for that store are delivered past it.
func TestEvsQueueDeliversAGitPushPastATipAnImportSetAside(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := evsGitQueueWriter(t, publisher)
	writer.holder.goAway()
	repoId, genesis := writer.world.repoId, writer.holder.genesis
	client := writer.test.client
	dir := receiver.clone()
	lost := receiver.commit(dir, map[string]string{"edit.txt": "what the import took"})
	ref := newEvsGitRef(repoId, publisher.ref("main").refId)
	ref.Name, ref.Tip, ref.Version = EvsMainRefName, &lost, 1
	taken := &EvsImportTaken{
		MigrationId: evsTestId("an import"), SourceGenesisSha256: genesis[:], Losses: []*EvsImportLoss{{RefId: ref.RefId, FromVersion: ref.Version}},
	}
	if err := client.pins.keepImport(repoId, taken); err != nil {
		t.Fatal(err)
	}
	if err := client.writeQueue().keepGitAside(repoId, ref, taken); err != nil {
		t.Fatal(err)
	}
	if imports, err := client.pins.Imports(repoId); err != nil || len(imports) != 1 || imports[0].KeptCount != 1 {
		t.Fatalf("the tips the import sets aside: %+v, %v", imports, err)
	}
	tip := receiver.commit(dir, map[string]string{"edit.txt": "made since"})
	if output, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(output)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the push made since is not delivered: %v", err)
	}
	device := newEvsTestDevice(t, publisher, "checking device")
	device.replay("main")
	if got := device.local("refs/heads/main"); !evsOidEqual(got, &tip) {
		t.Errorf("main stands at %v, want %v", got, tip)
	}
	records, _, err := client.writeQueue().leftBehind(genesis, false)
	if err != nil || len(records) != 1 || records[0].Git == nil || records[0].Git.New != lost.String() {
		t.Errorf("%d changes are left over, %v", len(records), err)
	}
}
