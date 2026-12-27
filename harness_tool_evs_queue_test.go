//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A Harness's evs write while the store's holder is away, and once the store was brought back.

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// R-HARN-13. While the device that holds the store is away a Harness's write waits in the write queue, reads back
// untrusted, takes a later write behind it by its queue_id, and lands once and in order when the holder is back. An
// approved import's write never queues.
func TestHarnessEvsWriteQueuesWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	stood := writer.commit(t, "notes.md", []byte("Monday\n"))
	world, _ := newHarnessEvsRepoWorld(t, writer.world.repoId, writer.repo)
	write := func(content, base string) (*harnessEvsWriteOut, error) {
		t.Helper()
		result, err := world.call(t, HarnessToolEvsWrite, fmt.Sprintf(`{"repo":%q,"path":"notes.md","content":%q,%s}`, writer.world.repoId, content, base))
		if err != nil {
			return nil, err
		}
		out := &harnessEvsWriteOut{}
		harnessDesignTestEnvelope(t, result, out)
		return out, nil
	}
	onStood := fmt.Sprintf(`"base_version":%d`, stood.PathVersion)
	writer.holder.goAway()
	first, err := write("Tuesday\n", onStood)
	if err != nil || first.Status != "queued" || first.QueueId == "" || first.QueueCount != 1 || first.Version != 0 || first.PushId != "" {
		t.Fatalf("a write with the holder away answered %+v, %v", first, err)
	}
	if world.run.Tainted() {
		t.Fatal("the write tainted its run")
	}

	result, err := world.call(t, HarnessToolEvsRead, fmt.Sprintf(`{"repo":%q,"path":"notes.md"}`, writer.world.repoId))
	if err != nil {
		t.Fatal(err)
	}
	read := &harnessEvsReadOut{}
	harnessDesignTestEnvelope(t, result, read)
	if read.State != "queued" || read.QueueId != first.QueueId || read.Version != 0 || read.TimeMillis != 0 || !world.run.Tainted() {
		t.Fatalf("the queued write reads back as %+v, tainted %t", read, world.run.Tainted())
	}

	if _, err := write("Wednesday\n", onStood); !errors.Is(err, errHarnessEvsConflict) {
		t.Fatalf("a write past the queued one answered %v", err)
	}
	if _, err := write("Wednesday\n", fmt.Sprintf(`"base_version":%d,"base_queue_id":%q`, stood.PathVersion, first.QueueId)); !errors.Is(err, errHarnessEvsQueueBase) {
		t.Fatalf("a write on two bases answered %v", err)
	}
	second, err := write("Wednesday\n", fmt.Sprintf(`"base_version":0,"base_queue_id":%q`, first.QueueId))
	if err != nil || second.Status != "queued" || second.QueueCount != 2 {
		t.Fatalf("a write on the queued one answered %+v, %v", second, err)
	}

	writer.holder.comeBack()
	writer.deliverAll(t, 1, false)
	queueIds := []Id{}
	for _, out := range []*harnessEvsWriteOut{first, second} {
		queueId, err := ParseId(out.QueueId)
		if err != nil {
			t.Fatal(err)
		}
		queueIds = append(queueIds, queueId)
	}
	writer.requireCommittedOnceInOrder(t, queueIds...)
	writer.requireRead(t, "notes.md", []byte("Wednesday\n"))

	writer.holder.goAway()
	plan := &harnessEvsWritePlan{repoId: writer.world.repoId, path: "notes.md", base: stood.PathVersion + 2, content: []byte("Thursday\n")}
	ctx := context.WithValue(t.Context(), evsExecutionCheckKey{}, func() error { return nil })
	if written, err := harnessEvsWriteFile(ctx, writer.repo, plan, nil, false, false); !errors.Is(err, ErrEvsHolderOffline) || writer.test.client.QueueCount() != 0 {
		t.Fatalf("an import's write with the holder away answered %+v, %v", written, err)
	}
}

// An agent's write and removal on a version it read before an import, where the store in use holds another device's version
// of the same number: named by the push that evs_read gives with a version, each is a conflict with nothing written. The next
// evs_read gives the version there with its push, on which the write lands.
func TestHarnessEvsWriteIsHeldToThePushItRead(t *testing.T) {
	path := "notes/own.txt"
	writer, taken, other := newEvsTestNumberTaken(t, path)
	world, _ := newHarnessEvsRepoWorld(t, writer.world.repoId, writer.repo)
	call := func(name string, version uint64, pushId string, rest string) (*harnessEvsWriteOut, error) {
		t.Helper()
		result, err := world.call(t, name, fmt.Sprintf(`{"repo":%q,"path":%q,"base_version":%d,"base_push_id":%q%s}`, writer.world.repoId, path, version, pushId, rest))
		if err != nil {
			return nil, err
		}
		out := &harnessEvsWriteOut{}
		harnessDesignTestEnvelope(t, result, out)
		return out, nil
	}
	content := `,"content":"the agent's"`
	if out, err := call(HarnessToolEvsWrite, taken.PathVersion, taken.PushId.String(), content); !errors.Is(err, errHarnessEvsConflict) {
		t.Fatalf("a write on the version read: %+v, %v", out, err)
	}
	if out, err := call(HarnessToolEvsDelete, taken.PathVersion, taken.PushId.String(), ""); !errors.Is(err, errHarnessEvsConflict) {
		t.Fatalf("a removal of the version read: %+v, %v", out, err)
	}
	for _, c := range []struct {
		version uint64
		pushId  string
	}{{version: taken.PathVersion, pushId: "no push"}, {pushId: taken.PushId.String()}} {
		if out, err := call(HarnessToolEvsWrite, c.version, c.pushId, content); !errors.Is(err, errHarnessEvsPushBase) {
			t.Fatalf("a write on %+v: %+v, %v", c, out, err)
		}
	}
	writer.requireOthers(t, path, other)

	result, err := world.call(t, HarnessToolEvsRead, fmt.Sprintf(`{"repo":%q,"path":%q}`, writer.world.repoId, path))
	if err != nil {
		t.Fatal(err)
	}
	read := &harnessEvsReadOut{}
	harnessDesignTestEnvelope(t, result, read)
	if read.Version != other.PathVersion || read.PushId != other.PushId.String() || read.Content != "another device's" {
		t.Fatalf("the version there reads %+v", read)
	}
	if out, err := call(HarnessToolEvsWrite, read.Version, read.PushId, content); err != nil || out.Status != "written" || out.Version != other.PathVersion+1 {
		t.Fatalf("a write on the version there: %+v, %v", out, err)
	}
}

// An approved agent-config write that comes back once an import put another device's version at the number it was approved on
// is a conflict: the action would read the same, so nobody would be asked again. On the push that is there, its effect is held
// to that push.
func TestHarnessAgentConfigWriteIsHeldToThePushItWasApprovedOn(t *testing.T) {
	path := newHarnessTestNetwork().ingest.AgentConfigPaths[0]
	writer, taken, other := newEvsTestNumberTaken(t, path)
	world, network := newHarnessEvsRepoWorld(t, writer.world.repoId, writer.repo)
	registered, _, ok := world.harness.Tools().Tool(HarnessToolEvsWrite, HarnessProfileLocal)
	if !ok {
		t.Fatal("no evs_write")
	}
	resume := func(pushId Id) error {
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, AgentName: "researcher", Profile: HarnessProfileLocal,
			ToolCallId: "call_1", ToolName: HarnessToolEvsWrite})
		call.announcedApprovals = []Id{NewId()}
		_, err := harnessEvsWriteOutward(t.Context(), registered.(*harnessDesignTool), call, network, []byte(fmt.Sprintf(
			`{"repo":%q,"path":%q,"content":"be helpful","base_version":%d,"base_push_id":%q}`, writer.world.repoId, path, taken.PathVersion, pushId)))
		return err
	}
	if err := resume(taken.PushId); !errors.Is(err, errHarnessEvsConflict) || len(network.effects) != 0 {
		t.Fatalf("a call approved on another push: %v, %d effects", err, len(network.effects))
	}
	if err := resume(other.PushId); err != nil || len(network.effects) != 1 {
		t.Fatalf("a call on the push there: %v, %d effects", err, len(network.effects))
	}
	if effect := network.effects[0].effect; effect.BaseVersion != other.PathVersion || effect.BasePushId == nil || *effect.BasePushId != other.PushId {
		t.Fatalf("the effect is held to version %d by %v", effect.BaseVersion, effect.BasePushId)
	}
}
