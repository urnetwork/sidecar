//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The stack record (STORAGE-814 T65): cloud/<stack id>.json in the member's vault, written on the version read, so a
// second device's write on an older read is CLOUD_CONFLICT; a record with a field this build does not know, another
// stack's, or past its bound does not read.

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// A record at its create step for stackId.
func testCloudStackRecord(stackId Id, creator Id) *CloudStackRecord {
	return &CloudStackRecord{
		Version: cloudStackVersion, StackId: stackId, Cloud: CloudGcp, Kind: CloudKindIndexer, Shape: "cpu-2", Region: "us-central1",
		MachineType: "n2d-standard-2", DataDiskGiB: 10, Step: CloudStepInvite, CreatorSidecarId: creator, InviteCount: 1,
		Devices: []CloudStackDevice{},
	}
}

// Two writes on one read: the first lands, the second is CLOUD_CONFLICT and changes nothing; a removal on the newest
// read leaves no record.
func TestCloudStackWriteIsCompareAndSet(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	stacks := world.wizard.args.Stacks
	stackId := NewId()
	read, err := stacks.Read(t.Context(), stackId)
	if err != nil || read.Record != nil {
		t.Fatalf("an unwritten stack: %+v, %v", read, err)
	}
	record := testCloudStackRecord(stackId, world.store.phone)
	written, err := stacks.Write(t.Context(), read, record)
	if err != nil {
		t.Fatal(err)
	}
	other := testCloudStackRecord(stackId, world.store.phone)
	other.Step = CloudStepCreate
	if _, err := stacks.Write(t.Context(), read, other); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a write on an old read: %v", err)
	}
	again, err := stacks.Read(t.Context(), stackId)
	if err != nil || again.Record == nil || again.Record.Step != CloudStepInvite || !cloudStackRecordsEqual(again.Record, written.Record) {
		t.Fatalf("the record after a conflict: %+v, %v", again, err)
	}
	// another push's version of the same number is not the one that was read
	world.store.vault.anotherPush(CloudStackPath(stackId))
	if _, err := stacks.Write(t.Context(), again, nil); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a removal of another push's version: %v", err)
	}
	if again, err = stacks.Read(t.Context(), stackId); err != nil {
		t.Fatal(err)
	}
	if _, err := stacks.Write(t.Context(), again, nil); err != nil {
		t.Fatal(err)
	}
	if gone, err := stacks.Read(t.Context(), stackId); err != nil || gone.Record != nil {
		t.Fatalf("a removed record: %+v, %v", gone, err)
	}
	if !strings.HasPrefix(CloudStackPath(stackId), cloudStackDirectory) || !strings.HasSuffix(CloudStackPath(stackId), ".json") {
		t.Fatalf("the path %s", CloudStackPath(stackId))
	}
}

// A record with an unknown field, another stack's, a step create does not know, data after the object, or past the
// byte bound does not read.
func TestCloudStackRecordRefusesWhatItDoesNotKnow(t *testing.T) {
	settings := DefaultCloudSettings()
	stackId := NewId()
	data, err := marshalCloudStackRecord(testCloudStackRecord(stackId, testConfigId("a device")), settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCloudStackRecord(data, stackId, settings); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"an unknown field": bytes.Replace(data, []byte(`{"version"`), []byte(`{"token":"x","version"`), 1),
		"a trailing value": append(bytes.Clone(data), []byte(` {}`)...),
		"an unknown step":  bytes.Replace(data, []byte(`"step":"invite"`), []byte(`"step":"pay"`), 1),
		"past its bound":   append(bytes.Clone(data), bytes.Repeat([]byte(" "), settings.StackRecordMaxByteCount)...),
		"not utf-8":        append(bytes.Clone(data), 0xff),
	} {
		if _, err := parseCloudStackRecord(bad, stackId, settings); !errors.Is(err, ErrCloudStackUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := parseCloudStackRecord(data, NewId(), settings); !errors.Is(err, ErrCloudStackUnreadable) {
		t.Fatalf("another stack's record: %v", err)
	}
	// where a create is under way is a project, and the resources name it once there are any
	for _, c := range []struct {
		account string
		made    bool
		reads   bool
	}{
		{account: "synthetic-project", reads: true},
		{account: "synthetic-project", made: true},
		{account: "Not a project"},
	} {
		record := testCloudStackRecord(stackId, testConfigId("a device"))
		record.Planned = &CloudStackResources{StackId: stackId, Cloud: record.Cloud, Account: c.account, Region: record.Region}
		record.Resources = nil
		if c.made {
			record.Resources = &CloudStackResources{StackId: stackId, Cloud: record.Cloud, Account: c.account, Region: record.Region}
		}
		if err := record.check(stackId, settings); (err == nil) != c.reads {
			t.Errorf("account %q, made %t: %v", c.account, c.made, err)
		}
	}
}
