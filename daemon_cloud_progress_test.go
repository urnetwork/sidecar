//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// An app's confirmed create and inventory over the real dispatcher (QD-1858 and QD-1859).

package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// A VM that cannot finish before its owner stops. The test holds the step open across the request's end.
type testCloudHeldCreate struct {
	*testCloudAdapter
	started chan context.Context
}

// Starts the VM and waits for the owner of the work to leave.
func (self *testCloudHeldCreate) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	self.started <- ctx
	<-ctx.Done()
	return nil, ctx.Err()
}

// The first answer carries the app's id and the persisted record before any step finishes. The daemon, never
// the control request, owns the outstanding VM operation.
func TestCloudDaemonOwnsCreate(t *testing.T) {
	adapter := &testCloudHeldCreate{testCloudAdapter: newTestCloudAdapter(CloudGcp), started: make(chan context.Context, 1)}
	world := newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		return map[string]CloudAdapter{CloudGcp: adapter}
	})
	defer world.daemon.cancel()
	stackId := NewId()
	params, err := json.Marshal(map[string]any{"new_stack_id": stackId, "plan": testCloudCreateParams().Plan})
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: DaemonMethodCloudCreate, Params: params, UrConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	answered := make(chan *daemonRpcResponse, 1)
	go func() {
		session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}}
		answered <- world.daemon.dispatch(line, session, func(handler func(context.Context) (any, error)) (any, error, bool) {
			result, err := handler(ctx)
			cancel()
			return result, err, false
		})
	}()
	select {
	case reply := <-answered:
		if reply.Error != nil {
			t.Fatalf("cloud.create with new_stack_id: %+v", reply.Error)
		}
		result := &CloudCreateResult{}
		if err := json.Unmarshal(reply.Result, result); err != nil || result.Record == nil ||
			result.Record.StackId != stackId || result.Record.Step != CloudStepNone {
			t.Fatalf("the initial stack: %+v, %v", result.Record, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cloud.create held the request open until the VM was ready")
	}
	var step context.Context
	select {
	case step = <-adapter.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the VM never started")
	}
	if ctx.Err() == nil || step.Err() != nil {
		t.Fatalf("at the end of the request: request %v, step %v", ctx.Err(), step.Err())
	}
	status := &struct {
		Record  *CloudStackRecord `json:"record"`
		Running bool              `json:"running"`
	}{}
	if refusal := world.call(t, DaemonModeControl, DaemonMethodCloudStatus, &DaemonCloudStackParams{StackId: stackId}, false, status); refusal != nil {
		t.Fatalf("the held stack: %+v", refusal)
	}
	if !status.Running || status.Record == nil || status.Record.StackId != stackId || status.Record.Step != CloudStepInvite {
		t.Fatalf("the held stack: %+v", status)
	}
	world.daemon.cancel()
	select {
	case <-step.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the VM operation outlived its daemon")
	}
}

// Inventory reads only ids with device credentials. Losing access to one VM keeps its row and its neighbor.
func TestCloudDaemonCredentialInventory(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	created := &CloudCreateResult{}
	if refusal := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudCreateParams(), true, created); refusal != nil {
		t.Fatalf("the stack: %+v", refusal)
	}
	stackId := created.Record.StackId
	deletedId := NewId()
	store := NewCloudCredentialStore(world.sidecar.currentCoreSecrets())
	for _, id := range []Id{stackId, deletedId} {
		if err := store.Put(&CloudCredential{StackId: id, Cloud: CloudGcp}); err != nil {
			t.Fatal(err)
		}
	}
	world.adapter.failOnce["status"] = cloudRefusal(CloudCodeAccessRemoved, "the cloud refused access")
	var rows []struct {
		StackId Id                `json:"stack_id"`
		Record  *CloudStackRecord `json:"record"`
		Deleted bool              `json:"deleted"`
		Code    string            `json:"code"`
	}
	if refusal := world.call(t, DaemonModeControl, "cloud.stacks", &DaemonCloudStackParams{}, false, &rows); refusal != nil {
		t.Fatalf("cloud.stacks: %+v", refusal)
	}
	deleted, refused := false, false
	for _, row := range rows {
		if row.StackId == deletedId && row.Deleted && row.Record == nil && row.Code == "" {
			deleted = true
		}
		if row.StackId == stackId && row.Record != nil && row.Record.StackId == stackId && row.Code == CloudCodeAccessRemoved && !row.Deleted {
			refused = true
		}
	}
	if len(rows) != 2 || !deleted || !refused {
		t.Fatalf("the two credentials: %+v", rows)
	}
}

// A nonzero id must name a stack in this member's vault. Earlier explicit fields can agree with its record
// but cannot redirect a sign-in to another cloud, region or deleted stack.
func TestCloudDaemonExistingStackSignInScope(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	created, err := world.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil || created.Record.Resources == nil {
		t.Fatalf("the original VM was not made: %v", err)
	}
	id := created.Record.StackId
	for _, args := range []*CloudSignInBeginArgs{
		{StackId: NewId(), Cloud: CloudGcp, Region: "us-central1"},
		{StackId: id, Cloud: CloudGcp, Region: "us-west1"},
		{StackId: id, Cloud: CloudAws},
	} {
		if start, err := world.wizard.SignInBegin(t.Context(), args); err == nil || start != nil {
			t.Error("opened a sign-in outside the stack's scope")
		}
	}
	for _, args := range []*CloudSignInBeginArgs{
		{StackId: id},
		{StackId: id, Cloud: CloudGcp, Region: "us-central1"},
	} {
		start, err := world.wizard.SignInBegin(t.Context(), args)
		if err != nil || start == nil || start.Cloud != CloudGcp || start.StackId() != id {
			t.Fatalf("a record-scoped sign-in was refused: %v", err)
		}
	}
}
