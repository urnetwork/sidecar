// The daemon passes a selected group repo to native mail and keeps the
// existing confirmation and alias approval boundaries.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The identity passed through one repo-bound write.
type testUrIdGroupRepoCall struct {
	method   string
	name     string
	repoId   sidecar.Id
	memberId sidecar.Id
}

// Records bound writes beside the legacy fake so a fallback is observable.
type testUrIdGroupRepoClient struct {
	testUrMailAppClient
	repoId     sidecar.Id
	approvalId sidecar.Id
	writes     []testUrIdGroupRepoCall
}

// Reports the same selected repo the creating call returns.
func (self *testUrIdGroupRepoClient) CreateGroup(ctx context.Context, args *sidecar.MailCreateGroupArgs) (*sidecar.EvsRepo, error) {
	if _, err := self.testUrMailClient.CreateGroup(ctx, args); err != nil {
		return nil, err
	}
	return (&sidecar.EvsClient{}).Repo(self.repoId), nil
}

// Records a write and refuses a repo that has been replaced.
func (self *testUrIdGroupRepoClient) record(call testUrIdGroupRepoCall) error {
	self.appLock.Lock()
	defer self.appLock.Unlock()
	self.writes = append(self.writes, call)
	if call.repoId != self.repoId {
		return sidecar.ErrMailConfigGroupChanged
	}
	return nil
}

// Captures the bound group and member for an add.
func (self *testUrIdGroupRepoClient) AddGroupMemberForRepo(_ context.Context, group string, repoId sidecar.Id, memberId sidecar.Id) error {
	return self.record(testUrIdGroupRepoCall{method: urMethodIdGroupAdd, name: group, repoId: repoId, memberId: memberId})
}

// Captures the bound group and member for a removal.
func (self *testUrIdGroupRepoClient) RemoveGroupMemberForRepo(_ context.Context, group string, repoId sidecar.Id, memberId sidecar.Id) error {
	return self.record(testUrIdGroupRepoCall{method: urMethodIdGroupRemove, name: group, repoId: repoId, memberId: memberId})
}

// Holds an otherwise valid delete in the test's approval gate.
func (self *testUrIdGroupRepoClient) DeleteGroupAddress(_ context.Context, name string, repoId sidecar.Id, _ sidecar.MailConfigActionArgs) error {
	if err := self.record(testUrIdGroupRepoCall{method: urMethodIdRemove, name: name, repoId: repoId}); err != nil {
		return err
	}
	return &sidecar.ApprovalPendingError{ApprovalId: self.approvalId}
}

// Returns the bound writes the handlers dispatched.
func (self *testUrIdGroupRepoClient) taken() []testUrIdGroupRepoCall {
	self.appLock.Lock()
	defer self.appLock.Unlock()
	return slices.Clone(self.writes)
}

// A daemon selecting the requested network's mail client.
type testUrIdGroupRepoTarget struct {
	testUrDaemonTarget
	client urMailClient
}

// Reports the fixture network alone.
func (self *testUrIdGroupRepoTarget) mailClient(network string) (urMailClient, error) {
	if network != "acme" {
		return nil, errors.New("the fixture network was not selected")
	}
	return self.client, nil
}

// Asks only the repo-bound backend when a request names the selected group.
func TestUrIdGroupWritesCarryTheirSelectedRepo(t *testing.T) {
	repoId, memberId, approvalId := sidecar.Id{0x51}, sidecar.Id{0x41}, sidecar.Id{0x61}
	client := &testUrIdGroupRepoClient{repoId: repoId, approvalId: approvalId}
	target := &testUrIdGroupRepoTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := t.Context()

	create := &urIdReply{}
	if err := control.Call(ctx, urMethodIdGroupCreate, map[string]any{"network": "acme", "name": "team"}, true, create); err != nil ||
		create.RepoId == nil || *create.RepoId != repoId {
		t.Fatalf("the create reply did not name the returned repo: %v", err)
	}
	params := map[string]any{"network": "acme", "name": "team", "expected_repo_id": repoId, "member_id": memberId}
	for _, method := range []string{urMethodIdGroupAdd, urMethodIdGroupRemove, urMethodIdRemove} {
		var refusal *sidecar.DaemonRpcError
		err := control.Call(ctx, method, params, false, &urIdReply{})
		if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcConfirmationRequired {
			t.Fatalf("%s accepted an unconfirmed call: %v", method, err)
		}
		if method == urMethodIdRemove {
			continue
		}
		if err := control.Call(ctx, method, params, true, &urIdReply{}); err != nil {
			t.Fatal(err)
		}
	}
	delete(params, "member_id")
	removed := &urIdReply{}
	if err := control.Call(ctx, urMethodIdRemove, params, true, removed); err != nil ||
		removed.ApprovalId == nil || *removed.ApprovalId != approvalId {
		t.Fatalf("a bound delete lost its alias approval: %v", err)
	}

	oldRepoId := sidecar.Id{0x52}
	params["expected_repo_id"] = oldRepoId
	var refusal *sidecar.DaemonRpcError
	if err := control.Call(ctx, urMethodIdRemove, params, true, &urIdReply{}); !errors.As(err, &refusal) ||
		refusal.Message != sidecar.ErrMailConfigGroupChanged.Error() {
		t.Fatalf("a stale group delete lost its refusal: %v", err)
	}
	expected := []testUrIdGroupRepoCall{
		{method: urMethodIdGroupAdd, name: "team", repoId: repoId, memberId: memberId},
		{method: urMethodIdGroupRemove, name: "team", repoId: repoId, memberId: memberId},
		{method: urMethodIdRemove, name: "team", repoId: repoId},
		{method: urMethodIdRemove, name: "team", repoId: oldRepoId},
	}
	if !slices.Equal(client.taken(), expected) {
		t.Fatal("the daemon changed the repo scope or dispatched an unconfirmed member write")
	}
}

// Malformed scopes and a backend without scoped operations refuse every
// write, leaving the legacy methods available for callers that omit a scope.
func TestUrIdGroupWritesRefuseUnusableRepoScopes(t *testing.T) {
	client := newTestUrMailAppClient()
	target := &testUrIdGroupRepoTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := t.Context()
	memberId, repoId := sidecar.Id{0x41}, sidecar.Id{0x51}
	for _, method := range []string{urMethodIdGroupAdd, urMethodIdGroupRemove, urMethodIdRemove} {
		for _, scope := range []any{nil, sidecar.Id{}, "malformed", repoId} {
			params := map[string]any{"network": "acme", "name": "team", "expected_repo_id": scope, "member_id": memberId}
			if err := control.Call(ctx, method, params, true, &urIdReply{}); err == nil {
				t.Fatalf("%s accepted an unusable repo scope", method)
			}
		}
	}
	duplicate := json.RawMessage(`{"network":"acme","name":"team","expected_repo_id":"` +
		repoId.String() + `","expected_repo_id":"` + repoId.String() + `"}`)
	var refusal *sidecar.DaemonRpcError
	if err := control.Call(ctx, urMethodIdRemove, duplicate, true, &urIdReply{}); !errors.As(err, &refusal) ||
		refusal.Message != "the expected group repo is named twice" {
		t.Fatalf("a duplicate repo scope was not refused at decode: %v", err)
	}
	if err := control.Call(ctx, urMethodIdCreate, map[string]any{
		"network": "acme", "name": "team", "expected_repo_id": repoId,
	}, false, &urIdReply{}); err == nil {
		t.Fatal("an unrelated address create accepted a group repo scope")
	}
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.appLock.Lock()
	defer client.appLock.Unlock()
	if len(client.members)+len(client.removed)+len(client.removals)+len(client.created) != 0 {
		t.Fatal("a repo-bound request fell back to a legacy write")
	}
}
