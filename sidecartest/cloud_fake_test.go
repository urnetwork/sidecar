// The cloud fake's IAM (§22.4, STORAGE-814 T65): a credential acts on its grant's stacks alone, a revoked grant and a
// missing credential are refused, and every call, answered or refused, is kept with its credential's account and
// digest, never the credential itself.

package sidecartest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Secrets in memory for the device's kept credentials.
type fakeCloudTestSecrets struct {
	values map[string][]byte
}

func (self *fakeCloudTestSecrets) Get(name string) ([]byte, error) {
	value, ok := self.values[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return slices.Clone(value), nil
}

func (self *fakeCloudTestSecrets) Put(name string, value []byte) error {
	self.values[name] = slices.Clone(value)
	return nil
}

func (self *fakeCloudTestSecrets) Delete(name string) error {
	delete(self.values, name)
	return nil
}

func (self *fakeCloudTestSecrets) List(prefix string) ([]string, error) {
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names, nil
}

// The code a refusal carries.
func fakeCloudCode(err error) string {
	cloudErr := &sidecar.CloudError{}
	if errors.As(err, &cloudErr) {
		return cloudErr.Code
	}
	return ""
}

// A credential granted one stack makes and runs that stack and no other; a credential of another account, one for a
// stack outside its grant, a missing one and a revoked grant are refused; the calls keep each credential's account and
// digest and no identifier.
func TestFakeCloudGrantRefusesOutsideScope(t *testing.T) {
	ctx := context.Background()
	net := NewNet(ctx, nil)
	defer net.Close()
	cloud := net.AddCloud(sidecar.CloudGcp)
	credentials := sidecar.NewCloudCredentialStore(&fakeCloudTestSecrets{values: map[string][]byte{}})
	adapter := cloud.Adapter(credentials)
	granted, outside, foreign := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{granted}})
	const identifier = "synthetic-workload-pool-identifier"
	for _, credential := range []*sidecar.CloudCredential{
		{Cloud: sidecar.CloudGcp, StackId: granted, Account: "synthetic-project-a", Identifiers: map[string]string{"pool": identifier}},
		{Cloud: sidecar.CloudGcp, StackId: outside, Account: "synthetic-project-a", Identifiers: map[string]string{"pool": identifier}},
		{Cloud: sidecar.CloudGcp, StackId: foreign, Account: "synthetic-project-b", Identifiers: map[string]string{"pool": identifier}},
	} {
		if err := credentials.Put(credential); err != nil {
			t.Fatal(err)
		}
	}
	plan := &sidecar.CloudPlan{Cloud: sidecar.CloudGcp, Kind: sidecar.CloudKindIndexer, Shape: "cpu-2", Region: "us-central1", MachineType: "fake-cpu-2", DataDiskGiB: 10}
	resources, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: granted, Plan: plan, Invite: "synthetic invite"})
	if err != nil || resources.Account != "synthetic-project-a" {
		t.Fatalf("the granted create: %+v, %v", resources, err)
	}
	if err := adapter.Stop(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if err := adapter.Resize(ctx, resources, "fake-cpu-4", 5); fakeCloudCode(err) != sidecar.CloudCodeInvalid {
		t.Fatalf("a shrinking disk: %v", err)
	}
	if err := adapter.Resize(ctx, resources, "fake-cpu-4", 20); err != nil {
		t.Fatal(err)
	}
	if err := cloud.Boot(granted, sidecar.NewId(), strings.Repeat("7", 60)); err != nil {
		t.Fatal(err)
	}
	console, err := adapter.ReadConsole(ctx, resources, 1<<20)
	if err != nil || !strings.Contains(string(console), "ur-cloud-v1 boot sidecar_id=") {
		t.Fatalf("the console: %q, %v", console, err)
	}
	if _, err := adapter.ReadConsole(ctx, resources, 4); err != nil {
		t.Fatal(err)
	}

	// another stack of the same account, another account, no credential at all
	for _, c := range []struct {
		stackId sidecar.Id
		code    string
	}{
		{stackId: outside, code: sidecar.CloudCodeAccessRemoved},
		{stackId: foreign, code: sidecar.CloudCodeAccessRemoved},
		{stackId: sidecar.NewId(), code: sidecar.CloudCodeSignIn},
	} {
		if _, err := adapter.CreateStack(ctx, &sidecar.CloudCreateArgs{StackId: c.stackId, Plan: plan, Invite: "synthetic invite"}); fakeCloudCode(err) != c.code {
			t.Errorf("create outside the grant: %v", err)
		}
		if _, err := adapter.FindStack(ctx, c.stackId); fakeCloudCode(err) != c.code {
			t.Errorf("find outside the grant: %v", err)
		}
		// a stack's resources under a credential granted another stack
		if err := adapter.Delete(ctx, &sidecar.CloudStackResources{StackId: c.stackId, Cloud: sidecar.CloudGcp}); fakeCloudCode(err) != c.code {
			t.Errorf("delete outside the grant: %v", err)
		}
	}

	// the owner takes the device's access away
	cloud.Revoke("synthetic-project-a")
	if _, err := adapter.Status(ctx, resources); fakeCloudCode(err) != sidecar.CloudCodeAccessRemoved {
		t.Fatalf("a revoked grant: %v", err)
	}
	cloud.Grant(&FakeCloudGrant{Account: "synthetic-project-a", StackIds: []sidecar.Id{granted}})
	if err := adapter.Delete(ctx, resources); err != nil {
		t.Fatal(err)
	}
	if found, err := adapter.FindStack(ctx, granted); err != nil || found != nil {
		t.Fatalf("a deleted stack: %+v, %v", found, err)
	}

	calls := cloud.Calls()
	refused, answered := 0, 0
	for _, call := range calls {
		if call.Refused != "" {
			refused += 1
		} else {
			answered += 1
		}
		if call.CredentialPresent && (call.Account == "" || len(call.CredentialSha256) != 64) {
			t.Errorf("a call without its credential's account: %+v", call)
		}
		if strings.Contains(call.Account+call.CredentialSha256, identifier) {
			t.Error("a call keeps a credential's identifier")
		}
	}
	if refused != 10 || answered < 8 {
		t.Fatalf("%d refused, %d answered of %d", refused, answered, len(calls))
	}
}
