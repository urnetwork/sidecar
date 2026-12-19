//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Each device signs in to an existing stack against the current member's own record (QD-2042 and QD-2045).

package sidecar

import "testing"

// Removes the stack credential but leaves the device's own key and the stack in place.
func (self *CloudGcpDaemonWorldForTest) ForgetCredential(stackId Id) error {
	return NewCloudCredentialStore(self.world.sidecar.currentCoreSecrets()).Delete(stackId)
}

// Removes the stack credential but leaves the device's own key and the stack in place.
func (self *CloudAwsDaemonWorldForTest) ForgetCredential(stackId Id) error {
	return NewCloudCredentialStore(self.world.sidecar.currentCoreSecrets()).Delete(stackId)
}

// The adapter receives no answer for a deleted stack, a different account or device, or a member who
// has lost vault access. A malformed record prevents even the browser from opening.
func TestCloudDaemonSignInRechecksScope(t *testing.T) {
	for _, change := range []string{"deleted", "another account", "another device", "no member", "malformed"} {
		world := newTestCloudWizardWorld(t)
		ctx := t.Context()
		created, err := world.wizard.Create(ctx, testCloudCreateParams())
		if err != nil {
			t.Fatal(err)
		}
		id := created.Record.StackId
		args := &CloudSignInBeginArgs{StackId: id}
		start, err := world.wizard.SignInBegin(ctx, args)
		if err != nil || args.Cloud != "" || args.Region != "" {
			t.Fatalf("the caller's stack choice changed: %v", err)
		}
		store := world.wizard.args.Stacks
		read, err := store.Read(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		switch change {
		case "deleted":
			_, err = store.Write(ctx, read, nil)
		case "another account":
			read.Record.Resources.Account = "another-project"
			_, err = store.Write(ctx, read, read.Record)
		case "another device":
			world.network.selfId = NewId()
		case "no member":
			delete(world.store.authority.members, world.store.phone)
		case "malformed":
			read.Record.Resources.Region = "different-region"
			_, err = store.Write(ctx, read, read.Record)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.wizard.SignInEnd(ctx, start.SignInId, "approved"); err == nil {
			t.Fatalf("%s: a stale sign-in was honored", change)
		}
		if change != "another account" {
			if _, err := world.wizard.SignInBegin(ctx, args); err == nil {
				t.Fatalf("%s: opened a sign-in", change)
			}
		}
		if kept, err := world.wizard.args.Credentials.Get(id); err != nil || kept != nil {
			t.Fatalf("%s: a credential survived refusal: %v", change, err)
		}
	}
}
