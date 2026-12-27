//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Deleting a Google Cloud stack whole (cloud_erase.go's halves). Each part goes by the name that the stack's id derives,
// and only Google's answer that there is none counts as gone.
//
//	paid  the VM, which takes its own disks and its address along, and then the data disk: under the person's sign-in for
//	      this stack where one is kept, which also finds every other VM of the stack by its label, else under this
//	      device's own credential, whose role allows exactly that
//	rest  the project's bindings, the pool with every device's provider, the account, the roles, the subnetwork and the
//	      network: the person's sign-in alone may delete those (CLOUD_SIGN_IN). The Google services that the setup turned
//	      on stay on: they are free, and something else in the project may use them by now

package sidecar

import (
	"context"
	"fmt"
	"net/url"
)

// The person's sign-in that may delete stack, with its token and what to call when done, all nil for none.
type cloudGcpEraseSetup struct {
	setup *cloudGcpSetup
	// kept for this stack, and not the new stack's
	isOwn bool
	token []byte
	done  func()
}

// See cloudGcpEraseSetup. A making that was cut off before this device kept a credential goes by the new stack's sign-in
// too, which stays.
func (self *CloudGcpAdapter) eraseSetup(ctx context.Context, stack *cloudGcpStack) (*cloudGcpEraseSetup, error) {
	credential, err := self.args.Credentials.Get(stack.StackId)
	if err != nil {
		return nil, err
	}
	setup, isOwn := self.setupFor(stack.StackId, credential == nil)
	if setup == nil || setup.project != stack.Project {
		return nil, nil
	}
	token, done, err := self.setupToken(setup)
	if err != nil {
		return nil, err
	}
	if credential == nil {
		// a making cut off before its first act left these off, and Google then refuses the look instead of answering it
		if err := self.api.enableServices(ctx, token, stack.Project); err != nil {
			done()
			return nil, self.setupError(setup.token, err)
		}
	}
	return &cloudGcpEraseSetup{setup: setup, isOwn: isOwn, token: token, done: done}, nil
}

// See CloudStackEraser. Google refuses this device's credential what is gone instead of answering that it is, so a VM
// that is deleted already is read off its disk, and where both are refused the person's sign-in has to look.
func (self *CloudGcpAdapter) ErasePaid(ctx context.Context, resources *CloudStackResources) error {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return err
	}
	setup, err := self.eraseSetup(ctx, stack)
	if err != nil {
		return err
	}
	if setup != nil {
		defer setup.done()
		if err := self.api.deleteLabelledVms(ctx, setup.token, stack); err != nil {
			return self.setupError(setup.setup.token, err)
		}
		return self.setupError(setup.setup.token, self.api.deleteCompute(ctx, setup.token, stack))
	}
	left := resources.Names[CloudNameLeft]
	err = self.withKeptStack(ctx, stack, func(token []byte) error {
		instance, err := self.api.instance(ctx, token, stack)
		if err != nil {
			return err
		}
		if instance == nil {
			return self.api.deleteDisk(ctx, token, stack)
		}
		return self.api.deleteCompute(ctx, token, stack)
	})
	if left == CloudLeftNothing && (CloudErrorCode(err) == CloudCodeAccessRemoved || CloudErrorCode(err) == CloudCodeSignIn) {
		// the refused enclave's VM and disk are proven gone already
		return nil
	}
	if CloudErrorCode(err) == CloudCodeSignIn {
		return cloudRefusal(CloudCodeSignIn, "Google Cloud doesn't let this device see whether the server and its disk are there: sign in to Google Cloud on this device to delete them")
	}
	return err
}

// The most VMs that one delete looks for: the one that runs and the one that an image update makes, and an earlier update's.
const cloudGcpEraseVmMaxCount = 4

// Deletes every VM in stack's project that carries its label, whatever its record says: an image update that was cut off
// on another device may have left a second one. It takes a token that may list the project's VMs.
func (self *cloudGcpApi) deleteLabelledVms(ctx context.Context, token []byte, stack *cloudGcpStack) error {
	for range cloudGcpEraseVmMaxCount {
		instance, err := self.findInstance(ctx, token, stack.Project, stack.StackId)
		if err != nil || instance == nil {
			return err
		}
		zone := cloudGcpLastSegment(instance.Zone)
		if err := self.deleteZonal(ctx, token, stack, "/zones/"+url.PathEscape(zone)+"/instances/"+url.PathEscape(instance.Name)); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: a VM of the stack is still there after %d deletes", errCloudGcpResponse, cloudGcpEraseVmMaxCount)
}

// See CloudStackEraser. The devices' providers go with the pool.
func (self *CloudGcpAdapter) EraseRest(ctx context.Context, resources *CloudStackResources, devices []CloudStackDevice) ([]CloudStackPart, error) {
	stack, err := cloudGcpStackOf(resources)
	if err != nil {
		return nil, err
	}
	setup, err := self.eraseSetup(ctx, stack)
	if err != nil {
		return nil, err
	}
	if setup == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "the server and its disk are deleted and cost nothing any more. Sign in to Google Cloud on this device to delete the rest of the stack: its network, service account, roles and pool")
	}
	defer setup.done()
	if err := self.api.deleteSetup(ctx, setup.token, stack); err != nil {
		return nil, self.setupError(setup.setup.token, err)
	}
	if setup.isOwn {
		self.endSetup(stack.StackId, setup.setup)
	}
	self.forgetKept(stack.StackId, nil)
	return nil, nil
}
