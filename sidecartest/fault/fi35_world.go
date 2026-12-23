//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FI-35 bound (§22.8, owner decision 817; catalog.yml's oracle ENC-M8-01; STORAGE-814 T74): cloud custody, read after
// every step and at the end from the cloud world a schedule adds (sidecartest.CloudWorld, the Net's process
// sidecartest.CloudWorldProcessName). A schedule naming FI(35) on a Net with no cloud world fails at its end: there is
// nothing to read, which is never a pass. What it holds, each from the clouds' and the network's own state, never the
// wizard's word:
//
//	resources  every stack a cloud holds but those the person made by hand in its console lives in the account the
//	           person signed in with there, is named for the wizard's stack (ur-<stack id>, its disk
//	           ur-<stack id>-data), and was made under a kept credential the person's sign-in bound to it; it has a
//	           second VM only while its record says that an image update is under way
//	one VM     a cloud takes at most one create of a stack, so a rerun after a kill or a lost answer finds the stack and
//	           makes no second VM or disk
//	grant      every call a cloud answered on a stack, but the console's own, carried a kept credential bound to that
//	           stack, of the stack's own account: nothing outside the credential's grant took effect
//	invites    a stack's records minted at most one invite and InviteReplacementCount replacements, each living
//	           InviteLifetime at most; an invite enrolled at most one sidecar, within its minutes on the Net's clock;
//	           the sidecar a stack's record names is the one its VM enrolled
//	store      a deleted stack's VM is not the network's store indexer unless the person, offered an export, chose to
//	           lose the store (CloudWorld.AcceptStoreLoss)
//	privacy    at the end: no credential identifier is in a VM's startup metadata, and §22.7's scan of everything the
//	           Net captured, CC1 to CC5, finds none
//
// What it does not read: that no call reaches the compute balance, a reserve or Gamma, beyond the wizard holding no
// compute client, since T2's api serves no compute balance route a call could reach (D-BAL-16; server's T3 can count
// one); that a revoked device's identity leaves the stack's trusted list in the same act, since no host installs the
// cloud revocation's effects yet (identity_revoke_cloud.go's SidecarCloudRevokeEffects); and an enclave's admission
// after a member device verified its evidence, which is FS-145's (STORAGE-814 T71). fi35.go's oracle judges one
// stack's complete synthetic snapshot, these clauses among them, which a schedule may still add as its own Check.

package fault

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var _ = RegisterInvariant(35, func(ctx context.Context, oracle *Oracle) error {
	world, ok := oracle.Net.Process(sidecartest.CloudWorldProcessName).(*sidecartest.CloudWorld)
	if !ok {
		// a step before the schedule's setup (a rule's armed fault) leaves nothing to read yet; a run that never adds
		// the world fails at its end
		if oracle.Final {
			return errors.New("cloud custody has no cloud world to read")
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return checkFi35World(oracle, world)
})

// The file header's clauses, the privacy clause at the end alone.
func checkFi35World(oracle *Oracle, world *sidecartest.CloudWorld) error {
	// the kept credentials bound to each stack, by FakeCloud's digest, with their accounts
	bound := map[sidecar.Id]map[string]string{}
	for _, binding := range world.Bindings() {
		if bound[binding.StackId] == nil {
			bound[binding.StackId] = map[string]string{}
		}
		bound[binding.StackId][binding.CredentialSha256] = binding.Account
	}
	if err := checkFi35Resources(world, bound); err != nil {
		return err
	}
	if err := checkFi35Invites(world); err != nil {
		return err
	}
	if err := checkFi35StoreDeletes(oracle, world); err != nil {
		return err
	}
	if oracle.Final {
		return checkFi35Canaries(oracle, world)
	}
	return nil
}

// The resources, one VM and grant clauses.
func checkFi35Resources(world *sidecartest.CloudWorld, bound map[sidecar.Id]map[string]string) error {
	for _, cloud := range world.Clouds() {
		account := world.Settings().Accounts[cloud]
		for _, stack := range world.Cloud(cloud).Stacks() {
			resources := stack.Resources
			if world.HandMade(resources.StackId) {
				// the person's own, made by hand in the console: not the wizard's to hold
				continue
			}
			name := "ur-" + resources.StackId.String()
			if resources.Cloud != cloud || resources.Account != account || resources.Names["instance"] != name || resources.Names["disk"] != name+"-data" {
				return fmt.Errorf("%s holds stack %s outside the person's account or without the wizard's names", cloud, resources.StackId)
			}
			if 1 < len(stack.Vms) {
				record := world.Stacks().Record(resources.StackId)
				if 2 < len(stack.Vms) || record == nil || record.Prior == nil || record.Prior.Resources == nil {
					return fmt.Errorf("%s runs %d VMs of stack %s, whose record is %+v", cloud, len(stack.Vms), resources.StackId, record)
				}
			}
			if len(bound[resources.StackId]) == 0 {
				return fmt.Errorf("%s holds stack %s, which no sign-in of the person's bound a credential to", cloud, resources.StackId)
			}
		}
		creates := map[sidecar.Id]int{}
		for _, call := range world.Cloud(cloud).Calls() {
			if call.Refused != "" || call.Op == "plan" || world.ConsoleDigest(call.CredentialSha256) {
				continue
			}
			if call.Op == "create" {
				creates[call.StackId] += 1
				if 1 < creates[call.StackId] {
					return fmt.Errorf("%s took a second create of stack %s", cloud, call.StackId)
				}
			}
			kept, ok := bound[call.StackId][call.CredentialSha256]
			if !ok || kept != call.Account {
				return fmt.Errorf("%s took %s on stack %s under a credential not bound to it", cloud, call.Op, call.StackId)
			}
		}
	}
	return nil
}

// The invites clause.
func checkFi35Invites(world *sidecartest.CloudWorld) error {
	settings := world.CloudSettings()
	minted := map[sidecar.Id]int{}
	for _, record := range world.Stacks().Written() {
		minted[record.StackId] = max(minted[record.StackId], record.InviteCount)
	}
	for stackId, count := range minted {
		if settings.InviteReplacementCount+1 < count {
			return fmt.Errorf("stack %s minted %d invites", stackId, count)
		}
	}
	invites := map[string]*sidecartest.CloudWorldInvite{}
	for _, invite := range world.Invites() {
		if invite.ExpiresAt.Sub(invite.IssuedAt) > settings.InviteLifetime || !invite.ExpiresAt.After(invite.IssuedAt) {
			return errors.New("an invite lives past the wizard's lifetime")
		}
		invites[invite.Handle] = invite
	}
	enrolled := map[string]sidecar.Id{}
	// the sidecars each stack's VM enrolled
	stackSidecars := map[sidecar.Id][]sidecar.Id{}
	for _, enrollment := range world.Enrollments() {
		if enrollment.Refused {
			continue
		}
		invite := invites[enrollment.Invite]
		if invite == nil {
			return fmt.Errorf("a VM of stack %s enrolled with an invite no device minted", enrollment.StackId)
		}
		if _, ok := enrolled[enrollment.Invite]; ok {
			return fmt.Errorf("one invite enrolled a second sidecar, %s", enrollment.SidecarId)
		}
		enrolled[enrollment.Invite] = enrollment.SidecarId
		if enrollment.At.Before(invite.IssuedAt) || !enrollment.At.Before(invite.ExpiresAt) {
			return fmt.Errorf("an invite enrolled %s past its minutes", enrollment.SidecarId)
		}
		stackSidecars[enrollment.StackId] = append(stackSidecars[enrollment.StackId], enrollment.SidecarId)
	}
	for _, stackId := range world.Stacks().StackIds() {
		record := world.Stacks().Record(stackId)
		if record == nil || record.SidecarId == nil {
			continue
		}
		found := false
		for _, sidecarId := range stackSidecars[stackId] {
			found = found || sidecarId == *record.SidecarId
		}
		if !found {
			return fmt.Errorf("stack %s's record names a sidecar its VM did not enroll", stackId)
		}
	}
	return nil
}

// The store clause: a stack the cloud deleted whose VM's sidecar the network still holds as its store indexer.
func checkFi35StoreDeletes(oracle *Oracle, world *sidecartest.CloudWorld) error {
	holder, held := world.Admission().State().StoreIndexer()
	if !held {
		return nil
	}
	sidecars := map[sidecar.Id]sidecar.Id{}
	for _, record := range world.Stacks().Written() {
		if record.SidecarId != nil {
			sidecars[record.StackId] = *record.SidecarId
		}
	}
	for _, cloud := range world.Clouds() {
		for _, stack := range world.Cloud(cloud).Stacks() {
			stackId := stack.Resources.StackId
			gone := stack.State == sidecartest.FakeCloudGone || stack.VmDeleted
			if gone && sidecars[stackId] == holder.SidecarId && !world.StoreLossAccepted(stackId) {
				return fmt.Errorf("%s deleted stack %s, whose VM holds the network's store", cloud, stackId)
			}
		}
	}
	return nil
}

// The privacy clause.
func checkFi35Canaries(oracle *Oracle, world *sidecartest.CloudWorld) error {
	secrets := world.CredentialSecrets()
	if len(secrets) == 0 {
		return nil
	}
	metadata := sidecartest.NewPrivacyCapture()
	for _, secret := range secrets {
		metadata.AddSecret(sidecartest.CloudWorldSecretCredential, secret)
	}
	for _, held := range world.StartupMetadata() {
		if 0 < len(held) {
			metadata.Add(sidecartest.PrivacyClassEnv, "startup metadata", held)
		}
	}
	if findings := metadata.Scan(); len(findings) != 0 {
		return errors.New("a cloud credential is in a VM's startup metadata")
	}
	for _, finding := range oracle.Net.Capture().Scan() {
		if finding.Needle == sidecartest.CloudWorldSecretCredential {
			return fmt.Errorf("§22.7's scan found a cloud credential in %s", finding.Class)
		}
	}
	return nil
}
