//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A member's device that was off for longer than a month, on the stock replica: it opens everything that was written
// before and while it was away, whether it is the member's only device or another one changed the keys meanwhile.
package cli

import (
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Past the 30 days after which a repo's key is changed, a ReaderKey's 7 and a base's one.
const testVaultMonthDays = 35

// Lets days go by, each with time enough for the devices that run to do what is due.
func (self *testMemberVaultWorld) passDays(days int) {
	self.t.Helper()
	for range days {
		self.net.Clock().Advance(24 * time.Hour)
		looks := 0
		self.await("a day", func() (bool, string) {
			looks += 1
			return 30 < looks, ""
		})
	}
}

// Ends the app on a device, as a phone that is put away does.
func (self *testMemberVaultWorld) putAway(name string) {
	self.t.Helper()
	self.instances[name].Sidecar(self.networkId).MemberReplica().Close()
}

// Starts the app on a device again, on what it kept.
func (self *testMemberVaultWorld) takeUp(name string) *sidecar.Sidecar {
	self.t.Helper()
	instance := self.instances[name]
	if err := instance.Restart(); err != nil {
		self.t.Fatal(err)
	}
	running := instance.Sidecar(self.networkId)
	if _, err := running.OpenMemberReplica(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	return running
}

// Makes a device's client the child of its app's sign-in, as every app's is, before its replica opens: in a network of
// apps its Owner's app folds the log (MemberReplica.ConfirmedAclConfigRef), and a device that is no app's doesn't.
func (self *testMemberVaultWorld) asApp(name string) {
	self.t.Helper()
	instance := self.instances[name].Instance()
	records := instance.Networks()
	if len(records) != 1 {
		self.t.Fatalf("%s is of %d networks", name, len(records))
	}
	record := records[0]
	record.Child, record.ParentClientId = true, sidecar.NewId()
	if err := instance.RecordNetwork(record); err != nil {
		self.t.Fatal(err)
	}
}

// Waits until running's vault is on a key newer than after; its number.
func (self *testMemberVaultWorld) awaitGeneration(running *sidecar.Sidecar, vaultId sidecar.Id, after uint64) uint64 {
	self.t.Helper()
	generation := uint64(0)
	self.during("a changed key", func() error {
		return self.again(func() (bool, error) {
			var err error
			generation, err = running.MemberReplica().RepoGenerationForTest(self.ctx, vaultId)
			if err == nil && generation <= after {
				err = fmt.Errorf("the vault's key is still number %d", generation)
			}
			return true, err
		})
	})
	return generation
}

// The member's only device: nobody else changed anything, and nobody could hand it a key.
func TestALonePhoneBackAfterAMonthOpensEverything(t *testing.T) {
	world, phone := newTestMemberVaultWorld(t)
	vaultId := world.awaitVault(phone)
	before := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(phone, before, "0000000a", "", "the delivery comes on Tuesday")
	world.await("the chat in the vault", func() (bool, string) { return 0 < world.vaultRefCount(phone, vaultId), "no ref" })
	generation := world.awaitGeneration(phone, vaultId, 0)

	world.putAway("first")
	world.net.Clock().Advance(testVaultMonthDays * 24 * time.Hour)
	phone = world.takeUp("first")
	world.awaitChat(phone, before.RunId, "the delivery comes on Tuesday")
	after := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(phone, after, "0000000b", "", "it came")
	world.awaitGeneration(phone, vaultId, generation)

	// and on the changed key, from what it kept alone
	world.putAway("first")
	phone = world.takeUp("first")
	world.awaitChat(phone, before.RunId, "the delivery comes on Tuesday")
	world.awaitChat(phone, after.RunId, "it came")
}

// Another device of the member stayed on, changed the vault's key and the network's log went on so far that the services
// no longer hold what the phone read last. The phone comes back while that device is off: it opens what it had, and once
// the other device is on again it opens what was written meanwhile too.
func TestAPhoneBackAfterAMonthOpensWhatTheLaptopWroteMeanwhile(t *testing.T) {
	world, laptop := newTestMemberVaultNetwork(t)
	world.asApp("first")
	world.open(laptop)
	vaultId := world.awaitVault(laptop)
	phone := world.join("phone", laptop, 0)
	world.awaitVault(laptop, phone)
	before := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(laptop, before, "0000000a", "", "the delivery comes on Tuesday")
	world.awaitChat(phone, before.RunId, "the delivery comes on Tuesday")
	generation := world.awaitGeneration(laptop, vaultId, 0)

	readTo := phone.ConfigFollower().VerifiedState().Pin().GetVersion()
	world.putAway("phone")
	for day := 0; day < testVaultMonthDays; day += 5 {
		// what goes on in the network, so that its log is folded: each base stands on the ones before it
		world.admit(fmt.Sprintf("other %d", day), laptop, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
		world.passDays(5)
	}
	world.awaitGeneration(laptop, vaultId, generation)
	if point := laptop.ConfigFollower().VerifiedState().RetentionPoint(); point <= readTo {
		t.Fatalf("the log is kept from entry %d on, and the phone read to %d: this tests nothing", point, readTo)
	}
	meanwhile := &sidecar.SessionRun{RunId: sidecar.NewId()}
	writes := world.vaultWrites(laptop, vaultId)
	world.say(laptop, meanwhile, "0000000b", "", "it came on Thursday")
	world.await("the second chat in the vault", func() (bool, string) { return writes < world.vaultWrites(laptop, vaultId), "nothing written" })
	world.putAway("first")

	phone = world.takeUp("phone")
	world.awaitChat(phone, before.RunId, "the delivery comes on Tuesday")
	world.takeUp("first")
	world.awaitChat(phone, meanwhile.RunId, "it came on Thursday")
	reply := &sidecar.SessionRun{RunId: sidecar.NewId()}
	world.say(phone, reply, "0000000c", "", "thank you")
	world.awaitChat(world.instances["first"].Sidecar(world.networkId), reply.RunId, "thank you")
}

// The names of the network's repos come from its config's head, which the app verified before it was put away. The log has
// nothing new when it starts again, so it answers them from the head it holds, and nobody waits for the next change.
func TestTheNetworksNamesStandWhenTheAppStartsAgain(t *testing.T) {
	world, phone := newTestMemberVaultNetwork(t)
	world.asApp("first")
	world.open(phone)
	vaultId := world.awaitVault(phone)
	world.during("the repo's name", func() error {
		return phone.SetRepoNames(world.ctx, map[sidecar.Id]string{vaultId: "notes"}, sidecar.SidecarActConfirmed)
	})
	named := func() (bool, string) {
		names, known := phone.StandingRepoNames()
		return known && names[vaultId] == "notes", fmt.Sprintf("%v, known %t", names, known)
	}
	world.await("the name in the config", named)
	world.putAway("first")
	phone = world.takeUp("first")
	world.await("the name after the start", named)
}
