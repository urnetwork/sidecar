//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The bridge the AWS adapter's tests of package sidecar_test reach the engine's first-path world through (STORAGE-814
// T67): they need sidecartest's FakeAws, and sidecartest imports this package, so they cannot be this package's own
// tests. The world is daemon_cloud_test.go's, a real Sidecar hosted by a daemon whose cloud methods run the wizard,
// with the AWS adapter alone in place of the engine's test adapter. Nothing here is built outside tests.

package sidecar

import (
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The engine's first-path world over the AWS adapter.
type CloudAwsDaemonWorldForTest struct {
	world *testCloudDaemonWorld
}

// The world, its AWS adapter's calls going through transport to endpointUrls, the release's template at templateUrl.
func NewCloudAwsDaemonWorldForTest(t *testing.T, endpointUrls map[string]string, transport http.RoundTripper, templateUrl string) *CloudAwsDaemonWorldForTest {
	t.Helper()
	world := newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		settings := DefaultCloudSettings()
		settings.Clouds[CloudAws].EndpointUrls = endpointUrls
		settings.Aws.TemplateUrl = templateUrl
		adapter, err := NewCloudAwsAdapter(&CloudAwsAdapterArgs{
			Keyring: keyring, Credentials: credentials, Client: &http.Client{Transport: transport}, Now: now, Wait: world.clock.Wait, Settings: settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]CloudAdapter{CloudAws: adapter}
	})
	return &CloudAwsDaemonWorldForTest{world: world}
}

// One call of a control session, confirmed as asked: its reply decoded into reply, or the rpc's error.
func (self *CloudAwsDaemonWorldForTest) Call(t *testing.T, method string, params any, confirmed bool, reply any) error {
	t.Helper()
	if rpcErr := self.world.call(t, DaemonModeControl, method, params, confirmed, reply); rpcErr != nil {
		return rpcErr
	}
	return nil
}

// The world's time, which the wizard, the adapter and the fake read.
func (self *CloudAwsDaemonWorldForTest) Now() time.Time {
	return self.world.clock.Now()
}

// Moves the world's time on by delay.
func (self *CloudAwsDaemonWorldForTest) Advance(delay time.Duration) {
	self.world.clock.stateLock.Lock()
	defer self.world.clock.stateLock.Unlock()
	self.world.clock.now = self.world.clock.now.Add(delay)
}

// The sidecar the VM enrolls as, and its safety number, which its boot line names.
func (self *CloudAwsDaemonWorldForTest) Vm() (Id, string) {
	return self.world.vmId, self.world.vmSafety
}

// How many invites the wizard minted.
func (self *CloudAwsDaemonWorldForTest) MintCount() int {
	return self.world.minter.count()
}

// The person approved the VM's admission card, and the network's log carries the admission.
func (self *CloudAwsDaemonWorldForTest) Admit() {
	self.world.admit(self.world.vmId, self.world.memberId, self.world.n+1)
}

// How many IndexerSet statements the device posted.
func (self *CloudAwsDaemonWorldForTest) PostedIndexerSets(t *testing.T) int {
	t.Helper()
	count := 0
	for _, posted := range self.world.posted(t) {
		if bridge.SignedType(posted.GetType()) == bridge.SignedType_SIGNED_INDEXER_SET {
			count += 1
		}
	}
	return count
}

// One member's devices, each with a keychain, a wizard and an AWS adapter of its own, over the member's one vault: what
// "Sign in here" on a further device runs on. The network admits and verifies as cloud_wizard_test.go's does.
type CloudAwsMemberWorldForTest struct {
	store  *testEnclaveStoreWorld
	clock  *testCloudClock
	minter *testCloudMinter
}

// One device of the member.
type CloudAwsMemberDeviceForTest struct {
	world       *CloudAwsMemberWorldForTest
	SidecarId   Id
	Wizard      *CloudWizard
	Adapter     CloudAdapter
	Keyring     *CloudKeyring
	Credentials *CloudCredentialStore
}

// The member's vault, clock and key service.
func NewCloudAwsMemberWorldForTest(t *testing.T) *CloudAwsMemberWorldForTest {
	t.Helper()
	return &CloudAwsMemberWorldForTest{
		store: newTestEnclaveStoreWorld(), clock: &testCloudClock{now: time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)},
		minter: &testCloudMinter{},
	}
}

// The world's time, which every device and the fake read.
func (self *CloudAwsMemberWorldForTest) Now() time.Time {
	return self.clock.Now()
}

// Moves the world's time on by delay.
func (self *CloudAwsMemberWorldForTest) Advance(t *testing.T, delay time.Duration) {
	t.Helper()
	if err := self.clock.Wait(t.Context(), delay); err != nil {
		t.Fatal(err)
	}
}

// The member's phone, or their laptop, with nothing in its keychain, under the settings change leaves.
func (self *CloudAwsMemberWorldForTest) Device(t *testing.T, laptop bool, transport http.RoundTripper, change func(settings *CloudSettings)) *CloudAwsMemberDeviceForTest {
	t.Helper()
	selfId := self.store.phone
	if laptop {
		selfId = self.store.laptop
	}
	settings := DefaultCloudSettings()
	change(settings)
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{
		Self:      func() (Id, error) { return selfId, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return self.store.authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != self.store.vaultId {
				return nil
			}
			self.store.vault.writer = selfId
			return self.store.vault
		},
		Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	secrets := newGkmTestSecrets()
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Now: self.clock.Now, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	credentials := NewCloudCredentialStore(secrets)
	adapter, err := NewCloudAwsAdapter(&CloudAwsAdapterArgs{
		Keyring: keyring, Credentials: credentials, Client: &http.Client{Transport: transport}, Now: self.clock.Now, Wait: self.clock.Wait, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	network := newTestCloudNetwork()
	network.selfId = selfId
	wizard, err := newCloudWizard(&CloudWizardArgs{
		Adapters: map[string]CloudAdapter{CloudAws: adapter}, Stacks: stacks, Keyring: keyring, Credentials: credentials,
		Minter: self.minter, Now: self.clock.Now, Wait: self.clock.Wait, Settings: settings,
	}, network)
	if err != nil {
		t.Fatal(err)
	}
	return &CloudAwsMemberDeviceForTest{world: self, SidecarId: selfId, Wizard: wizard, Adapter: adapter, Keyring: keyring, Credentials: credentials}
}

// The stack's record as this device reads it from the member's vault.
func (self *CloudAwsMemberDeviceForTest) Record(t *testing.T, stackId Id) *CloudStackRecord {
	t.Helper()
	read, err := self.Wizard.args.Stacks.Read(t.Context(), stackId)
	if err != nil {
		t.Fatal(err)
	}
	return read.Record
}

// The names the device template's quick-create link sets, sorted.
func CloudAwsDeviceLinkParametersForTest() []string {
	return []string{cloudAwsParameterDeviceCa, cloudAwsParameterProfile, cloudAwsParameterStack}
}
