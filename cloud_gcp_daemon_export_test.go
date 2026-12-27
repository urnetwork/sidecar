//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The bridge the GCP adapter's first path in package sidecar_test reaches the engine's daemon world through
// (STORAGE-814 T66): it needs sidecartest's FakeGcp, and sidecartest imports this package, so it cannot be this
// package's own test. The world is daemon_cloud_test.go's, a real Sidecar hosted by a daemon whose cloud methods run the
// wizard, with the GCP adapter alone in place of the engine's test adapter. Nothing here is built outside tests.

package sidecar

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The engine's first-path world over the GCP adapter.
type CloudGcpDaemonWorldForTest struct {
	world *testCloudDaemonWorld
}

// The world's time as a Clock, which the adapter and the fake read: its timers fire at once for a timeout that is not
// positive and never otherwise, since the first path waits on none (a request's timeout, a sign-in's lapse).
type cloudGcpDaemonWorldClock struct {
	world *testCloudDaemonWorld
}

// The world's time.
func (self cloudGcpDaemonWorldClock) Now() time.Time {
	return self.world.clock.Now()
}

// Fires at once for a timeout that is not positive, else never.
func (self cloudGcpDaemonWorldClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	if timeout <= 0 {
		fired <- self.Now()
	}
	return fired
}

// Calls function at once for a timeout that is not positive, else never.
func (self cloudGcpDaemonWorldClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	if timeout <= 0 {
		function()
		return func() bool { return false }
	}
	return func() bool { return true }
}

// The world, its GCP adapter on gcp's settings, its calls going through transport and its STS exchange through mtls to
// endpointUrls, the adapter's sign-in handing the app's callback redirectUri.
func NewCloudGcpDaemonWorldForTest(t *testing.T, gcp *CloudGcpSettings, endpointUrls map[string]string, transport http.RoundTripper,
	mtls func(certificate *tls.Certificate) http.RoundTripper, redirectUri string) *CloudGcpDaemonWorldForTest {
	t.Helper()
	world := newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		settings := DefaultCloudSettings()
		settings.Clouds[CloudGcp].EndpointUrls = endpointUrls
		settings.Gcp = gcp
		adapter, err := NewCloudGcpAdapter(&CloudGcpAdapterArgs{
			Keyring: keyring, Credentials: credentials,
			SidecarId:     func() (Id, error) { return world.selfId, nil },
			Clock:         cloudGcpDaemonWorldClock{world: world},
			HttpClient:    &http.Client{Transport: transport},
			MtlsTransport: mtls,
			RedirectUri:   redirectUri,
			Settings:      settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]CloudAdapter{CloudGcp: adapter}
	})
	return &CloudGcpDaemonWorldForTest{world: world}
}

// One call of a control session, confirmed as asked: its reply decoded into reply, or the rpc's error.
func (self *CloudGcpDaemonWorldForTest) Call(t *testing.T, method string, params any, confirmed bool, reply any) error {
	t.Helper()
	if rpcErr := self.world.call(t, DaemonModeControl, method, params, confirmed, reply); rpcErr != nil {
		return rpcErr
	}
	return nil
}

// Waits for the creates the daemon runs by itself.
func (self *CloudGcpDaemonWorldForTest) WaitCreates() {
	self.world.daemon.cloudCreates.Wait()
}

// The world's time as a Clock.
func (self *CloudGcpDaemonWorldForTest) Clock() Clock {
	return cloudGcpDaemonWorldClock{world: self.world}
}

// The sidecar the VM enrolls as, and its safety number, which its boot line names.
func (self *CloudGcpDaemonWorldForTest) Vm() (Id, string) {
	return self.world.vmId, self.world.vmSafety
}

// How many invites the wizard minted.
func (self *CloudGcpDaemonWorldForTest) MintCount() int {
	return self.world.minter.count()
}

// The person approved the VM's admission card, and the network's log carries the admission.
func (self *CloudGcpDaemonWorldForTest) Admit() {
	self.world.admit(self.world.vmId, self.world.memberId, self.world.n+1)
}

// How many IndexerSet statements the device posted.
func (self *CloudGcpDaemonWorldForTest) PostedIndexerSets(t *testing.T) int {
	t.Helper()
	count := 0
	for _, posted := range self.world.posted(t) {
		if bridge.SignedType(posted.GetType()) == bridge.SignedType_SIGNED_INDEXER_SET {
			count += 1
		}
	}
	return count
}

// Hands the stack's record to another device of the member, which wrote it and was removed since, with change made to it.
// This device keeps no credential for the stack. Answers the removed device.
func (self *CloudGcpDaemonWorldForTest) RemoveRecordWriter(t *testing.T, stackId Id, change func(record *CloudStackRecord)) Id {
	t.Helper()
	world := self.world
	read, err := world.wizard.args.Stacks.Read(t.Context(), stackId)
	if err != nil || read.Record == nil {
		t.Fatalf("the stack's record: %+v, %v", read, err)
	}
	change(read.Record)
	data, err := marshalCloudStackRecord(read.Record, DefaultCloudSettings())
	if err != nil {
		t.Fatal(err)
	}
	removed := testConfigId("a removed phone")
	world.authority.members[removed] = world.memberId
	delete(world.vault.paths, CloudStackPath(stackId))
	world.vault.put(CloudStackPath(stackId), removed, data)
	if err := NewCloudCredentialStore(world.sidecar.currentCoreSecrets()).Delete(stackId); err != nil {
		t.Fatal(err)
	}
	// whether a claimed server holds the network's store is asked of the verified state, which designates none here
	t.Cleanup(world.sidecar.InstallAuthority(&testCloudStateAuthority{revokeTestAuthority: world.revokeTestWorld.authority, state: newTestConfigNet(t).log.State()}))
	return removed
}

// The world's authority with a verified state of its own.
type testCloudStateAuthority struct {
	*revokeTestAuthority
	state *ConfigState
}

func (self *testCloudStateAuthority) configVerifiedState() *ConfigState {
	return self.state
}
