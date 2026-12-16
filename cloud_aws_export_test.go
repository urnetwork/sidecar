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
			Keyring: keyring, Credentials: credentials, Client: &http.Client{Transport: transport}, Now: now, Settings: settings,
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
