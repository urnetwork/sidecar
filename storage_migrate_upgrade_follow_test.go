//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// Another device of a store that moved up to the hosted one.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §11.13.1's switch row for another device of a store that moved up: it takes the hosted store once the holder is silent
// and the hosted store has the network's log, and for neither the silence alone nor a hosted copy a move down left.
func TestAnotherDeviceFollowsAStoreThatMovedUp(t *testing.T) {
	net := newStorageJoinTestNet(t, "moved up network", "store owner")
	started := net.log.Pin()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	other := newStorageJoinTestNet(t, "another log", "store owner")
	logOf := func(of *testConfigNet, tip *bridge.AuthPin) string {
		body, err := json.Marshal(&sidecarConfigProjectionReply{
			Genesis: of.signedGenesis, Tip: &sidecarConfigPinReply{N: tip.GetVersion(), Chain: tip.GetChain()},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const served = protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
	for name, test := range map[string]struct {
		answers   bool
		starting  bool
		logStatus int
		log       string
		config    protocol.EvsRefusalCode
		follows   bool
	}{
		"moved up":                         {logStatus: http.StatusOK, log: logOf(net, net.log.Pin()), config: served, follows: true},
		"moved up, no evs client yet":      {starting: true, logStatus: http.StatusOK, log: logOf(net, net.log.Pin()), config: served, follows: true},
		"the holder answers":               {answers: true, logStatus: http.StatusOK, log: logOf(net, net.log.Pin()), config: served},
		"a device's store keeps the log":   {logStatus: http.StatusConflict, log: `{"code":"local_store"}`, config: served},
		"another log":                      {logStatus: http.StatusOK, log: logOf(other, other.log.Pin()), config: served},
		"no log":                           {logStatus: http.StatusOK, log: `{"entries":[],"rows":[]}`, config: served},
		"renewed, the log's start alone":   {logStatus: http.StatusOK, log: logOf(net, started), config: served},
		"renewed, nothing new in the log":  {logStatus: http.StatusOK, log: logOf(net, net.log.Pin()), config: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED},
		"its config repo on its way there": {logStatus: http.StatusOK, log: logOf(net, net.log.Pin()), config: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
	} {
		func() {
			defer nameTestCase(t, name)()
			holder := newStorageCurrentRemoteTestHolder(t, http.NotFoundHandler())
			holder.genesis = storageJoinTestGenesis(net)
			device := newStorageCurrentRemoteTestDevice(t, holder, nil)
			if !test.starting {
				device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{
					NewEvsComponent(newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client),
				}}
			}
			asked := 0
			api, err := newSidecarApi(device.settings, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
				switch {
				case strings.HasSuffix(request.URL.Path, "/network/config/projection"):
					asked += 1
					return syntheticResponse(request, test.logStatus, test.log, nil), nil
				case strings.HasPrefix(request.URL.Path, "/evs/v1/repos/") && test.config == served:
					return syntheticResponse(request, http.StatusOK, "", nil), nil
				case strings.HasPrefix(request.URL.Path, "/evs/v1/repos/"):
					refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: test.config})
					return syntheticResponse(request, http.StatusConflict, string(refusal), nil), err
				}
				return syntheticResponse(request, http.StatusOK, `{"access_token":"synthetic-service-token","expires_in":900}`, nil), nil
			}}, testApiClock)
			if err != nil {
				t.Fatal(err)
			}
			api.SetByJwt(testByJwt)
			installTestDpopSigner(t, api)
			device.sidecarApi = api
			device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
			device.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1})
			device.authorities.authority = &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}
			device.setStorageLimits(&QuotaLimits{Tier: "pro"})
			if handle := device.CurrentStore(); handle.Err() != nil || handle.Ref().Mode != StorageModeNetwork {
				t.Fatalf("before the look the store in use is %+v, %v", handle.Ref(), handle.Err())
			}
			if test.answers {
				device.storageRemoteInUse().noteAnswered()
				testSocketAwait(t, holder.served, "the read of the holder's status")
			}
			settings, joinDevice := device.storageJoinSettings()
			wait := device.storageJoinPass(t.Context())
			_, inUse := device.StorageStoreRefs()
			if follows := inUse.Mode == StorageModeHosted; follows != test.follows {
				t.Fatalf("the store in use is %+v", inUse)
			}
			want := joinDevice.ListenersListInterval
			if !test.answers && !test.follows {
				want = settings.HolderRetryInterval
			}
			if wait != want || (asked == 0) != test.answers {
				t.Fatalf("it looks again in %v, not %v, and asked api %d times", wait, want, asked)
			}
			if !test.answers && !test.follows {
				// another wake puts the next look off no further
				if again := device.storageJoinPass(t.Context()); again != want {
					t.Fatalf("after another wake it looks again in %v, not %v", again, want)
				}
			}
			if test.answers {
				// the holder falling silent has it look at once
				join := device.storageJoin()
				select {
				case <-join.wake:
				default:
				}
				holder.goAway()
				device.storageRemoteInUse().noteFailed(ErrStorageHolderOffline)
				testSocketAwait(t, join.wake, "the look once the holder fell silent")
			}
		}()
	}
}
