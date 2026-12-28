//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's answers to POST /sidecar/let-in, each a refusal's code, "" for taken and "lost" for none, and what was posted.
type letInTestApi struct {
	stateLock sync.Mutex
	posts     []*sidecarLetInWire
	answers   []string
}

func (self *letInTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	wire := &sidecarLetInWire{}
	if err := json.Unmarshal(body, wire); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.posts = append(self.posts, wire)
	answer := ""
	if 0 < len(self.answers) {
		answer, self.answers = self.answers[0], self.answers[1:]
	}
	if answer == "lost" {
		return nil, errors.New("the answer was lost")
	}
	status, reply := http.StatusOK, map[string]any{}
	if answer != "" {
		status, reply = http.StatusConflict, map[string]any{"error": "Not taken.", "code": answer}
	}
	encoded, _ := json.Marshal(reply)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, nil
}

// What was posted since the last call.
func (self *letInTestApi) taken() []*sidecarLetInWire {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	posts := self.posts
	self.posts = nil
	return posts
}

// The revoke world's authority over a log of its own.
type letInTestAuthority struct {
	*revokeTestAuthority
	net *testConfigNet
}

func (self *letInTestAuthority) configVerifiedState() *ConfigState {
	return self.net.log.State()
}

// Each goes to api until api answers once, a refused one later again and later each time, and all of them once api's rows
// are a backup's. While api doesn't count the device, or is away, nothing after goes. A log that api holds tells it nothing.
func TestWhoIsLetInGoesToApiOnce(t *testing.T) {
	for _, community := range []bool{true, false} {
		world, _ := newRemoveTestWorld(t, community)
		sidecar := world.sidecar
		deltaApi := &letInTestApi{}
		api, err := newSidecarApi(sidecar.settings, deltaApi, sidecar.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		api.SetByJwt("a-synthetic-client-token-for-the-let-in-tests")
		sidecar.sidecarApi = api

		net := newTestConfigNet(t)
		own := testConfigDevice{sidecarId: world.selfId, memberId: net.ownerMemberId, key: testConfigDeviceKey("own")}
		net.admitDevice(net.owner, own, 0)
		first, second := net.device("first", net.ownerMemberId), net.device("second", net.ownerMemberId)
		net.admitDevice(own, first, 0)
		sidecar.setAuthority(&letInTestAuthority{revokeTestAuthority: world.authority, net: net})
		lets := func(posts []*sidecarLetInWire) []Id {
			sidecarIds := []Id{}
			for _, post := range posts {
				if post.Stands {
					// that the device stands goes first
					sidecarIds = append(sidecarIds, world.selfId)
					continue
				}
				admission, err := net.letInDevice(own).VerifyAdmission(post.Signed, post.Proposal, time.UnixMilli(net.timeMs))
				if err != nil {
					t.Fatal(err)
				}
				sidecarIds = append(sidecarIds, admission.SidecarId)
			}
			return sidecarIds
		}
		round := func(name string, now bool, answers []string, want []Id, wantWait time.Duration) {
			t.Helper()
			deltaApi.answers = answers
			wait, _ := sidecar.tellLetIns(t.Context(), now)
			if got := lets(deltaApi.taken()); !slices.Equal(got, want) || wait != wantWait {
				t.Errorf("%s: %v in %s, want %v in %s", name, got, wait, want, wantWait)
			}
		}
		if !community {
			round("a log that api holds", true, nil, []Id{}, 0)
			continue
		}
		self := world.selfId
		round("api is away", false, []string{"lost"}, []Id{self}, letInMinRetryInterval)
		round("at once", false, nil, []Id{}, letInMinRetryInterval)
		world.clock.advance(letInMinRetryInterval)
		round("while api doesn't count the device", false, []string{SidecarLetInCodeWait}, []Id{self}, 2*letInMinRetryInterval)
		round("ahead of a statement, while it doesn't", true, []string{SidecarLetInCodeWait}, []Id{self}, 4*letInMinRetryInterval)
		round("ahead of a statement", true, []string{"", "no_subject"}, []Id{self, first.sidecarId}, letInMinRetryInterval)
		net.admitDevice(own, second, 0)
		round("another one", false, nil, []Id{second.sidecarId}, letInMinRetryInterval)
		world.clock.advance(letInMinRetryInterval)
		round("a while later", false, nil, []Id{first.sidecarId}, 0)
		round("all taken", true, nil, []Id{}, 0)
		sidecar.letIns.restored(world.clock.Now().UnixMilli())
		round("after a restore", false, nil, []Id{self, first.sidecarId, second.sidecarId}, 0)
		sidecar.letIns.restored(world.clock.Now().UnixMilli())
		net.mustPost(own, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		round("the same restore again", false, nil, []Id{}, 0)
	}
}

// A removal that api refuses because it doesn't count this device yet stays, and goes again later and later until api takes
// it or says something else of it. The person is told meanwhile that the removed app is still signed in.
func TestARemovalGoesAgainUntilApiCountsItsDevice(t *testing.T) {
	world, removeApi := newRemoveTestWorld(t, true)
	removes := newRemoveAgainTestAuthority(t, world, 2).removes
	secrets := world.sidecar.currentCoreSecrets()
	for _, remove := range removes {
		if err := secrets.Put(remove.recordName(), remove.encode()); err != nil {
			t.Fatal(err)
		}
	}
	round := func(name string, read bool, answers []string, wantPosts int, wantLeft int) {
		t.Helper()
		before := len(removeApi.removesSoFar())
		removeApi.answers = answers
		var left int
		if read {
			left, _ = world.sidecar.postPendingRemoves(t.Context())
		} else {
			left, _ = world.sidecar.postRemoves(t.Context(), removes)
		}
		if posts := len(removeApi.removesSoFar()) - before; posts != wantPosts || left != wantLeft {
			t.Errorf("%s: %d went and %d stay, want %d and %d", name, posts, left, wantPosts, wantLeft)
		}
	}
	round("the person's act", false, []string{"not_let_in", "ok"}, 2, 1)
	if !removes[0].leavesSignedIn() || removes[1].leavesSignedIn() {
		t.Error("the person isn't told which app is still signed in")
	}
	round("at once", true, nil, 0, 1)
	world.clock.advance(letInMinRetryInterval)
	round("a while later", true, []string{"not_let_in"}, 1, 1)
	world.clock.advance(letInMinRetryInterval)
	round("too soon", true, nil, 0, 1)
	world.clock.advance(letInMinRetryInterval)
	round("once the device counts", true, []string{"ok"}, 1, 0)
	round("after it", true, nil, 0, 0)
}

// The removal of a device as compromised names at once what it parks, before the log carries it, and the same once it does.
// Any other names nothing, and so does one that a proposal carries, which the network has yet to agree to.
func TestARemovalNamesWhatItParks(t *testing.T) {
	world, _ := newRemoveTestWorld(t, true)
	net := newTestConfigNet(t)
	own := testConfigDevice{sidecarId: world.selfId, memberId: net.ownerMemberId, key: testConfigDeviceKey("own")}
	net.admitDevice(net.owner, own, 0)
	laptop, before, since := net.device("laptop", net.ownerMemberId), net.device("before", net.ownerMemberId), net.device("since", net.ownerMemberId)
	net.admitDevice(own, laptop, 0)
	net.admitDevice(laptop, before, 0)
	sinceN := net.n + 1
	net.admitDevice(laptop, since, 0)
	world.sidecar.setAuthority(&letInTestAuthority{revokeTestAuthority: world.authority, net: net})

	revoke := net.compromise(laptop, sinceN)
	signed := net.sign(own, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
	check := func(name string) {
		t.Helper()
		cascade := world.sidecar.cascadeWith(&sidecarPendingRemove{id: "a removal", signed: signed})
		if cascade == nil || !slices.Equal(cascade.Parks, []LetInParked{{SidecarId: since.sidecarId}}) || !slices.Equal(cascade.Stands, []Id{before.sidecarId}) {
			t.Errorf("%s: %+v", name, cascade)
		}
	}
	check("before the log carries it")
	net.mustPost(own, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
	check("once it does")
	for name, other := range map[string][]byte{
		"as lost": net.sign(own, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(since, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)),
		"proposed": net.sign(own, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
			Header: net.header(), StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE), Statement: testConfigMarshal(t, revoke),
		}),
	} {
		if cascade := world.sidecar.cascadeWith(&sidecarPendingRemove{id: "another", signed: other}); cascade != nil {
			t.Errorf("a removal %s: %+v", name, cascade)
		}
	}
}
