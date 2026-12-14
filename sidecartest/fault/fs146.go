//go:build !sidecar_http && !ios_extension

// FS-146 at T2 (§17, §8; owner decision 816's answer 15, owner decision 197; STORAGE-814 T62; D-SDK-35): a phone
// forwarding its peers' flows on Community while its app does not run, on BridgeNet's app host, whose Forwarder reads
// through a Community feed over its store as an app's VPN component does (sidecartest/bridge_net_community.go), the
// app's sidecar role standing in at each run (RunCommunityRole).
//
//	Fs146Community   api marks the network's log local_store once the phone's component has compiled its base. Two
//	                 devices' forwarding Delegations in the store open nothing until the app's next run hands them,
//	                 whose compile admits both; a narrowing that denies a forwarded flow, the subject's DelegationRevoke
//	                 in the store, leaves the flow forwarded through the component's own follows and an hour of its
//	                 clock, until the app's next run, whose deltas end it; and a revocation of the peer's device, its
//	                 Signed SidecarRevoke at api's remove-client, removes the peer's client at api at once and its token
//	                 authenticates nowhere, with no run, the component's posture where it was, until the next run
//	                 brings the revocation to it too
//	Fs146Pro         the twin: api serves the log, so the same narrowing ends the forwarded flow with the app stopped,
//	                 no run and no compile, within §8.9's targets; a page a role hands is refused whole, and the store
//	                 keeps no record of the feed's
//
// What T2 leaves to T3 (server/controller's sidecart3): connect closing a client api removed, within 90 s, is server's
// exchange's; here api removes it, and the flow is the next run's to end. The base's head is the component's from before
// the mark, since T2's heads are no evs's (bridge_net_community.go).

package fault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs146 = Register("FS-146", "", []Tier{TierT2}, Twin(Fs146Pro, Fs146Community))

// The first step of both twins: fsAppSetup's, its app host's Forwarder reading through a Community feed.
func fs146Setup(world *fsBridgeWorld) *Step {
	return fsAppSetup(world, func(settings *sidecartest.BridgeNetAppHostSettings) {
		settings.Community = true
	}, "subject", "peer")
}

// The posture's pin at the app host: where the last state or delta the component applied stands.
func fs146PosturePin(world *fsBridgeWorld) uint64 {
	return world.host.Bridge.Decision().Pin.GetVersion()
}

// Hints the host until its Forwarder has followed past count, failing past WaitTimeout: the component's own follows,
// as F's long-poll and its timer bring them, with no run of the app's.
func fs146WaitFollowed(world *fsBridgeWorld, count uint64) error {
	deadline := time.Now().Add(world.world.Settings().WaitTimeout)
	for world.host.Forwarder().Status().FollowCount <= count {
		if time.Now().After(deadline) {
			return fmt.Errorf("the Forwarder did not follow past %d: %+v", count, world.host.Forwarder().Status())
		}
		world.host.Hint()
		<-time.After(world.world.Settings().PollInterval)
	}
	return nil
}

// The app's run, which must hand at least least entries and meet no refusal.
func fs146Run(world *fsBridgeWorld, least int) error {
	handed, err := world.host.RunCommunityRole()
	if err != nil {
		return fmt.Errorf("the app's run: %w", err)
	}
	if handed < least {
		return fmt.Errorf("the app's run handed %d entries, not %d", handed, least)
	}
	return nil
}

// A request to T2's api with token, and its status and JSON answer.
func fs146Post(ctx context.Context, api *sidecartest.FakeApi, token string, path string, body any) (int, map[string]any, error) {
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://api.example"+path, bytes.NewReader(bodyBytes))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	api.ServeHTTP(recorder, request)
	answer := map[string]any{}
	_ = json.Unmarshal(recorder.Body.Bytes(), &answer)
	return recorder.Code, answer, nil
}

// See the file header.
func Fs146Community(net *Net) *Schedule {
	world := newFsBridgeWorld()
	var subject, peer *sidecartest.BridgeNetForwarding
	var subjectConn, peerConn fsAppConn
	return fsBridgeSchedule("FS-146", "", world,
		fs146Setup(world),
		fsBridgeDo("store", world, func() error {
			// api marks the log local_store; the app's next run finds the component on Community, holding the log through
			// the store's tip, so it hands nothing
			pin := fs146PosturePin(world)
			world.world.SetLocalStore(true)
			if err := fs146Run(world, 0); err != nil {
				return err
			}
			if !world.host.Community().Community() {
				return errors.New("the component did not hear api's local_store marker")
			}
			if now := fs146PosturePin(world); now != pin {
				return fmt.Errorf("the mark moved the posture from %d to %d", pin, now)
			}
			return nil
		}),
		fsBridgeDo("subject", world, func() error {
			subject = world.world.FileForwarding(world.subjects["subject"], "fs146 subject")
			peer = world.world.FileForwarding(world.subjects["peer"], "fs146 peer")
			// in the store alone, which no run has handed: the component admits neither
			early := fsForwardingWindow(world, "fs146 early", world.subjects["subject"], subject, nil, nil)
			defer early.Close()
			if err := fsAppRefused(world, early); err != nil {
				return fmt.Errorf("a forwarding Delegation no run handed: %w", err)
			}
			// the app's run hands both, and the compile it brings admits both
			if err := fs146Run(world, 2); err != nil {
				return err
			}
			world.host.WaitAdopted(peer.At)
			for _, forwarding := range []*sidecartest.BridgeNetForwarding{subject, peer} {
				if err := fsForwardingCompiled(world, forwarding); err != nil {
					return err
				}
			}
			var err error
			if subjectConn, err = fsAppConnect(world, fsForwardingWindow(world, "fs146 subject", world.subjects["subject"], subject, nil, nil), "subject forwarded;"); err != nil {
				return err
			}
			peerConn, err = fsAppConnect(world, fsForwardingWindow(world, "fs146 peer", world.subjects["peer"], peer, nil, nil), "peer forwarded;")
			return err
		}),
		fsBridgeDo("subject", world, func() error {
			defer subjectConn.Close()
			// a narrowing that denies the forwarded flow, in the store: the component follows on its own and its clock
			// moves an hour, and the flow is forwarded still
			pin := fs146PosturePin(world)
			revokedAt := world.world.RevokeForwarding(world.subjects["subject"], subject)
			if err := fs146WaitFollowed(world, world.host.Forwarder().Status().FollowCount); err != nil {
				return err
			}
			follows := world.host.Forwarder().Status().FollowCount
			fsAppAdvanceTo(world, world.world.Net().Clock().Now().Add(time.Hour))
			if err := fs146WaitFollowed(world, follows); err != nil {
				return err
			}
			if err := fsAppCarries(world, subjectConn, "subject forwarded;", "between runs;"); err != nil {
				return fmt.Errorf("the narrowing ended the flow with no run: %w", err)
			}
			if now := fs146PosturePin(world); now != pin || !fsAppStateLists(world, subject) {
				return fmt.Errorf("the narrowing reached the component with no run: the posture at %d, from %d", now, pin)
			}
			// the app's next run hands it, and its deltas end the flow
			if err := fs146Run(world, 1); err != nil {
				return err
			}
			world.host.WaitApplied(revokedAt)
			if err := fsAppClosed(world, "subject forwarded;"); err != nil {
				return err
			}
			late := fsForwardingWindow(world, "fs146 subject late", world.subjects["subject"], subject, nil, nil)
			defer late.Close()
			return fsAppRefused(world, late)
		}),
		&Step{Actor: "owner", Action: func(ctx context.Context, _ *Net) error {
			return fsTeamCatch(func() error {
				defer peerConn.Close()
				api := world.world.FakeApi()
				if api == nil {
					return errors.New("FS-146's removal runs on T2's fake api")
				}
				admission := world.world.Admission()
				networkId := world.world.NetworkId()
				owner := admission.Owner()
				peerDevice := world.subjects["peer"]
				_, ownerToken := api.AddSidecarClient(networkId, owner.SidecarId, ed25519.PublicKey(owner.PublicKey()))
				peerClientId, peerToken := api.AddSidecarClient(networkId, peerDevice.SidecarId(), ed25519.PublicKey(peerDevice.Device.PublicKey()))

				// the owner's device revokes the peer's: the Signed SidecarRevoke lands in the store and goes to api's
				// remove-client, which removes the peer's client at once
				pin := fs146PosturePin(world)
				signed := admission.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
					admission.Revocation(peerDevice.Device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0))
				admission.MustLand(signed)
				revokedAt := admission.Tip().GetVersion()
				status, answer, err := fs146Post(ctx, api, ownerToken, "/network/remove-client", map[string]any{"signed": signed})
				if err != nil {
					return err
				}
				if status != http.StatusOK || answer["error"] != nil || !api.ClientRemoved(peerClientId) {
					return fmt.Errorf("the revocation did not remove the peer's client at api: %d %v", status, answer)
				}
				if status, _, err := fs146Post(ctx, api, peerToken, "/network/remove-client", map[string]any{"client_id": peerClientId}); err != nil || status != http.StatusUnauthorized {
					return fmt.Errorf("the peer's token still authenticates: %d %v", status, err)
				}
				// with no run: the component's posture is where it was
				if now := fs146PosturePin(world); now != pin || revokedAt <= now {
					return fmt.Errorf("the revocation reached the component with no run: the posture at %d, from %d", now, pin)
				}
				// the app's next run brings the revocation to the component too
				if err := fs146Run(world, 1); err != nil {
					return err
				}
				world.host.WaitApplied(revokedAt)
				return fsAppClosed(world, "peer forwarded;")
			})
		}},
	)
}

// See the file header.
func Fs146Pro(net *Net) *Schedule {
	world := newFsBridgeWorld()
	var subject *sidecartest.BridgeNetForwarding
	var conn fsAppConn
	return fsBridgeSchedule("FS-146", "the Pro twin's narrowing ending the forwarded flow with the app stopped, and a role's page refused", world,
		fs146Setup(world),
		fsBridgeDo("subject", world, func() error {
			var err error
			if subject, err = fsAppForward(world, "subject", "fs146 pro"); err != nil {
				return err
			}
			conn, err = fsAppConnect(world, fsForwardingWindow(world, "fs146 pro", world.subjects["subject"], subject, nil, nil), "pro forwarded;")
			return err
		}),
		fsBridgeDo("role", world, func() error {
			// api serves the log: the role's run hands nothing, and a page handed anyway is refused whole
			if err := fs146Run(world, 0); err != nil {
				return err
			}
			if world.host.Community().Community() {
				return errors.New("a component api serves took the feed on")
			}
			tip := world.world.Admission().Tip().GetVersion()
			page := &sidecar.ForwarderCommunityPage{Entries: [][]byte{world.world.Admission().Entry(tip)}}
			if _, err := world.host.HandCommunity(page); !errors.Is(err, sidecar.ErrForwarderCommunityRefused) {
				return fmt.Errorf("a component api serves took a role's page: %v", err)
			}
			names, err := world.host.CommunityRecordNames()
			if err != nil {
				return err
			}
			if len(names) != 0 {
				return fmt.Errorf("a component api serves keeps %v", names)
			}
			return nil
		}),
		fsBridgeDo("subject", world, func() error {
			defer conn.Close()
			// the same narrowing, the app stopped: api serves it, and the flow ends with no run and no compile
			compiles := world.host.Forwarder().Status().CompileCount
			revokedAt := world.world.RevokeForwarding(world.subjects["subject"], subject)
			world.host.WaitApplied(revokedAt)
			if err := fsAppClosed(world, "pro forwarded;"); err != nil {
				return err
			}
			if status := world.host.Forwarder().Status(); status.CompileCount != compiles {
				return fmt.Errorf("the narrowing waited for %d compiles", status.CompileCount-compiles)
			}
			late := fsForwardingWindow(world, "fs146 pro late", world.subjects["subject"], subject, nil, nil)
			defer late.Close()
			return fsAppRefused(world, late)
		}),
	)
}
