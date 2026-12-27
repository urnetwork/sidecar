//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// An incarnation's egress followed (enclave_egress_follow.go) on a fake tun and firewall: the row in force in §11.8's
// order, none and direct from the sponsor's file, direct never past a requirement, and none or the row's own mode where a
// part can't be read.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testEnclaveEgressSource struct {
	stateLock sync.Mutex
	specs     []*BridgeLedgerEgress
	specsErr  error
	file      *EnclaveSettingsFile
	fileErr   error
}

func (self *testEnclaveEgressSource) set(change func(*testEnclaveEgressSource)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change(self)
}

func TestEnclaveEgressIsFollowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const auto, exits, none = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
		enclaveId, incarnationId, exitId := NewId(), NewId(), NewId()
		plan, _, _, firewall, _ := newTestEnclaveEgressPlan(t)
		source := &testEnclaveEgressSource{fileErr: errors.New("not reached yet")}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done, err := FollowEnclaveEgress(ctx, &EnclaveEgressFollowArgs{
			EnclaveId: enclaveId, IncarnationId: incarnationId, Plan: plan,
			Specs: func(context.Context) ([]*BridgeLedgerEgress, error) {
				source.stateLock.Lock()
				defer source.stateLock.Unlock()
				return slices.Clone(source.specs), source.specsErr
			},
			File: func(context.Context) (*EnclaveSettingsFile, error) {
				source.stateLock.Lock()
				defer source.stateLock.Unlock()
				return source.file, source.fileErr
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		inForce := func(what string, want EnclaveEgressMode) {
			t.Helper()
			applied, ok := plan.Applied()
			if installed, err := firewall.Installed(); !ok || applied.Mode != want || err != nil || installed.Mode != want {
				t.Fatalf("%s: %+v %v, want %s", what, applied, ok, want)
			}
		}
		// before the first answer, so that nothing starts under another mode
		inForce("the settings never read", EnclaveEgressNone)
		direct := &EnclaveSettingsFile{Egress: string(EnclaveEgressDirect), EgressOffEffectKey: strings.Repeat("ab", 32)}
		// a turn, and the file's own where direct isn't in force
		settings := DefaultEnclaveEgressSettings()
		turn := settings.FollowInterval + time.Second
		fileTurn := settings.FileInterval + turn
		for _, step := range []struct {
			what   string
			change func(*testEnclaveEgressSource)
			want   EnclaveEgressMode
			wait   time.Duration
		}{
			{"no row and auto in the file", func(s *testEnclaveEgressSource) {
				s.file, s.fileErr = &EnclaveSettingsFile{Egress: string(EnclaveEgressAuto)}, nil
			}, EnclaveEgressAuto, turn},
			{"its own tag's row", func(s *testEnclaveEgressSource) {
				s.specs = []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: none}}
			}, EnclaveEgressNone, turn},
			{"the network's row before it", func(s *testEnclaveEgressSource) {
				s.specs = append(s.specs, &BridgeLedgerEgress{Subject: EnclaveTagAtom(), Mode: exits, ExitSidecarIds: []Id{exitId}})
			}, EnclaveEgressExits, turn},
			{"the incarnation's row before both", func(s *testEnclaveEgressSource) {
				s.specs = append(s.specs, &BridgeLedgerEgress{Subject: incarnationId, Mode: auto})
			}, EnclaveEgressAuto, turn},
			{"direct, as approved", func(s *testEnclaveEgressSource) { s.file = direct }, EnclaveEgressDirect, fileTurn},
			{"the settings unread for a moment", func(s *testEnclaveEgressSource) { s.fileErr = errors.New("offline") }, EnclaveEgressDirect, turn},
			{"the settings unread for long", func(s *testEnclaveEgressSource) {}, EnclaveEgressAuto, settings.FileHold},
			{"read again", func(s *testEnclaveEgressSource) { s.fileErr = nil }, EnclaveEgressDirect, turn},
			{"direct with no approval's key", func(s *testEnclaveEgressSource) {
				s.file = &EnclaveSettingsFile{Egress: string(EnclaveEgressDirect)}
			}, EnclaveEgressAuto, turn},
			{"a requirement on a row that isn't the first", func(s *testEnclaveEgressSource) {
				s.file = direct
				s.specs[1].RequireDefaultEgress = true
			}, EnclaveEgressAuto, fileTurn},
			{"none in the file before every row", func(s *testEnclaveEgressSource) {
				s.file = &EnclaveSettingsFile{Egress: string(EnclaveEgressNone)}
			}, EnclaveEgressNone, fileTurn},
			{"auto again", func(s *testEnclaveEgressSource) {
				s.file = &EnclaveSettingsFile{Egress: string(EnclaveEgressAuto)}
			}, EnclaveEgressAuto, fileTurn},
			{"the config unread", func(s *testEnclaveEgressSource) { s.specsErr = errors.New("behind") }, EnclaveEgressNone, turn},
			{"read again", func(s *testEnclaveEgressSource) { s.specsErr = nil }, EnclaveEgressAuto, turn},
		} {
			source.set(step.change)
			time.Sleep(step.wait)
			synctest.Wait()
			inForce(step.what, step.want)
		}
		cancel()
		<-done
	})
}
