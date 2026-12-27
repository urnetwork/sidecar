//go:build !ios_extension && !sidecar_http

// Which share a device may renew with nobody at it, and until when (bridge_share_renew.go; decisions 1434, 1438), on
// bridge_share_invite_test.go's world.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A renewal goes on with what was said yes to on both sides, and ends with it: a share is renewed while the other
// network lets this one in and no longer than that, and not one that waits, is paused, ended, was changed at the server,
// was taken by another device, or whose person is no admin at that moment.
func TestAShareIsRenewedOnlyWhileItStandsAsItWasAccepted(t *testing.T) {
	ctx := context.Background()
	type world struct {
		*testBridgeShareWorld
		shareId Id
		endsMs  int64
	}
	accepted := func() *world {
		self := &world{testBridgeShareWorld: newTestBridgeShareWorld(t, true)}
		code, _, shareId := self.invited(testBridgeShareTargets(32, 28))
		if _, err := testBridgeShareAccept(ctx, self.filer, self.confirmed(), code); err != nil {
			t.Fatal(err)
		}
		self.shareId, self.endsMs = shareId, self.clock.Now().Add(100*time.Hour).UnixMilli()
		host, err := IdFromBytes(testBridgeShareTargets(32, 28).GetTargets()[0].GetHostSidecarId())
		if err != nil {
			t.Fatal(err)
		}
		self.server.granted[shareId] = map[Id]int64{host: self.endsMs}
		return self
	}
	self := accepted()
	if endsMs, err := self.filer.shareRenewable(ctx, self.shareId); err != nil || endsMs != self.endsMs {
		t.Fatalf("a share that stands: until %d, want %d: %v", endsMs, self.endsMs, err)
	}
	for name, change := range map[string]func(self *world){
		"not turned on yet":                   func(self *world) { delete(self.server.granted, self.shareId) },
		"past the time the other admin chose": func(self *world) { self.clock.advance(101 * time.Hour) },
		"turned on for a host it does not name": func(self *world) {
			self.server.granted[self.shareId] = map[Id]int64{testConfigId("a host of another share"): self.endsMs}
		},
		"paused by a plan":              func(self *world) { self.server.paused[self.shareId] = BridgeSharePauseOwnPlan },
		"paused by the other network":   func(self *world) { self.server.paused[self.shareId] = BridgeSharePauseOtherNetwork },
		"ended by the other network":    func(self *world) { delete(self.server.rows, self.shareId) },
		"other targets at the server":   func(self *world) { self.server.rows[self.shareId].TargetTable = []byte("another table") },
		"other addresses at the server": func(self *world) { self.server.rows[self.shareId].AliasTable = []byte("another table") },
		"another table version":         func(self *world) { self.server.rows[self.shareId].TargetTableVersion = 2 },
		"another network's row":         func(self *world) { self.server.rows[self.shareId].SharingNetworkId = testConfigId("a third network") },
		"refused after all": func(self *world) {
			self.server.rows[self.shareId].AcceptStatus = BridgeShareAcceptStatusRefusedNoSpace
		},
		"the server out of reach": func(self *world) { self.server.unreachable = true },
		"its addresses released": func(self *world) {
			if _, err := self.filer.ReleaseShare(ctx, self.confirmed(), self.shareId); err != nil {
				t.Fatal(err)
			}
		},
		"its person no admin": func(self *world) {
			other, otherDevice := self.net.consentedMember("another owner")
			self.administered(self.net.owner, []Id{self.net.ownerMemberId, other})
			self.administered(otherDevice, []Id{other})
		},
		"taken by another device": func(self *world) {
			if err := self.filer.removeRecord(bridgeShareTakenRecordName(self.shareId)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		self := accepted()
		change(self)
		if endsMs, err := self.filer.shareRenewable(ctx, self.shareId); err == nil || endsMs != 0 {
			t.Errorf("%s: renewed until %d", name, endsMs)
		}
	}
	// ended here: nothing is left to renew
	ended := accepted()
	if _, err := ended.filer.EndShare(ctx, ended.confirmed(), ended.shareId); err != nil {
		t.Fatal(err)
	}
	if _, err := ended.filer.shareRenewable(ctx, ended.shareId); !errors.Is(err, ErrBridgeShareNotRenewable) {
		t.Errorf("a share that was ended here: %v", err)
	}
}

// The holder's whole pass: a due share is certified again up to the end the other admin chose, however long a cert may
// run, and once its cert runs that far no pass makes another. Whatever a cert says, the other network's own grant is the
// end: past it nobody is let in there.
func TestARenewalNeverLengthensAShare(t *testing.T) {
	ctx := context.Background()
	sharing := newTestBridgeShareWorld(t, true)
	sharing.withSharesRule()
	invite, _ := sharing.turnedOn(24 * time.Hour)
	if !sharing.letsIn() {
		t.Fatal("the share is not on")
	}
	endMs := sharing.clock.Now().Add(24 * time.Hour).UnixMilli()

	holder := newTestBridgeShareHolder(t)
	holder.endsMs = holder.world.clock.Now().Add(30 * time.Hour).UnixMilli()
	holder.world.clock.advance(28 * time.Hour)
	cert := &bridge.ShareCert{}
	file, err := holder.keys.keyring.CertifyUntil(ctx, holder.shareId, 7, holder.endsMs)
	if err != nil {
		t.Fatal(err)
	}
	if err := testBridgeShareCertOf(file, cert); err != nil || cert.GetNotAfterMs() != holder.endsMs {
		t.Fatalf("a cert for the share's last two hours ends at %d, want %d: %v", cert.GetNotAfterMs(), holder.endsMs, err)
	}

	// the other network lets nobody in past its own grant, with a cert that says a week
	sharing.clock.advance(24*time.Hour + time.Minute)
	if sharing.clock.Now().UnixMilli() <= endMs || sharing.letsIn() {
		t.Fatal("the share goes on past the end its admin chose")
	}
	if share := sharing.listed(sharing.filer, invite.ShareId); share == nil || share.State != BridgeShareStateEnded || share.Reason != BridgeShareReasonTime {
		t.Fatalf("the share past its end: %+v", share)
	}
}

func testBridgeShareCertOf(file *bridge.BridgeShareSigner, cert *bridge.ShareCert) error {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(file.GetShareCert(), signed); err != nil {
		return err
	}
	if !bytes.Equal(signed.GetSignerId(), file.GetShareId()) {
		return errors.New("a cert of another share")
	}
	return proto.Unmarshal(signed.GetBody(), cert)
}
