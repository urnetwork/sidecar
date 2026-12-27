//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a start ends of the grants with no end that an earlier run left (tls_names_left.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func tlsNamesTestLeft(grantId []byte, names ...string) *tlsNameLeft {
	return &tlsNameLeft{grantId: grantId, names: names}
}

// The three ways to leave one: ur was cut off before the name was open, between a change of who may open it and its row,
// and with a file that no longer reads. Each is ended after the start.
func TestTlsNamesEndWhatAnEarlierStartLeft(t *testing.T) {
	successor := bytes.Repeat([]byte{7}, 32)
	t.Run("before it was open", func(t *testing.T) {
		world := newTlsNamesTestWorld(t)
		world.gate.approve()
		world.gate.onCertificate = func() error { return errors.New("no order") }
		if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "demo", Target: world.target(), Expires: AclMaxExpiryNone, stays: true}); err == nil {
			t.Fatal("a name opened with no certificate")
		}
		world.backend.endlessGrants = []*tlsNameLeft{tlsNamesTestLeft(world.gate.grantId, "tls/443/demo")}
		world.restart(t)
		world.names.endLeftOver(t.Context())
		if revoked := world.revoked(); len(revoked) != 1 || !bytes.Equal(revoked[0], world.gate.grantId) || world.served() != 0 {
			t.Fatalf("revoked %x, %d served", revoked, world.served())
		}
	})
	t.Run("after a change", func(t *testing.T) {
		world := newTlsNamesTestWorld(t)
		world.openForGood(t, TlsPublishAudienceMembers)
		world.restart(t, func() {
			// the log has the new grant, which ended the one that the row names
			world.gate.revoked = append(world.gate.revoked, world.gate.grantId)
			world.backend.endlessGrants = []*tlsNameLeft{tlsNamesTestLeft(world.gate.grantId, "tls/443/demo"), tlsNamesTestLeft(successor, "tls/443/demo")}
		})
		if ended := world.until(t, TlsNameEnded); ended.Ended != TlsNameEndStopped {
			t.Fatalf("%+v", ended)
		}
		world.names.endLeftOver(t.Context())
		if revoked := world.revoked(); len(revoked) != 2 || !bytes.Equal(revoked[1], successor) {
			t.Fatalf("revoked %x", revoked)
		}
	})
	t.Run("a file that doesn't read", func(t *testing.T) {
		world := newTlsNamesTestWorld(t)
		world.openForGood(t, TlsPublishAudienceMembers)
		world.restart(t, func() {
			world.backend.endlessGrants = []*tlsNameLeft{tlsNamesTestLeft(world.gate.grantId, "tls/443/demo")}
			writer, err := world.store.Create(tlsNamesFile)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if _, err := writer.Write([]byte("{")); err != nil {
				t.Fatal(err)
			}
			if err := writer.Commit(); err != nil {
				t.Fatal(err)
			}
		})
		world.names.endLeftOver(t.Context())
		if revoked := world.revoked(); len(revoked) != 1 || !bytes.Equal(revoked[0], world.gate.grantId) || len(world.names.list().Names) != 0 {
			t.Fatalf("revoked %x, %+v", revoked, world.names.list().Names)
		}
	})
}

// The grant of a name that is open, waits or still owes its end stays with its row, and so does the grant of what was
// published since the start, also one whose certificate failed.
func TestTlsNamesKeepTheGrantsThatHaveAName(t *testing.T) {
	for _, waits := range []bool{false, true} {
		world := newTlsNamesTestWorld(t)
		world.openForGood(t, TlsPublishAudienceMembers)
		world.restart(t, func() {
			world.backend.endlessGrants = []*tlsNameLeft{tlsNamesTestLeft(world.gate.grantId, "tls/443/demo")}
			world.backend.elsewhere = waits
		})
		world.names.endLeftOver(t.Context())
		if len(world.revoked()) != 0 {
			t.Fatalf("waits %v: revoked %x", waits, world.revoked())
		}
	}

	world := newTlsNamesTestWorld(t)
	world.gate.approve()
	world.gate.onCertificate = func() error {
		world.backend.stateLock.Lock()
		defer world.backend.stateLock.Unlock()
		world.backend.endlessGrants = []*tlsNameLeft{tlsNamesTestLeft(world.gate.grantId, "tls/443/demo")}
		return errors.New("no order")
	}
	if _, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: "demo", Target: world.target(), Expires: AclMaxExpiryNone, stays: true}); err == nil {
		t.Fatal("a name opened with no certificate")
	}
	world.names.endLeftOver(t.Context())
	if len(world.revoked()) != 0 {
		t.Fatalf("one of this run: revoked %x", world.revoked())
	}
}

// Nothing is published before the left grants are known, and a name that one of them covers not before that one is gone.
// Any other name is. The end is tried again until it went through.
func TestTlsNamesPublishNothingUnderWhatWasLeft(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	world.gate.approve()
	left := bytes.Repeat([]byte{7}, 32)
	publish := func(host string) error {
		_, err := world.publisher.publish(t.Context(), &TlsPublishSettings{Host: host, Target: world.target(), stays: true})
		return err
	}
	world.backend.endlessGrants, world.backend.endlessErr = []*tlsNameLeft{tlsNamesTestLeft(left, "tls/443/blog")}, ErrTlsPublishUnavailable
	if err := publish("demo"); !errors.Is(err, ErrTlsPublishUnavailable) || len(world.gate.authorized) != 0 || world.publisher.holds("tls/443/demo") {
		t.Fatalf("before the log was read: %v, %d asked", err, len(world.gate.authorized))
	}
	world.backend.endlessErr, world.gate.revokeErr = nil, errors.New("no network")
	if err := publish("blog"); !errors.Is(err, ErrTlsPublishUnavailable) || len(world.gate.authorized) != 0 {
		t.Fatalf("under a left grant: %v, %d asked", err, len(world.gate.authorized))
	}
	if err := publish("demo"); err != nil {
		t.Fatalf("another name: %v", err)
	}
	asked := len(world.gate.authorized)

	over := make(chan struct{})
	go func() {
		defer close(over)
		world.names.endLeftOver(t.Context())
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := world.clock.AwaitTimerAt(ctx, world.clock.Now().Add(tlsNamesBackWait)); err != nil {
		t.Fatalf("a left grant isn't tried again: %v", err)
	}
	func() {
		world.gate.stateLock.Lock()
		defer world.gate.stateLock.Unlock()
		world.gate.revokeErr = nil
	}()
	world.clock.Advance(tlsNamesBackWait)
	select {
	case <-over:
	case <-ctx.Done():
		t.Fatal("the left grant was not ended")
	}
	if revoked := world.revoked(); len(revoked) != 1 || !bytes.Equal(revoked[0], left) {
		t.Fatalf("revoked %x", revoked)
	}
	if err := publish("blog"); err != nil || len(world.gate.authorized) != asked+1 {
		t.Fatalf("once it is gone: %v, %d asked", err, len(world.gate.authorized)-asked)
	}
}

// The names' backend over the real gate's log and engine.
type tlsNamesLeftGateBackend struct {
	*tlsNamesTestBackend
	world *testListenGateWorld
}

func (self *tlsNamesLeftGateBackend) endless(ctx context.Context) ([]*tlsNameLeft, error) {
	state, err := self.world.net.log.State().Acl()
	if err != nil {
		return nil, err
	}
	if err := self.world.engine.Install(state, nil); err != nil {
		return nil, err
	}
	return tlsNameEndlessAt(state, self.world.hostId, self.world.clock.Now()), nil
}

// At the real gate: a name with no end was cut off before it opened. After the start the same name on another port asks a
// person again, as the grant that would have covered it is ended first.
func TestTlsNamesLeftGrantCoversNoOtherPort(t *testing.T) {
	world, publisher, backend, _, target := newTlsPublishGateTest(t)
	ruleId := world.publishRequests("blog")
	world.net.withAclRows(func(rows *protocol.AclRows) {
		for _, request := range rows.Requests {
			if bytes.Equal(request.RuleId, ruleId) {
				request.MaxExpirySeconds = int64(AclMaxExpiryNone / time.Second)
			}
		}
	})
	world.install()
	backend.certificateErr = errors.New("no order")
	settings := &TlsPublishSettings{Host: "blog", Target: target, Expires: AclMaxExpiryNone, stays: true}
	_, err := publisher.publish(t.Context(), settings)
	first := world.pendingRequest(err)
	settings.Decision = world.decision(first)
	if _, err := publisher.publish(t.Context(), settings); !errors.Is(err, backend.certificateErr) {
		t.Fatalf("the publish that was cut off: %v", err)
	}
	names := &tlsNamesLeftGateBackend{tlsNamesTestBackend: &tlsNamesTestBackend{gate: newTlsPublishTestBackend(t), reads: NewCallbackList[func()]()}, world: world}
	grantId := AclGrantId(first.ApprovalId(), first.Action.PayloadSha256())
	if left, err := names.endless(t.Context()); err != nil || len(left) != 1 || !bytes.Equal(left[0].grantId, grantId[:]) || !slices.Equal(left[0].names, []string{"tls/443/blog"}) {
		t.Fatalf("%+v, %v", left, err)
	}

	publisher.close()
	backend.certificateErr = nil
	publisher = newTlsPublisher(backend, nil)
	kept := openTlsNames(t.Context(), publisher, names, testListenersLabelsStore(t), nil, nil)
	t.Cleanup(kept.close)
	world.advance(time.Minute)
	other := newTlsProbeTestTarget(t, "<html><head><title>Another</title></head></html>")
	_, err = publisher.publish(t.Context(), &TlsPublishSettings{Host: "blog", Target: other, Expires: AclMaxExpiryNone, stays: true})
	if again := world.pendingRequest(err); again.ApprovalId() == first.ApprovalId() {
		t.Fatal("the first yes counts for another port")
	}
	if types := world.api.postedTypes(t); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE}) || len(backend.serves()) != 0 {
		t.Fatalf("posted %v, %d served", types, len(backend.serves()))
	}
}

// Only this device's own activated publish grants with no end are such. A rule of the network's document, a grant with an
// end, a listener's alone, another device's and one whose requests rule is gone stay as they are.
func TestTlsNameEndlessAt(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	device, other := fixture.device(owner), fixture.device(owner)
	publish, listen := protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN
	targets := func(host string) []*protocol.AclTarget {
		return []*protocol.AclTarget{{PublicName: host}, {PublicName: "tls/443/" + host}}
	}
	requestId := fixture.requestRule([]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}, targets("mine"), []protocol.AclAction{publish, listen},
		[]Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 0)
	noEnd := AclGrantNoEnd(aclTestNow).UnixMilli()
	add := func(sidecarId Id, host string, sourceId []byte, expires int64, actions ...protocol.AclAction) []byte {
		rule := fixture.rule([]Id{fixture.sidecarAtom(sidecarId)}, targets(host), actions...)
		rule.SourceRuleId, rule.Expires = sourceId, expires
		return rule.RuleId
	}
	mine := add(device, "mine", requestId, noEnd, publish, listen)
	add(device, "ends", requestId, aclTestNow.Add(time.Hour).UnixMilli(), publish, listen)
	add(device, "document", nil, 0, publish, listen)
	add(device, "document-endless", nil, noEnd, publish, listen)
	add(device, "listens", requestId, noEnd, listen)
	add(other, "others", requestId, noEnd, publish, listen)
	add(device, "no-rule", NewId().Bytes(), noEnd, publish, listen)
	grants := tlsNameEndlessAt(fixture.state(t), device, aclTestNow)
	if len(grants) != 1 || !bytes.Equal(grants[0].grantId, mine) || !slices.Equal(grants[0].names, []string{"tls/443/mine"}) {
		for _, grant := range grants {
			t.Errorf("%x covers %v", grant.grantId, grant.names)
		}
		t.Fatalf("%d grants", len(grants))
	}
}
