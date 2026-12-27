//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// What a person's yes to an exposure opens (§17.9's permissions; I-8, D-MCP-17): the request names the machine, the
// protocol and the port a map dials, so a yes for a port of this device opens no other machine's, and an exposure asked
// again with a remap or a site its rule does not have is refused rather than answered as done. The world is
// record_effect_bridge_test.go's, whose gate is the one a daemon runs.

package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The value the approver's device shows for a field of request, empty for one it does not show.
func testBridgeExposeShown(request *StoredApprovalRequest, name string) string {
	fields := RenderApprovalRequest(request).Fields
	if i := slices.IndexFunc(fields, func(field *ApprovalRenderField) bool { return field.Name == name }); 0 <= i {
		return fields[i].Value
	}
	return ""
}

// An agent whose person said yes to port 8080 of this device cannot spend that yes on port 8080 of a machine on its LAN,
// nor on UDP: each is a request of its own that names what it dials, and only the approved one files.
func TestBridgeExposeYesOpensOnlyTheMachineItNamed(t *testing.T) {
	world := newTestBridgeEffectWorld(t)
	own := &DaemonBridgeExposeParams{Port: 8080}
	request := world.pendingRequest(world.expose(own))
	if host := testBridgeExposeShown(request, "host"); host != "127.0.0.1" {
		t.Errorf("the request for this device's port names %q", host)
	}
	world.approve(request)

	others := []struct {
		params *DaemonBridgeExposeParams
		host   string
	}{
		{params: &DaemonBridgeExposeParams{Port: 8080, TargetPort: 8080, Target: "192.168.9.1"}, host: "192.168.9.1"},
		{params: &DaemonBridgeExposeParams{Port: 8080, Protocol: "udp"}, host: "127.0.0.1/udp"},
	}
	asked := []Id{request.ApprovalId()}
	ask := func(when string) {
		for _, other := range others {
			waiting := world.pendingRequest(world.expose(other.params))
			if waiting.ApprovalId() == request.ApprovalId() || testBridgeExposeShown(waiting, "host") != other.host {
				t.Fatalf("%s, %+v waits on %s, which names %q", when, other.params, waiting.ApprovalId(), testBridgeExposeShown(waiting, "host"))
			}
			if !slices.Contains(asked, waiting.ApprovalId()) {
				asked = append(asked, waiting.ApprovalId())
			}
		}
	}
	ask("before the yes is spent")
	if posted := world.api.postCount(); posted != 0 {
		t.Fatalf("%d statements posted with no yes for them", posted)
	}

	filed, err := world.expose(own)
	if err != nil {
		t.Fatal(err)
	}
	ruleId, _ := hex.DecodeString(filed.RuleId)
	rule := world.ledger().Rule(ruleId)
	if rule == nil || !rule.Active() || rule.ApprovalId != request.ApprovalId() || !slices.Equal(rule.Map.GetTarget(), []byte{127, 0, 0, 1}) ||
		rule.Map.GetProtocol() != bridgeProtocolTcp {
		t.Fatalf("the approved map: %+v", rule)
	}
	postedCount := world.api.postCount()
	ask("once the yes is spent")
	if len(asked) != 3 || world.api.postCount() != postedCount {
		t.Errorf("%d requests and %d more statements for three exposures, one approved", len(asked), world.api.postCount()-postedCount)
	}
}

// A subnet exposed and asked again with a remap, or for a site, is refused with its rule's id: the rule in force has
// neither, so an answer that reads as done would leave the overlap the person meant to end. Asked as it was, it answers
// its rule; once closed, the remap takes a yes of its own, and its filing and each repeat name the prefix that reaches it.
func TestBridgeExposeAskedAnotherWayIsRefusedNotAnswered(t *testing.T) {
	world := newTestBridgeEffectWorld(t)
	plain := &DaemonBridgeExposeParams{Prefixes: []string{"192.168.7.0/24"}}
	remapped := &DaemonBridgeExposeParams{Prefixes: []string{"192.168.7.0/24"}, Remap: true}
	world.approve(world.pendingRequest(world.expose(plain)))
	filed, err := world.expose(plain)
	if err != nil || filed.Exposed != "" {
		t.Fatalf("the plain route: %+v, %v", filed, err)
	}
	for _, params := range []*DaemonBridgeExposeParams{remapped, {Prefixes: []string{"192.168.7.0/24"}, Site: "lab"}} {
		if reply, err := world.expose(params); !errors.Is(err, ErrBridgeFileRefused) || !strings.Contains(err.Error(), "ur bridge close "+filed.RuleId) {
			t.Errorf("%+v over the plain route: %+v, %v", params, reply, err)
		}
	}
	if again, err := world.expose(plain); err != nil || again.RuleId != filed.RuleId || world.api.postCount() != 1 {
		t.Fatalf("the plain route asked again: %+v, %v, %d statements", again, err, world.api.postCount())
	}

	ruleId, _ := hex.DecodeString(filed.RuleId)
	if _, err := world.close(ruleId); err != nil {
		t.Fatal(err)
	}
	world.approve(world.pendingRequest(world.expose(remapped)))
	for range 2 {
		reply, err := world.expose(remapped)
		if err != nil || reply.Exposed != "100.80.128.0/24" || reply.RuleId == filed.RuleId {
			t.Fatalf("the remapped route: %+v, %v", reply, err)
		}
	}
}

// What the approver's card says an exposure opens, built around the action's own fields: the internet, a device's
// subnets, a port of the device itself, one of another machine, over UDP, and one whose request names no machine.
func TestBridgeExposeCardSaysWhatItOpens(t *testing.T) {
	device := NewId()
	cases := []struct {
		action *protocol.CanonicalAction
		want   string
	}{
		{action: &protocol.CanonicalAction{Cidrs: []string{"0.0.0.0/0"}}, want: "reach the internet through sidecar "},
		{action: &protocol.CanonicalAction{Cidrs: []string{"192.0.2.0/25", "192.0.2.128/26"}}, want: "reach 192.0.2.0/25, 192.0.2.128/26 through sidecar "},
		{action: &protocol.CanonicalAction{Host: "127.0.0.1", TargetPort: 5432}, want: "reach port 5432 of sidecar "},
		{action: &protocol.CanonicalAction{Host: "192.0.2.20/udp", TargetPort: 53}, want: "reach port 53 over udp of 192.0.2.20, another machine sidecar "},
		{action: &protocol.CanonicalAction{TargetPort: 5432}, want: "on a machine the request does not name"},
	}
	for _, c := range cases {
		c.action.Kind, c.action.TargetSidecarId = uint32(SidecarActionExpose), device.Bytes()
		stored, err := NewCanonicalAction(c.action)
		if err != nil {
			t.Fatalf("%s: %v", c.want, err)
		}
		meaning := approvalRenderMeaning(stored.Action)
		if !strings.Contains(meaning, c.want) || !strings.Contains(meaning, hex.EncodeToString(device.Bytes())) {
			t.Errorf("the card says %q, want %q", meaning, c.want)
		}
	}
}

// What a map dials by its protocol and either form of its target's address.
func TestBridgeMapDialNamesTheMachineAndProtocol(t *testing.T) {
	loopback := []byte{127, 0, 0, 1}
	cases := []struct {
		body *bridge.BridgeMapBody
		want string
	}{
		{body: &bridge.BridgeMapBody{Protocol: bridgeProtocolTcp, Target: loopback}, want: "127.0.0.1"},
		{body: &bridge.BridgeMapBody{Protocol: bridgeProtocolUdp, Target: loopback}, want: "127.0.0.1/udp"},
		{body: &bridge.BridgeMapBody{Protocol: bridgeProtocolIcmp, Target: loopback}, want: "127.0.0.1/icmp"},
		{body: &bridge.BridgeMapBody{Protocol: bridgeProtocolTcp, Target: append(slices.Repeat([]byte{0}, 15), 1)}, want: "::1"},
		{body: &bridge.BridgeMapBody{Protocol: bridgeProtocolTcp, Target: []byte{127}}, want: ""},
	}
	for _, c := range cases {
		if got := bridgeMapDial(c.body); got != c.want {
			t.Errorf("protocol %d to %x dials %q, want %q", c.body.GetProtocol(), c.body.GetTarget(), got, c.want)
		}
	}
}
