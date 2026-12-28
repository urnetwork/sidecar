//go:build !ios_extension && !sidecar_http && !js

// A device an Admin admitted in a member's name, before the member consents to
// it (DESIGN 8.5): none of the member's agents, terminals or devices take it,
// whatever key it registers for itself.
package sidecar

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admits a device in the sponsor's name by the Owner, who is another member.
func (self *testEnclaveNet) admitUnconsented(label string) testConfigDevice {
	self.t.Helper()
	device := self.device(label, self.member)
	self.admitDevice(self.owner, device, 0)
	return device
}

// The sponsor's own device takes the device as theirs.
func (self *testEnclaveNet) consent(device testConfigDevice) {
	self.t.Helper()
	self.mustPost(self.sponsorDevice, bridge.SignedType_SIGNED_OWNER_CONFIRM, self.ownerConfirm(device))
}

// Without a document and under one that lets every member's devices in, the
// implicit rule, the document's and the own-device default all wait for the
// member's consent, and it alone.
func TestAclUnconsentedDeviceWaitsForItsMember(t *testing.T) {
	net := newTestEnclaveNet(t)
	minted, host, enclaveId := net.admitUnconsented("minted"), net.incarnation("agents"), testConfigId("enclave")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(host, net.member, enclaveId))
	source, own, enclave := AclSidecarSubject(minted.sidecarId), AclSidecarSubject(net.sponsorDevice.sidecarId), AclSidecarSubject(host.sidecarId)
	for _, consented := range []bool{false, true} {
		if consented {
			net.consent(minted)
		}
		want := error(nil)
		if !consented {
			want = ErrDeviceUnconsented
		}
		state, at := net.log.State(), aclTime(net.timeMs)
		ruled, local := testSshEnclaveDocument(t, state, testSshEnclaveGrants(nil, sshEnclaveSponsorRule, sshEnclaveAttachRule))
		for name, c := range map[string]struct {
			state *ConfigState
			local *AclLocalPolicy
		}{"no document": {state: state}, "a document": {state: ruled, local: local}} {
			acl := testConsentReplayAcl(t, c.state)
			if err := acl.allowsSponsorHarness(source, enclave, enclaveId, at); !errors.Is(err, want) {
				t.Errorf("%s, consented %t, for its sessions: %v", name, consented, err)
			}
			for _, user := range []string{"agent", "root"} {
				if _, err := acl.allowsSponsorAttach(c.local, source, enclave, enclaveId, user, nil, at); !errors.Is(err, want) {
					t.Errorf("%s, consented %t, as %s: %v", name, consented, user, err)
				}
			}
			if acl.AllowsDeviceHarnessAttach(source, own, "agent", at) != consented || acl.AllowsDeviceHarnessAttach(own, source, "agent", at) != consented {
				t.Errorf("%s, consented %t: the member's own device decided the other way", name, consented)
			}
			if acl.harnessUnconsented(source, net.timeMs) == consented || (acl.harnessDeviceMember(source, net.timeMs) == net.member) != consented {
				t.Errorf("%s, consented %t: the device counts as %v's", name, consented, acl.harnessDeviceMember(source, net.timeMs))
			}
			// what refuses every other device is no missing consent
			for _, other := range []AclSubject{own, enclave, AclSidecarSubject(net.owner.sidecarId), AclSidecarSubject(testConfigId("unknown"))} {
				if acl.harnessUnconsented(other, net.timeMs) {
					t.Errorf("%s: %s waits for a consent", name, other.Id)
				}
			}
			source.Deny = AclReasonAbuseHalt
			if acl.harnessUnconsented(source, net.timeMs) {
				t.Errorf("%s: a denied device is said to wait for its consent", name)
			}
			source.Deny = 0
		}
	}
}

// Both ends of a session judge the device so, for the agents and for a
// command, at the enclave and at the member's own device: a client changed to
// skip its own check is refused by the recipient.
func TestSshUnconsentedDeviceIsRefusedAtBothEnds(t *testing.T) {
	caller, _, host := testSshIncarnation(t)
	network := caller.net
	minted := network.admitUnconsented("minted")
	key := testConfigDeviceKey("minted ssh")
	testFileSshKey(network, minted, testConfigId("minted key"), key.Public().(ed25519.PublicKey))
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	other := newTestSshDevices(t)
	otherMinted := other.net.admitUnconsented("minted")
	testFileSshKey(other.net, otherMinted, testConfigId("minted key"), key.Public().(ed25519.PublicKey))
	dialer := func(world *testSshDevices, device Id) *sshDeviceIdentity {
		local := *world.local
		local.device, local.signer = device, signer
		return &local
	}
	check := func(want error) {
		t.Helper()
		for _, c := range []struct {
			name    string
			world   *testSshDevices
			source  Id
			enclave *sshEnclaveInstance
			logins  []string
		}{
			{name: "the enclave", world: caller, source: minted.sidecarId, enclave: host, logins: []string{"", "agent", "root"}},
			{name: "the member's computer", world: other, source: otherMinted.sidecarId, logins: []string{""}},
		} {
			for _, local := range []*sshDeviceIdentity{dialer(c.world, c.source), c.world.server.local} {
				for _, login := range c.logins {
					grant := &sshDeviceGrant{local: local, enclave: c.enclave, login: login, source: AclSidecarSubject(c.source), target: c.world.server.local.device,
						sourceKey: signer.PublicKey(), targetKey: c.world.server.local.signer.PublicKey()}
					if err := grant.verify(); !errors.Is(err, want) || want != nil && !errors.Is(err, ErrHarnessRpcRefused) {
						t.Errorf("%s, judged at %s for %q: %v, want %v", c.name, local.device, login, err, want)
					}
				}
			}
		}
	}
	check(ErrDeviceUnconsented)
	network.consent(minted)
	other.net.consent(otherMinted)
	check(nil)
}

// The bridge opens the private route at neither end before the consent.
func TestBridgeHarnessUnconsentedCompilation(t *testing.T) {
	net, compile, host := testBridgeHarnessNetwork(t)
	minted := net.admitUnconsented("minted")
	compile.bind(minted, 1)
	for _, consented := range []bool{false, true} {
		if consented {
			net.consent(minted)
		}
		local := compile.local()
		local.DedicatedHarness, local.SidecarId = true, minted.sidecarId
		if _, sender := testBridgeCompile(t, compile.view(), local); (len(sender.GetHarnessTargets()) == 1) != consented {
			t.Errorf("consented %t: the device has %d targets", consented, len(sender.GetHarnessTargets()))
		}
		local.SidecarId = host.sidecarId
		_, receiver := testBridgeCompile(t, compile.view(), local)
		if slices.ContainsFunc(receiver.GetHarnessCallers(), func(caller *bridge.BridgeRuleSubject) bool { return Id(caller.GetSidecarId()) == minted.sidecarId }) != consented {
			t.Errorf("consented %t: the enclave has %d callers", consented, len(receiver.GetHarnessCallers()))
		}
	}
}

// The person at such a device reads what to do, where the list, an attach and
// ur ssh would have said that the configuration or a key is missing.
func TestUnconsentedDeviceSaysWhatItWaitsFor(t *testing.T) {
	net := newTestEnclaveNet(t)
	core := newTestRemoteHarnessCore(t, net, net.admitUnconsented("minted"))
	if list, err := core.RemoteHarnessList(t.Context()); !errors.Is(err, ErrDeviceUnconsented) {
		t.Errorf("the list: %+v, %v", list, err)
	}
	core.settings = DefaultSidecarSettings()
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	reply, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "ssh_preview", Body: json.RawMessage(`{"host":"harbor-bench","user":"agent","command":"ls"}`)})
	if reply != nil || !errors.Is(err, ErrDeviceUnconsented) || !strings.Contains(err.Error(), "enclave harbor-bench: "+ErrDeviceUnconsented.Error()) {
		t.Errorf("a command: %+v, %v", reply, err)
	}
	if said := sshEnclaveRefusalOf(ErrDeviceUnconsented, ErrHarnessRpcRefused); !errors.Is(said, ErrHarnessRpcRefused) || !strings.HasSuffix(said.Error(), ErrDeviceUnconsented.Error()) {
		t.Errorf("an attach: %v", said)
	}
}
