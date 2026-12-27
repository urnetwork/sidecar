//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A room's exits and one setup's gate, for the tests outside the package.

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// A room's exits over a test's own egress.
func NewProgramImportExitsForTest(egress *SidecarEgress) *ProgramImportExits {
	return newProgramImportExits(func() (*SidecarEgress, error) { return egress, nil })
}

// One setup's gate as its container meets it, over a loopback in memory.
type ImportGateForTest struct {
	world   *importGateTestWorld
	network *ProgramImportNetwork
	gate    *programImportGate
}

// A gate that lets hosts out by exits.
func NewImportGateForTest(t *testing.T, exits *ProgramImportExits, hosts ...string) *ImportGateForTest {
	t.Helper()
	world := &importGateTestWorld{listeners: map[string]*importGateTestListener{}, pair: newImportGateTestHalves}
	network := &ProgramImportNetwork{resolver: exits, check: importGateTestCheck(t), allowed: slices.Clone(hosts), lookups: map[string]*importLookup{}}
	gate, err := openProgramImportGate(t.Context(), &programImportGateArgs{
		Settings: DefaultProgramImportGateSettings(), ResolverAddress: DefaultEnclaveContainerSettings().SetupResolverAddress,
		Network: network, Listen: world.listen, Dial: exits.DialPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.Close)
	return &ImportGateForTest{world: world, network: network, gate: gate}
}

// What the container's one nameserver answers for host.
func (self *ImportGateForTest) Ask(t *testing.T, host string) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	return self.world.ask(t, dnsmessage.TypeA, host)
}

// Connects from inside the container. The connection can end its sending alone (CloseWrite), as a socket there can.
func (self *ImportGateForTest) Connect(address netip.Addr) (net.Conn, error) {
	return self.world.connect(netip.AddrPortFrom(address, serviceEgressHttpsPort).String())
}

// Ends the setup and answers its log.
func (self *ImportGateForTest) End() []ProgramImportUsage {
	self.gate.Close()
	return self.network.close()
}
