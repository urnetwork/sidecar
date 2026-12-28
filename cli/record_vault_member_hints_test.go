//go:build !ios_extension && !sidecar_http && !js

package cli

import (
	"context"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What the services tell the member's devices, handed on as the platform does. A device that waits for a vault's key
// asks for it, and its holder hears of that by a hint alone; so does a device whose log or vault moved. With none each
// would find out at its hourly resync, or never.
type testMemberHints struct {
	// tells one client that a topic moved, as the services do
	tell func(ctx context.Context, clientId connect.Id, hint *sidecar.ClientHint) error
	// the services' hints handed on, and the log's position told
	hintCount int
	version   uint64
	// each device's resident, by the device's name
	nameResidents map[string]*testMemberResident
}

// The resident of one run of a device.
type testMemberResident struct {
	running  *sidecar.Sidecar
	clientId connect.Id
	resident *sidecartest.NetResident
}

// Hands on what the services said since the last time, with a resident for each device that runs. On the test's
// goroutine.
func (self *testMemberVaultWorld) carryHints() {
	self.t.Helper()
	if self.instances == nil {
		// the devices are another world's
		return
	}
	push := self.net.Fakes().Push
	if self.hints == nil {
		writer, err := self.net.HintWriter()
		if err != nil {
			self.t.Fatal(err)
		}
		self.hints = &testMemberHints{nameResidents: map[string]*testMemberResident{}, tell: func(ctx context.Context, clientId connect.Id, hint *sidecar.ClientHint) error {
			_, err := writer.HintClient(ctx, clientId, hint)
			return err
		}}
	}
	hints := self.hints
	for name, served := range hints.nameResidents {
		if instance := self.instances[name]; instance == nil || instance.Sidecar(self.networkId) != served.running {
			served.resident.Close()
			delete(hints.nameResidents, name)
		}
	}
	tell := func(clientId connect.Id, hint *sidecar.ClientHint) {
		if err := hints.tell(self.ctx, clientId, hint); err != nil && self.ctx.Err() == nil {
			self.t.Fatalf("a hint on %s: %v", hint.Topic, err)
		}
	}
	for name, instance := range self.instances {
		running := instance.Sidecar(self.networkId)
		if running == nil || hints.nameResidents[name] != nil {
			continue
		}
		identity := running.Identity()
		if identity == nil {
			continue
		}
		clientId := connect.Id(identity.ClientId)
		resident, err := self.net.AddResident(clientId)
		if err != nil {
			// its client isn't there yet
			continue
		}
		self.t.Cleanup(resident.Close)
		push.BindSidecar(connect.Id(identity.SidecarId), clientId)
		if _, err := resident.StartPublisher(nil, sidecar.RealClock{}); err != nil {
			self.t.Fatal(err)
		}
		hints.nameResidents[name] = &testMemberResident{running: running, clientId: clientId, resident: resident}
	}
	said := push.AllHints()
	for _, hint := range said[hints.hintCount:] {
		tell(hint.ClientId, hint.Hint)
	}
	hints.hintCount = len(said)
	tip, err := self.engines.Api().Tip(self.ctx, self.networkId)
	if err != nil {
		if self.ctx.Err() == nil {
			self.t.Fatal(err)
		}
		return
	}
	if hints.version < tip.GetVersion() {
		hints.version = tip.GetVersion()
		for _, served := range hints.nameResidents {
			tell(served.clientId, &sidecar.ClientHint{Topic: sidecar.PushTopicTeam, Version: hints.version})
		}
	}
}
