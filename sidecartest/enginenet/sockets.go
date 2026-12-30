// The sockets service beside evs and gkm: its engine behind its real gate over the network's log, on the memory store of
// sidecartest's fakes, served at the origin that a Net's Sidecar settings name.

package enginenet

import (
	"context"
	"crypto/ed25519"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The one key of the engine's tickets, which never expires inside a test.
type enginesTicketKeys struct {
	privateKey ed25519.PrivateKey
}

func (self *enginesTicketKeys) SigningKey() (string, ed25519.PrivateKey, bool) {
	return "test", self.privateKey, true
}

func (self *enginesTicketKeys) VerifyKeys() []*sidecar.SocketTicketKey {
	return []*sidecar.SocketTicketKey{{KeyId: "test", PublicKey: self.privateKey.Public().(ed25519.PublicKey), ExpireTimeMillis: 1 << 62}}
}

// ServeSockets starts the sockets service and opens it to networkId. The network's head needs a socket key before a
// device of it can name anything (sidecar.ConfigHeadSocketKeyPath).
func (self *Engines) ServeSockets(networkId sidecar.Id) {
	self.t.Helper()
	self.net.Fakes().Gates.OpenService(socketsservice.SocketsAudience, connect.Id(networkId))
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		self.t.Fatal(err)
	}
	settings := socketsservice.DefaultSocketsSettings()
	store := sidecartest.NewFakeSocketStore(self.net.Clock(), nil, nil)
	engine, err := self.net.AddEngine(socketsservice.SocketsAudience, func(ctx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error) {
		gate, err := socketsservice.NewSocketProjectionGate(ctx, host, sidecar.NewAclGateDirectSource(nil, host.Blobs, nil), settings.Gate)
		if err != nil {
			return nil, err
		}
		service, err := socketsservice.NewSocketsService(ctx, host, store, gate, settings)
		if err != nil {
			gate.Close()
			return nil, err
		}
		service.SetTicketKeys(&enginesTicketKeys{privateKey: privateKey})
		return service, nil
	})
	if err != nil {
		self.t.Fatalf("sockets: %v", err)
	}
	self.api.ServeService(socketsservice.SocketsAudience, engine.(*socketsservice.SocketsService).Handler())
	self.t.Cleanup(func() { self.api.ServeService(socketsservice.SocketsAudience, nil) })
}
