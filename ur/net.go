// Names inside the person's network, which nobody outside of it reaches (§58.5): the process's own sidecar listens and
// dials, as any device's does.

package ur

import (
	"context"
	"net"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// Listens on a name of the network, as "tcp/5000/notes". The network's devices reach it with Dial, and its rules say who
// may. The first use of a name asks the person. In a browser it is ErrCannotListen.
func Listen(address string) (net.Listener, error) {
	listener, _, err := openListener(context.Background(), wire.AreaNet, openNet, &wire.ListenRequest{Address: address})
	if err != nil {
		return nil, err
	}
	return listener, nil
}

// Opens a connection to a name of the network, as "tcp/5000/notes". For a public address see DialContext.
func Dial(ctx context.Context, address string) (net.Conn, error) {
	result := &wire.DialResult{}
	call, err := openHost(ctx, wire.AreaNet, openNet, wire.CallDial, address, &wire.DialRequest{Address: address}, result)
	if err != nil {
		return nil, err
	}
	remote := result.RemoteAddress
	if remote == "" {
		remote = address
	}
	return newStreamConn(call.stream, "ur", result.LocalAddress, remote), nil
}
