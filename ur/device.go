// The process's own device (§58.4): what the Go app is and where it runs, and public addresses.

package ur

import (
	"context"
	"net"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// The Go app and the place it runs in.
type AppInfo struct {
	// the person's name for it, which is its source folder's
	Name string
	// the SHA-256 of its file, which its permissions belong to, in hex
	Sha256 string
	// this device's name in the person's network
	Device string
	// false in a browser, where ListenTls answers ErrCannotListen
	CanListen bool
}

// Asks for no permission.
func Info(ctx context.Context) (*AppInfo, error) {
	result := &wire.InfoResult{}
	if _, err := callHost(ctx, wire.AreaDevice, openDevice, wire.CallInfo, "", &struct{}{}, nil, result); err != nil {
		return nil, err
	}
	return (*AppInfo)(result), nil
}

// Opens a connection to a public address, as "example.com:443", over the process's own device, so it leaves through a
// provider as any device's does. network is "tcp", "tcp4" or "tcp6". The app looks the name up. It has the form of net.Dialer's, for an
// http.Transport's DialContext and other modules that take a dialer.
func DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	failed := func(err error) error {
		return &net.OpError{Op: "dial", Net: network, Addr: streamAddr(address), Err: err}
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, failed(net.UnknownNetworkError(network))
	}
	result := &wire.DialResult{}
	call, err := openHost(ctx, wire.AreaDevice, openDevice, wire.CallDial, address, &wire.DialRequest{Network: network, Address: address}, result)
	if err != nil {
		return nil, failed(err)
	}
	return newStreamConn(call.stream, network, result.LocalAddress, result.RemoteAddress), nil
}
