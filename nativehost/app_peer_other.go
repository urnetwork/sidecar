//go:build !darwin && !ios_extension && !sidecar_http && !js

package nativehost

import (
	"errors"
	"net"
)

// No app but the Mac's holds the logins without a daemon (app.go), so none is served here.
func checkAppPeer(conn net.Conn) error {
	return errors.New("no app of this system serves browsers itself")
}
