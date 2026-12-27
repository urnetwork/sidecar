//go:build !darwin && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"net"
)

// No app but the Mac's holds the logins without a daemon (mail_browser_app.go), so none is served here.
func checkMailBrowserPeer(conn net.Conn) error {
	return errors.New("no app of this system serves browsers itself")
}
