//go:build darwin && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// The other end is a program of this person's (mail_browser_app.go), by the uid that the system names.
func checkMailBrowserPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var peer *unix.Xucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if peerErr != nil {
		return peerErr
	}
	if int(peer.Uid) != os.Getuid() {
		return errors.New("a peer of another uid")
	}
	return nil
}
