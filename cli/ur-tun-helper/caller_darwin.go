// Who calls: the kernel's own word on the program at the other end of the connection.
//
//	account    the person whose number root wrote into the plist
//	signature  an ur that we signed, which nothing was loaded into and no debugger changed
//
// The kernel names the program that used the other end last, so it is asked after each message, before that message does
// anything. That holds off every program that calls by itself. It doesn't hold off one written against ur, which
// can have a real ur say its words (ur bash writes what it is told), or use ur as the person does.

package main

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// xnu's bsd/sys/un.h, bsd/sys/codesign.h and osfmk/kern/cs_blobs.h, from macOS 13 on.
const (
	localPeerToken = 0x006

	csStatus   = 0
	csIdentity = 11
	csTeam     = 14
	csCategory = 17

	csValid        = 0x00000001
	csGetTaskAllow = 0x00000004
	csRuntime      = 0x00010000
	csDebugged     = 0x10000000

	categoryDeveloperId = 6
)

// What the kernel says of a program's signature, which it checked when the program started.
type signature struct {
	flags    uint32
	category uint32
	team     string
	name     string
}

// Whether this is an ur of ours: signed with our Developer ID, as ur, under the hardened runtime, which keeps other
// code out of it, and with no debugger let in.
func (self *signature) ours() bool {
	return self.flags&(csValid|csRuntime|csGetTaskAllow|csDebugged) == csValid|csRuntime &&
		self.category == categoryDeveloperId && self.team == "6BGU69Q742" && self.name == "network.ur.cli"
}

// Asks the kernel about conn's other end: what is an option of its socket, and answer where the answer goes.
func askPeer(conn syscall.Conn, what uintptr, answer unsafe.Pointer, byteCount uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var errno unix.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, what,
			uintptr(answer), uintptr(unsafe.Pointer(&byteCount)), 0)
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

// The account at the other end.
func accountOf(conn syscall.Conn) (uint32, error) {
	account := unix.Xucred{}
	err := askPeer(conn, unix.LOCAL_PEERCRED, unsafe.Pointer(&account), uint32(unsafe.Sizeof(account)))
	return account.Uid, err
}

// The signature of the program that used the other end last. An answer the kernel doesn't give stays empty, which is
// not ours.
func signatureOf(conn syscall.Conn) (*signature, error) {
	// names the process and which of its programs, so a number that is used again names nobody else
	token := [8]uint32{}
	if err := askPeer(conn, localPeerToken, unsafe.Pointer(&token), uint32(unsafe.Sizeof(token))); err != nil {
		return nil, err
	}
	ask := func(what uintptr, byteCount int) []byte {
		answer := make([]byte, byteCount)
		if _, _, errno := unix.Syscall6(unix.SYS_CSOPS_AUDITTOKEN, uintptr(token[5]), what,
			uintptr(unsafe.Pointer(&answer[0])), uintptr(byteCount), uintptr(unsafe.Pointer(&token)), 0); errno != 0 {
			clear(answer)
		}
		return answer
	}
	// 8 bytes of header, and the text to its first zero
	text := func(what uintptr) string {
		value, _, _ := bytes.Cut(ask(what, 256)[8:], []byte{0})
		return string(value)
	}
	return &signature{
		flags:    binary.NativeEndian.Uint32(ask(csStatus, 4)),
		category: binary.NativeEndian.Uint32(ask(csCategory, 4)),
		team:     text(csTeam),
		name:     text(csIdentity),
	}, nil
}
