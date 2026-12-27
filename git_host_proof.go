//go:build !ios_extension && !sidecar_http

// The host's own word for a connection (RFC 4253 §8), for a signer that isn't where the connection is
// (git_host_cloud.go): its key and its signature over the connection's id, which the handshake's library checks and
// doesn't hand on. They are read from what the host sends in the clear before the connection is encrypted, and the
// signer holds them to the id it is asked to sign, so nothing read wrongly here opens anything.

package sidecar

import (
	"bytes"
	"encoding/binary"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
)

// The key exchanges whose answer has one form, SSH's defaults without the ones that negotiate a group.
var gitHostProofKeyExchanges = []string{
	ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521,
	ssh.KeyExchangeDH14SHA256, ssh.KeyExchangeDH16SHA512,
}

const (
	// The most a host may send before its connection is encrypted.
	gitHostProofByteCount = 256 * 1024
	// SSH's messages that end the clear part, and that carry the proof.
	gitHostProofNewKeys = 21
	gitHostProofReply   = 31
)

// The answer to a key exchange, whichever of gitHostProofKeyExchanges it is.
type gitHostProofMessage struct {
	HostKey   []byte `sshtype:"31"`
	Share     []byte
	Signature []byte
}

// What a host proved its connection with. Safe for concurrent use.
type gitHostProof struct {
	stateLock sync.Mutex
	// what isn't read yet, nil once done
	waiting   []byte
	versioned bool
	done      bool
	hostKey   []byte
	signature []byte
}

// The host's key and its signature, nil where it sent none that reads.
func (self *gitHostProof) read() (hostKey []byte, signature []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.hostKey), slices.Clone(self.signature)
}

// Reads on in what the host sends.
func (self *gitHostProof) take(sent []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.done {
		return
	}
	if gitHostProofByteCount < len(self.waiting)+len(sent) {
		self.end()
		return
	}
	self.waiting = append(self.waiting, sent...)
	for !self.versioned {
		line, rest, found := bytes.Cut(self.waiting, []byte("\n"))
		if !found {
			return
		}
		self.waiting, self.versioned = rest, bytes.HasPrefix(line, []byte("SSH-"))
	}
	// a packet: its length, its padding's, the message, the padding
	for 5 <= len(self.waiting) {
		length := int(binary.BigEndian.Uint32(self.waiting))
		padding := int(self.waiting[4])
		if gitHostProofByteCount < length || length < padding+2 {
			self.end()
			return
		}
		if len(self.waiting) < 4+length {
			return
		}
		message := self.waiting[5 : 4+length-padding]
		switch message[0] {
		case gitHostProofReply:
			read := &gitHostProofMessage{}
			if err := ssh.Unmarshal(message, read); err == nil {
				self.hostKey, self.signature = slices.Clone(read.HostKey), slices.Clone(read.Signature)
			}
		case gitHostProofNewKeys:
			self.end()
			return
		}
		self.waiting = self.waiting[4+length:]
	}
}

// Takes no more: what follows is encrypted, or no SSH.
func (self *gitHostProof) end() {
	self.done, self.waiting = true, nil
}

// A host's connection whose proof is kept.
type gitHostProofConn struct {
	*gitHostConn
	proof *gitHostProof
}

// Reads, and keeps the proof.
func (self *gitHostProofConn) Read(p []byte) (int, error) {
	count, err := self.gitHostConn.Read(p)
	if 0 < count {
		self.proof.take(p[:count])
	}
	return count, err
}
