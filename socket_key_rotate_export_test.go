//go:build !ios_extension

// A bridge for the external tests of K_sock's rotation (socket_key_rotate_test.go): what a client's state asks of a
// head's socket/key.

package sidecar

import (
	"time"
)

// §9.4's verdict for head at client's newest state, nil for a head without socket/key.
func (self *ConfigClient) SocketKeyVerdictForTest(head *ConfigHead, now time.Time) (*SocketKeyRotationVerdict, error) {
	state := self.State()
	self.followLock.Lock()
	defer self.followLock.Unlock()
	rotation, err := self.socketKeyRotation(state, head, now, DefaultSocketKeyRingSettings())
	if err != nil || rotation == nil {
		return nil, err
	}
	return rotation.verdict, nil
}
