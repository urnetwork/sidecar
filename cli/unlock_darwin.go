//go:build darwin && !ios && !sdk_mobile_bind

// macOS's unlock (unlock.go): LAPolicyDeviceOwnerAuthentication on an LAContext made for the one asking, whose reuse
// duration is 0 from its init, so an earlier unlock answers nothing. The system's dialog says that ur is trying to do
// what the prompt's words say. An asking that ends invalidates its context, which takes the dialog off the screen.
// Reached through purego with CGO_ENABLED=0, as presence_darwin.go reaches the Secure Enclave.
//
// A daemon that runs outside a session with a screen, as one started over ssh does, is refused before it asks.

package main

import (
	"context"
	"errors"
	"sync"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"

	"github.com/urnetwork/sidecar"
)

const (
	// LAPolicyDeviceOwnerAuthentication: biometry, a watch or the account's password.
	darwinLaPolicyDeviceOwnerAuthentication = 2
	// Security's callerSecuritySession, sessionHasGraphicAccess and errSessionSuccess (AuthSession.h).
	darwinCallerSecuritySession   uint32 = 0xffffffff
	darwinSessionHasGraphicAccess uint32 = 0x0010
	darwinSessionSuccess          int32  = 0
)

// The calls beyond presence_darwin.go's.
type darwinUnlockCalls struct {
	keychain       *darwinPuregoKeychain
	sessionGetInfo func(session uint32, sessionId *uint32, attributes *uint32) int32
}

var loadDarwinUnlockCalls = sync.OnceValues(func() (*darwinUnlockCalls, error) {
	// it loads LocalAuthentication too, whose classes register with the runtime
	presence, err := loadDarwinPresenceSecurity()
	if err != nil {
		return nil, err
	}
	securityHandle, err := purego.Dlopen(darwinSecurityPath, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, err
	}
	self := &darwinUnlockCalls{keychain: presence.keychain}
	purego.RegisterLibFunc(&self.sessionGetInfo, securityHandle, "SessionGetInfo")
	return self, nil
})

// The LocalAuthentication unlock.
type darwinPersonUnlock struct {
	calls *darwinUnlockCalls
}

var _ sidecar.PersonUnlock = (*darwinPersonUnlock)(nil)

// This system's unlock, nil where its frameworks do not load.
func urPlatformPersonUnlock(log sidecar.Logger) sidecar.PersonUnlock {
	calls, err := loadDarwinUnlockCalls()
	if err != nil {
		log.Warningf("[unlock]no LocalAuthentication: %s", err)
		return nil
	}
	return &darwinPersonUnlock{calls: calls}
}

// See sidecar.PersonUnlock.
func (self *darwinPersonUnlock) Unlock(ctx context.Context, prompt *sidecar.PersonUnlockPrompt) error {
	var sessionId, attributes uint32
	if status := self.calls.sessionGetInfo(darwinCallerSecuritySession, &sessionId, &attributes); status != darwinSessionSuccess ||
		attributes&darwinSessionHasGraphicAccess == 0 {
		return urUnlockRefusal(sidecar.PersonUnlockNoDisplay, nil)
	}
	laContext := objc.ID(objc.GetClass("LAContext")).Send(objc.RegisterName("new"))
	if laContext == 0 {
		return urUnlockRefusal(sidecar.PersonUnlockFailed, errors.New("no LAContext"))
	}
	defer laContext.Send(objc.RegisterName("release"))
	reason := self.calls.keychain.cfString(prompt.Words())
	defer self.calls.keychain.security.cfRelease(reason)

	type answer struct {
		success bool
		code    int64
	}
	answers := make(chan answer, 1)
	// LocalAuthentication calls it once, on a queue of its own
	reply := objc.NewBlock(func(block objc.Block, success bool, laError objc.ID) {
		answered := answer{success: success}
		if laError != 0 {
			answered.code = objc.Send[int64](laError, objc.RegisterName("code"))
		}
		answers <- answered
	})
	defer reply.Release()
	laContext.Send(objc.RegisterName("evaluatePolicy:localizedReason:reply:"),
		int64(darwinLaPolicyDeviceOwnerAuthentication), objc.ID(reason), reply)
	ended := ctx.Done()
	for {
		select {
		case answered := <-answers:
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case answered.success && answered.code == 0:
				return nil
			}
			return sidecar.PersonUnlockLaError(answered.code)
		case <-ended:
			// the dialog goes, and the answer still comes: the context and the block live until then
			laContext.Send(objc.RegisterName("invalidate"))
			ended = nil
		}
	}
}
