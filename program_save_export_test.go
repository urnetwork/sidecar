//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person at the passkey of a browser that saves programs.
type ProgramSaverForTest struct{ saver *testHarnessSaver }

// Has store's versions take a person's presence, as a browser's do. The key and its member are another test network's:
// a store asks its device for the answer alone.
func NewProgramSaverForTest(t *testing.T, store *ProgramStore) *ProgramSaverForTest {
	t.Helper()
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	store.saver = world.core
	return &ProgramSaverForTest{saver: saver}
}

func (self *ProgramSaverForTest) Asked() []HarnessSave {
	return self.saver.asked
}

// What happens while the person is asked, before the answer.
func (self *ProgramSaverForTest) Open(open func()) {
	self.saver.open = func(context.Context) { open() }
}

// The person closes the window from now on, until what is answered here is called.
func (self *ProgramSaverForTest) Refuse() (accept func()) {
	answer := self.saver.answer
	self.saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
	return func() { self.saver.answer = answer }
}
