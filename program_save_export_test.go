//go:build !ios_extension && !sidecar_http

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
	world := newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	store.saver = world.core
	return &ProgramSaverForTest{saver: world.saver(t)}
}

// NewProgramSaverForTest for the versions that standing saves, a template's.
func NewStandingSaverForTest(t *testing.T, standing *ProgramStanding) *ProgramSaverForTest {
	t.Helper()
	world := newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	standing.saver = world.core
	return &ProgramSaverForTest{saver: world.saver(t)}
}

// Leaves standing nobody to ask.
func StandingWithoutSaverForTest(standing *ProgramStanding) { standing.saver = nil }

// Has a person confirm with their key what store saves where the build saves in a browser, which writes nothing else.
// An app and ur have the person confirm a version before it reaches the store.
func ConfirmProgramSavesForTest(t *testing.T, store *ProgramStore) {
	t.Helper()
	if harnessSavesInBrowser {
		NewProgramSaverForTest(t, store)
	}
}

// ConfirmProgramSavesForTest for the versions that standing saves.
func ConfirmStandingSavesForTest(t *testing.T, standing *ProgramStanding) {
	t.Helper()
	if harnessSavesInBrowser {
		NewStandingSaverForTest(t, standing)
	}
}

// args with the save declared that the version's own way to the store declares: a run's prompt, or a program that the
// person saves.
func (self *ProgramPutArgs) DeclaredForTest() *ProgramPutArgs {
	if self == nil {
		return nil
	}
	declared := *self
	declared.save = HarnessSaveProgram
	if declared.Source == RecordSourceObserved {
		declared.save = harnessSaveRunPrompt
	}
	return &declared
}

func (self *ProgramSaverForTest) Asked() []HarnessSave {
	return self.saver.asked
}

// What happens while the person is asked, before the answer.
func (self *ProgramSaverForTest) Open(open func()) {
	self.saver.open = func(context.Context) { open() }
}

// Open, with the context that the question ends with.
func (self *ProgramSaverForTest) OpenWithin(open func(ctx context.Context)) { self.saver.open = open }

// The person closes the window from now on, until what is answered here is called.
func (self *ProgramSaverForTest) Refuse() (accept func()) {
	answer := self.saver.answer
	self.saver.answer = func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
	return func() { self.saver.answer = answer }
}
