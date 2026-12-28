//go:build js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A browser writes nothing of the member's config that the person did not confirm: not a save that nobody declared, not
// one that doesn't say what it does, not one with nobody to ask, and not one whose window the person has no key for or closes. The same save, confirmed, is
// written, so what refuses is the person's missing answer.
func TestHarnessConfigSaveInABrowserTakesThePerson(t *testing.T) {
	member := newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	person := member.saver(t)
	key := person.key
	closes := func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person closed the window") }
	for _, test := range []struct {
		name   string
		args   *MemberHarnessConfigUpdateArgs
		saver  *Sidecar
		key    *testPresenceKey
		answer SidecarPresenceCheck
		want   error
		asked  []HarnessSave
	}{
		{name: "nobody declared it", args: testMemberConfigConfirmed, saver: member.core, key: key, want: ErrHarnessConfigRefused},
		{name: "nothing says what it does", args: testMemberConfigConfirmed.of(&harnessSaving{save: HarnessSaveModels}), saver: member.core, key: key,
			want: ErrHarnessConfigRefused},
		{name: "nobody to ask", args: testMemberConfigDeclared, key: key, want: ErrSidecarActPresence},
		{name: "no key", args: testMemberConfigDeclared, saver: member.core, want: ErrSidecarActPresence},
		{name: "the window closed", args: testMemberConfigDeclared, saver: member.core, key: key, answer: closes, want: ErrSidecarActPresence, asked: []HarnessSave{HarnessSaveModels}},
		{name: "confirmed", args: testMemberConfigDeclared, saver: member.core, key: key, asked: []HarnessSave{HarnessSaveModels}},
	} {
		world := newTestMemberConfigWorldOf(t, test.saver)
		world.vault.put(world.laptop, []byte(`{"version":1}`))
		person.key, person.answer, person.asked = test.key, test.answer, nil
		_, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, test.args, func(key *HarnessModelsKey) error {
			key.TeeOnly = true
			return nil
		})
		if !errors.Is(err, test.want) || (world.vault.writeCount == 1) != (test.want == nil) || !slices.Equal(person.asked, test.asked) {
			t.Errorf("%s: %v, %d writes, asked %v", test.name, err, world.vault.writeCount, person.asked)
		}
	}
}
