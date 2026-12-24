//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A spend check that does not compare with ==.
type testUncomparableSpendCheck struct{ codes []int }

func (self testUncomparableSpendCheck) Spendable(state *AclState, decision *StoredApprovalDecision, action *StoredCanonicalAction, spender Id, pin *bridge.AuthPin, now time.Time) error {
	return nil
}

// A run is verified under a copy of the settings of the sequencer that writes it, so the two are one policy where
// their rules are, wherever the settings lie, and two where a rule differs.
func TestAnAdoptedRunsRulesCompareByValue(t *testing.T) {
	with := func(check AclSpendCheck) *ConfigLogSettings {
		settings := DefaultConfigLogSettings()
		settings.AclSpendCheck = check
		return settings
	}
	installed := with(NewSpendCheck(nil))
	copied := *installed
	copied.SigningKeys = newConfigSigningKeyStore(nil)
	uncomparable := with(testUncomparableSpendCheck{codes: []int{1}})
	for _, one := range []struct {
		name string
		a, b *ConfigLogSettings
		same bool
	}{
		{name: "a copy with a key store of its own", a: installed, b: &copied, same: true},
		{name: "another process's check on the same settings", a: installed, b: with(NewSpendCheck(nil)), same: true},
		{name: "the default", a: installed, b: DefaultConfigLogSettings(), same: true},
		{name: "a check on other settings", a: installed, b: with(NewSpendCheck(&SpendSettings{DecisionSkew: time.Hour}))},
		{name: "no check", a: installed, b: with(nil)},
		{name: "another check", a: installed, b: with(&aclTestSpendCheck{})},
		{name: "none and none", a: with(nil), b: with(nil), same: true},
		{name: "a check that does not compare, at itself", a: uncomparable, b: uncomparable, same: true},
		{name: "a check that does not compare, at another", a: uncomparable, b: with(testUncomparableSpendCheck{codes: []int{1}})},
	} {
		if same := configAdoptPolicyOf(one.a) == configAdoptPolicyOf(one.b); same != one.same {
			t.Errorf("%s: one policy %t, want %t", one.name, same, one.same)
		}
	}
}
