//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// Every key a counter refuses with is in the one list that says what helps, and each stands there once: a key that
// the list misses reaches a person as "one of your network's limits".
func TestQuotaRefusalKeysHoldEveryCountersKey(t *testing.T) {
	seen := map[string]bool{}
	for _, refusalKey := range QuotaRefusalKeys {
		if refusalKey.Key == "" || refusalKey.Help == "" || seen[refusalKey.Key] {
			t.Errorf("row %+v is empty or a second one", refusalKey)
		}
		seen[refusalKey.Key] = true
	}
	for familyName, family := range quotaRateFamilies {
		if family.rule.ClassOnly {
			// it only classes a request, which goes on
			continue
		}
		if _, ok := QuotaRefusalKeyOf(family.rule.LimitKey); !ok {
			t.Errorf("%s refuses with %s, which the list does not hold", familyName, family.rule.LimitKey)
		}
	}
}
