//go:build !ios_extension

// Keep fixed share hosts distinct from ordinary DNS labels and invalid member names.
package sidecar

import "testing"

// A share label is a fixed member hash. Even a hash that spells a brand
// must not go to a review queue. Nobody may claim the same label as an
// alias or Team scope, or use a malformed hash as an ordinary host.
func TestScreenHostPassesShareHost(t *testing.T) {
	for _, facts := range []*ScreenFacts{nil, {}, {ScopeLabels: []string{"design"}}} {
		for _, label := range []string{"programs-xzc4wjqf", "programs-paypalab", "programs-234567ab", "programs-vcuv4wxkisxwrjl67ezadrtdee"} {
			if got := ScreenHost(label, facts); got != ScreenVerdictAllow {
				t.Errorf("share label %q got %s", label, got)
			}
			if got := ScreenName(label, facts); got != ScreenVerdictDeny {
				t.Errorf("share label as a name got %s", got)
			}
		}
		for _, label := range []string{"programs-x", "programs-xzc4wjqfa", "programs-vcuv4wxkisxwrjl67ezadrtde", "programs-vcuv4wxkisxwrjl67ezadrtdeea", "programs-xzc0wjqf", "programs-Xzc4wjqf", "programs-xzc4wjqf.design"} {
			if ScreenHost(label, facts) != ScreenVerdictDeny || ScreenName(label, facts) != ScreenVerdictDeny {
				t.Errorf("permitted a malformed share owner %q", label)
			}
		}
	}
	if ScreenHost("programs", &ScreenFacts{}) != ScreenVerdictAllow || ScreenHost("my-programs-xzc4wjqf", &ScreenFacts{}) != ScreenVerdictAllow {
		t.Fatal("reserved an unrelated host")
	}
}

// A complete relative host contains the hash and at most one Team
// scope. Public zone suffixes and malformed scopes belong elsewhere.
func TestProgramShareHostGrammar(t *testing.T) {
	const first = "programs-xzc4wjqf"
	for _, expected := range []string{"", "design", "north-2"} {
		host := first
		if expected != "" {
			host += "." + expected
		}
		if label, scope, ok := ParseProgramShareHost(host); !ok || label != first || scope != expected {
			t.Errorf("wrong parts for %q", host)
		}
	}
	for _, host := range []string{"programs-x", first + ".", first + "..", first + ".design.team", first + "." + first, first + "._service", "x." + first, first + ".-scope"} {
		if _, _, ok := ParseProgramShareHost(host); ok {
			t.Errorf("accepted %q", host)
		}
	}
}
