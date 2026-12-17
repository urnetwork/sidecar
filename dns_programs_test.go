//go:build !ios_extension

package sidecar

import "testing"

// A share label is a fixed member hash. Even a hash that spells a brand
// must not go to a review queue. Nobody may claim the same label as an
// alias or Team scope, or use a malformed hash as an ordinary host.
func TestScreenHostPassesShareHost(t *testing.T) {
	for _, facts := range []*ScreenFacts{nil, {}, {ScopeLabels: []string{"design"}}} {
		for _, label := range []string{"programs-xzc4wjqf", "programs-paypalab", "programs-234567ab"} {
			if got := ScreenHost(label, facts); got != ScreenVerdictAllow {
				t.Errorf("share label %q got %s", label, got)
			}
			if got := ScreenName(label, facts); got != ScreenVerdictDeny {
				t.Errorf("share label as a name got %s", got)
			}
		}
		for _, label := range []string{"programs-x", "programs-xzc4wjqfa", "programs-xzc0wjqf", "programs-Xzc4wjqf", "programs-xzc4wjqf.design"} {
			if ScreenHost(label, facts) != ScreenVerdictDeny || ScreenName(label, facts) != ScreenVerdictDeny {
				t.Errorf("permitted a malformed share owner %q", label)
			}
		}
	}
	if ScreenHost("programs", &ScreenFacts{}) != ScreenVerdictAllow || ScreenHost("my-programs-xzc4wjqf", &ScreenFacts{}) != ScreenVerdictAllow {
		t.Fatal("reserved an unrelated host")
	}
}
