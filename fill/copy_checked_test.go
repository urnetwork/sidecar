package fill

import (
	"slices"
	"testing"
	"time"
)

// A helper fills below the root for a day after the app checked its addresses, or the person saved the login, and then not
// until the app checks again. Sites elsewhere stay, and so does everything where the root isn't known.
func TestACopyLeavesOutWhatWasNotCheckedForADay(t *testing.T) {
	const below, outside = "https://shop.ravenwood.root.example", "https://shop.example"
	now := time.UnixMilli(1_900_000_000_000)
	copyOf := func(root string, checked time.Time, updated time.Time) *Copy {
		return &Copy{Root: root, Checked: checked.UnixMilli(), Logins: []*Login{
			{Id: Id{1}, Origins: []string{below, outside}, Updated: updated.UnixMilli(), Passkey: &LoginPasskey{RpId: "ravenwood.root.example"}},
			{Id: Id{2}, Origins: []string{outside}, Updated: updated.UnixMilli(), Passkey: &LoginPasskey{RpId: "shop.example"}},
		}}
	}
	long := now.Add(-30 * CheckedMaxAge)
	for name, c := range map[string]struct {
		root    string
		checked time.Time
		updated time.Time
		stays   bool
	}{
		"checked just now":              {"root.example", now, long, true},
		"checked within a day":          {"root.example", now.Add(-CheckedMaxAge + time.Minute), long, true},
		"checked a day ago":             {"root.example", now.Add(-CheckedMaxAge), long, false},
		"never checked":                 {"root.example", time.UnixMilli(0), long, false},
		"saved since":                   {"root.example", long, now.Add(-time.Hour), true},
		"sealed by a clock a bit ahead": {"root.example", now.Add(time.Minute), long, true},
		"checked in another year":       {"root.example", now.Add(400 * CheckedMaxAge), long, false},
		"no root":                       {"", long, long, true},
	} {
		contents := copyOf(c.root, c.checked, c.updated)
		contents.LeaveOutUnchecked(now)
		first, second := contents.Logins[0], contents.Logins[1]
		want := []string{outside}
		if c.stays {
			want = []string{below, outside}
		}
		if !slices.Equal(first.Origins, want) || (first.Passkey != nil) != c.stays {
			t.Errorf("%s: fills at %q, with its passkey %t", name, first.Origins, first.Passkey != nil)
		}
		if !slices.Equal(second.Origins, []string{outside}) || second.Passkey == nil {
			t.Errorf("%s: a login elsewhere lost something: %q", name, second.Origins)
		}
	}
	if login := (&Login{Origins: []string{"https://root.example.shop.example", "https://aroot.example"}}); login.Below("root.example") || login.Below("") {
		t.Error("a host that only looks like one below the root is taken for one")
	}
}
