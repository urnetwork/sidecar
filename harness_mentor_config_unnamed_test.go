//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The mentors as a device reads them out of its member's config in the vault (Sidecar.HarnessMentors).

import (
	"errors"
	"testing"
)

// A person who named no mentor reads that at `ur harness mentor`, as before a run starts with none: the answer was that the
// config does not read. One that does not read is still told as such.
func TestHarnessMentorsOfAConfigThatNamesNone(t *testing.T) {
	for _, one := range []struct {
		config  string
		refused bool
	}{
		{config: `{"version":1,"instructions":"Be brief."}`},
		{config: `{"version":1,"default_mentor":3}`, refused: true},
	} {
		mentors, err := newTestSafetyApprovalWorld(t, one.config).core.HarnessMentors(t.Context())
		if errors.Is(err, ErrHarnessConfigUnreadable) != one.refused || (mentors == nil) != one.refused {
			t.Fatalf("the mentors of %s read as %+v, %v", one.config, mentors, err)
		}
		if mentors != nil && (mentors.Default != "" || len(mentors.Agents) != 0) {
			t.Errorf("the mentors of %s are %+v", one.config, mentors)
		}
	}
}
