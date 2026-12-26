//go:build !ios_extension && !sidecar_http

package sidecar

// The mentors a member's config names (harness_mentor_config.go).

import (
	"errors"
	"testing"
)

// PICK-16. Somebody who chose no mentor reads as that, whether they have a config or not. Only a file or a key that does
// not read is refused, and a run then has no mentor either.
func TestReadHarnessMentors(t *testing.T) {
	for _, one := range []struct {
		name     string
		source   MemberHarnessConfigSource
		config   string
		model    string
		agents   int
		refused  bool
		starting bool
	}{
		{name: "no config", source: MemberHarnessConfigSourceMissing},
		{name: "a config with no mentor", source: MemberHarnessConfigSourceFile, config: `{"version":1,"instructions":"Be brief."}`},
		{name: "a default", source: MemberHarnessConfigSourceFile, config: `{"version":1,"default_mentor":"big"}`, model: "big", starting: true},
		{name: "an agent's own", source: MemberHarnessConfigSourceFile, config: `{"version":1,"agent_mentors":{"desk":{"model":"big"}}}`, agents: 1, starting: true},
		{name: "a file that does not read", source: MemberHarnessConfigSourceUnreadable, refused: true},
		{name: "a default that is no name", source: MemberHarnessConfigSourceFile, config: `{"version":1,"default_mentor":3}`, refused: true},
		{name: "agents that are no choices", source: MemberHarnessConfigSourceFile, config: `{"version":1,"default_mentor":"big","agent_mentors":"desk"}`, refused: true},
	} {
		config := &MemberHarnessConfigRead{Source: one.source}
		if one.config != "" {
			config.data = []byte(one.config)
			object, err := parseHarnessConfig(config.data, DefaultModelsKeySettings())
			if err != nil {
				t.Fatalf("%s: %v", one.name, err)
			}
			config.object = object
		}
		settings, err := readHarnessMentors(config)
		if errors.Is(err, ErrHarnessConfigUnreadable) != one.refused || (settings == nil) != one.refused {
			t.Errorf("%s reads as %+v: %v", one.name, settings, err)
		} else if settings != nil && (settings.model != one.model || len(settings.agents) != one.agents) {
			t.Errorf("%s reads as %+v", one.name, settings)
		}
		if starts := harnessMentorFromConfig(config); (starts != nil) != one.starting {
			t.Errorf("a run under %s starts with %+v", one.name, starts)
		}
	}
	if _, err := readHarnessMentors(nil); !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Errorf("no read at all: %v", err)
	}
}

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
