//go:build !ios_extension && !sidecar_http

// The calendar tools' schemas (DESIGN-COMPUTE §23.8; MAILCAL-M13-05): each byte for byte its golden in
// testdata/calendar/tools/, calendar_list's and calendar_add's §23.8's own, and the four tools registered for the local
// and enclave profiles (MAILCAL-M14-01), built into sidecar. And what a Sidecar's tools match a change's text with.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

var updateCalendarToolGoldens = flag.Bool("update-calendar-tool-goldens", false, "rewrite testdata/calendar/tools/")

// A Sidecar whose credentials can't be read gives its calendar tools no matcher, which holds the secret rule, and never
// one that matches nothing.
func TestCalendarToolsWithoutCredentialsHoldTheSecretRule(t *testing.T) {
	tools, err := newSidecarCalendarTools(&Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := tools.secrets()
	if !errors.Is(err, ErrSidecarNoIdentity) || secrets != nil || !SafetySecretHolds("Lunch", secrets) {
		t.Fatalf("a Sidecar with no credentials to read answers the matcher %v (%v)", secrets, err)
	}
}

// Each schema is valid JSON whose indented form is its golden; calendar_add's limits are §23.8's.
func TestCalendarToolSchemasGolden(t *testing.T) {
	for name, schema := range map[string][]byte{
		CalendarToolList:   calendarListSchema,
		CalendarToolAdd:    calendarAddSchema,
		CalendarToolUpdate: calendarUpdateSchema,
		CalendarToolDelete: calendarDeleteSchema,
	} {
		var indented bytes.Buffer
		if err := json.Indent(&indented, schema, "", "  "); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		indented.WriteByte('\n')
		path := filepath.Join("testdata", "calendar", "tools", name+".json")
		if *updateCalendarToolGoldens {
			if err := os.WriteFile(path, indented.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		golden, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update-calendar-tool-goldens)", name, err)
		}
		if !bytes.Equal(golden, indented.Bytes()) {
			t.Errorf("%s's schema is not its golden", name)
		}
	}
	add := map[string]any{}
	if err := json.Unmarshal(calendarAddSchema, &add); err != nil {
		t.Fatal(err)
	}
	events := add["properties"].(map[string]any)["events"].(map[string]any)
	if events["maxItems"].(float64) != 20 || events["minItems"].(float64) != 1 {
		t.Errorf("calendar_add's events: %+v", events)
	}
	for _, name := range []string{CalendarToolList, CalendarToolAdd, CalendarToolUpdate, CalendarToolDelete} {
		spec, ok := harnessToolSpecs[name]
		if !ok || !spec.BuiltIn || !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}) {
			t.Errorf("%s's registration: %+v", name, spec)
		}
	}
}
