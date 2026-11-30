//go:build !ios_extension && !sidecar_http

// service_call's rules (DESIGN-COMPUTE §25.4, §25.10; CONN-M13-03): on Google's and Microsoft's definitions as the
// fixtures write them, a refused rule wins over every other, a typed rule owns every method on its paths, reads
// included, the defaults class what no rule names, and Graph's paths match whatever their case.

package sidecar_test

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The calendar's typed tools, which the fixtures' typed rules name.
var testServiceCalendarTools = []string{"calendar_list", "calendar_add", "calendar_update", "calendar_delete"}

// The class definition gives method on path, canonicalized first as service_call does.
func testServiceClassify(t *testing.T, definition *sidecar.ServiceDefinition, method string, path string) *sidecar.ServiceClassification {
	t.Helper()
	canonical, err := sidecar.ServiceCanonicalPath(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	classification, err := definition.Classify(method, canonical)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return classification
}

// A refused rule wins over every other that matches: Google's watch paths, channels/stop, acl and batch under its
// typed /calendar/v3/, and Microsoft's subscriptions, calendarPermissions and permissions under its typed calendars.
func TestServiceRulesRefusedWins(t *testing.T) {
	google := testServiceDefinition(t, "google")
	for _, call := range []struct{ method, path string }{
		{method: "POST", path: "/calendar/v3/calendars/primary/events/watch"},
		{method: "POST", path: "/calendar/v3/users/me/calendarList/watch"},
		{method: "POST", path: "/calendar/v3/channels/stop"},
		{method: "GET", path: "/calendar/v3/calendars/primary/acl"},
		{method: "POST", path: "/calendar/v3/calendars/primary/acl/watch"},
		{method: "DELETE", path: "/calendar/v3/calendars/primary/acl/user:someone@mail.example"},
		{method: "POST", path: "/batch/calendar/v3"},
	} {
		if classification := testServiceClassify(t, google, call.method, call.path); classification.Class != sidecar.ServiceRuleRefused || classification.Feature != "" {
			t.Errorf("google %s %s: %+v, want refused", call.method, call.path, classification)
		}
	}
	microsoft := testServiceDefinition(t, "microsoft")
	for _, call := range []struct{ method, path string }{
		{method: "POST", path: "/v1.0/subscriptions"},
		{method: "PATCH", path: "/v1.0/subscriptions/0000"},
		{method: "GET", path: "/v1.0/me/calendars/AAA/calendarPermissions"},
		{method: "POST", path: "/v1.0/users/0000/calendar/calendarPermissions"},
		{method: "POST", path: "/v1.0/me/drive/items/AAA/permissions"},
		{method: "POST", path: "/v1.0/$batch"},
	} {
		if classification := testServiceClassify(t, microsoft, call.method, call.path); classification.Class != sidecar.ServiceRuleRefused {
			t.Errorf("microsoft %s %s: %+v, want refused", call.method, call.path, classification)
		}
	}

	// whatever order the definition writes them in: a send rule written first over the same path loses to refused
	reordered, err := sidecar.ParseServiceDefinition(testServiceDefinitionEdit(t, "google", func(members map[string]any) {
		members["rules"] = []any{
			map[string]any{"class": "send", "path": "/gmail/v1/**", "feature": "calendar"},
			map[string]any{"class": "write", "methods": []any{"POST"}, "path": "/gmail/v1/users/*/drafts", "feature": "calendar"},
			map[string]any{"class": "refused", "path": "/gmail/v1/users/*/settings/**"},
		}
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if classification := testServiceClassify(t, reordered, "PUT", "/gmail/v1/users/me/settings/forwardingAddresses"); classification.Class != sidecar.ServiceRuleRefused {
		t.Errorf("a refused rule written last: %+v", classification)
	}
	// and no broader rule makes a send a write: the strictest class among those that match
	if classification := testServiceClassify(t, reordered, "POST", "/gmail/v1/users/me/drafts"); classification.Class != sidecar.ServiceRuleSend || !classification.Ruled {
		t.Errorf("a write rule inside a send rule's paths: %+v, want send", classification)
	}
	// a definition built by hand, whose rules were never compiled, refuses every call rather than skip a refused rule
	unchecked := &sidecar.ServiceDefinition{Rules: []*sidecar.ServiceRule{{Class: sidecar.ServiceRuleRefused, Path: "/**"}}}
	if classification, err := unchecked.Classify("GET", "/calendar/v3"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Errorf("a definition whose rules were never checked: %+v, %v", classification, err)
	}
}

// A typed rule owns every method on its paths, a GET among them, so service_call refuses each naming the tools.
func TestServiceRulesTypedForEveryMethod(t *testing.T) {
	google := testServiceDefinition(t, "google")
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		for _, path := range []string{"/calendar/v3/calendars/primary/events", "/calendar/v3/users/me/calendarList", "/calendar/v3"} {
			classification := testServiceClassify(t, google, method, path)
			if classification.Class != sidecar.ServiceRuleTyped || classification.Feature != "calendar" ||
				!slices.Equal(classification.Tools, testServiceCalendarTools) || !classification.Ruled {
				t.Errorf("google %s %s: %+v, want typed to the calendar tools", method, path, classification)
			}
		}
	}
	microsoft := testServiceDefinition(t, "microsoft")
	for _, call := range []struct{ method, path string }{
		{method: "GET", path: "/v1.0/me/events"},
		{method: "GET", path: "/v1.0/me/calendarView"},
		{method: "POST", path: "/v1.0/me/calendars/AAA/events"},
		{method: "POST", path: "/v1.0/me/events/AAA/accept"},
		{method: "POST", path: "/v1.0/me/events/AAA/decline"},
		{method: "GET", path: "/v1.0/me/calendarGroups"},
		{method: "DELETE", path: "/v1.0/users/0000/calendar/events/AAA"},
		{method: "GET", path: "/beta/users/0000/calendarView"},
	} {
		classification := testServiceClassify(t, microsoft, call.method, call.path)
		if classification.Class != sidecar.ServiceRuleTyped || !slices.Equal(classification.Tools, testServiceCalendarTools) {
			t.Errorf("microsoft %s %s: %+v, want typed", call.method, call.path, classification)
		}
	}
}

// A GET or HEAD no rule names is read; any other method no rule names is send, which in a tainted run goes to the
// person; a person's own definition has the defaults alone.
func TestServiceRulesDefaults(t *testing.T) {
	google := testServiceDefinition(t, "google")
	for _, call := range []struct {
		method string
		path   string
		class  sidecar.ServiceRuleClass
	}{
		{method: "GET", path: "/drive/v3/files", class: sidecar.ServiceRuleRead},
		{method: "HEAD", path: "/drive/v3/files/AAA", class: sidecar.ServiceRuleRead},
		{method: "POST", path: "/gmail/v1/users/me/messages/send", class: sidecar.ServiceRuleSend},
		{method: "PUT", path: "/drive/v3/files/AAA", class: sidecar.ServiceRuleSend},
		{method: "PATCH", path: "/tasks/v1/lists/AAA", class: sidecar.ServiceRuleSend},
		{method: "DELETE", path: "/drive/v3/files/AAA", class: sidecar.ServiceRuleSend},
	} {
		classification := testServiceClassify(t, google, call.method, call.path)
		if classification.Class != call.class || classification.Ruled || classification.Feature != "" {
			t.Errorf("%s %s: %+v, want the default %s", call.method, call.path, classification, call.class)
		}
	}
	if _, err := google.Classify("OPTIONS", "/drive/v3/files"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Errorf("a method service_call does not take: %v", err)
	}
	if _, err := google.Classify("GET", "/drive/v3/files/a%7eb"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeInvalidPath {
		t.Errorf("a path that is not canonical: %v", err)
	}
	if _, err := google.Classify("GET", "/calendar/v3/../drive/v3"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeInvalidPath {
		t.Errorf("a dot segment: %v", err)
	}
}

// Graph's paths match whatever their case, so a typed or refused path written in another case is still typed or
// refused; Google's, case-sensitive, match only as written.
func TestServiceRulesGraphCaseFolded(t *testing.T) {
	microsoft := testServiceDefinition(t, "microsoft")
	for _, call := range []struct {
		method string
		path   string
		class  sidecar.ServiceRuleClass
	}{
		{method: "GET", path: "/v1.0/ME/CALENDARVIEW", class: sidecar.ServiceRuleTyped},
		{method: "GET", path: "/v1.0/Me/calendarview", class: sidecar.ServiceRuleTyped},
		{method: "POST", path: "/V1.0/Users/0000/Events", class: sidecar.ServiceRuleTyped},
		{method: "POST", path: "/v1.0/SUBSCRIPTIONS", class: sidecar.ServiceRuleRefused},
		{method: "GET", path: "/v1.0/me/Calendars/AAA/CalendarPermissions", class: sidecar.ServiceRuleRefused},
		{method: "POST", path: "/v1.0/$BATCH", class: sidecar.ServiceRuleRefused},
	} {
		if classification := testServiceClassify(t, microsoft, call.method, call.path); classification.Class != call.class {
			t.Errorf("microsoft %s %s: %+v, want %s", call.method, call.path, classification, call.class)
		}
	}
	google := testServiceDefinition(t, "google")
	if classification := testServiceClassify(t, google, "GET", "/Calendar/V3/calendars/primary/events"); classification.Class != sidecar.ServiceRuleRead || classification.Ruled {
		t.Errorf("google's paths are case-sensitive: %+v", classification)
	}
}
