//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// SKL-19. A refusal of a tool's arguments says which one and what it takes, and what is near a name that isn't there.
package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestNearestNames(t *testing.T) {
	names := []string{"family", "club", "house", "lantern", "payments.csv", "notes"}
	for given, want := range map[string][]string{
		"Family": {"family"}, "famly": {"family"}, "payments": {"payments.csv"}, "lanterns": {"lantern"}, "garden": {}, "": {},
	} {
		if near := harnessNearestNames(given, names); !slices.Equal(near, want) {
			t.Errorf("near %q are %q, not %q", given, near, want)
		}
	}
	many := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	if text := harnessListedNames(many); text != `"a", "b", "c", "d", "e", "f", "g", "h" and 2 more` {
		t.Errorf("a long list reads %s", text)
	}
	if text := harnessPlainNames(many[:2]); text != "a and b" {
		t.Errorf("a short list reads %s", text)
	}
	long := []string{strings.Repeat("x", 300), strings.Repeat("y", 300), "z"}
	if text := harnessPlainNames(long); text != long[0]+" and 2 more" {
		t.Errorf("a list of long names has %d bytes", len(text))
	}
}

// Each refusal of an argument names it and what it takes, and never the value it had, but for the name of a repository.
func TestRefusedArgumentsNameTheMember(t *testing.T) {
	const given = "tomorrow-at-noon"
	network := newHarnessTestNetwork()
	network.record = newHarnessTestRecord(network)
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	for _, c := range []struct{ name, args, want string }{
		{name: HarnessToolRecordQuery, args: `{"since":"` + given + `"}`, want: "since: a time is like 2026-12-29T09:12:00-06:00, and a day like 2026-12-29"},
		{name: HarnessToolRecordQuery, args: `{"run":"` + given + `"}`, want: "run takes an id as a tool wrote it"},
		{name: HarnessToolRecordQuery, args: `{"action":"` + given + `"}`, want: "action takes an action's id, 64 hexadecimal digits"},
		{name: HarnessToolRecordQuery, args: `{"kind":"clam"}`, want: "kind takes a record kind's name. The nearest: claim"},
		{name: HarnessToolRecordAppend, args: `{"kind":"claim","expires":"` + given + `"}`, want: "expires: a time is like 2026-12-29T09:12:00-06:00, and a day like 2026-12-29"},
	} {
		_, err := world.call(t, c.name, c.args)
		if !errors.Is(err, errHarnessRecordArgument) || err.Error() != c.want {
			t.Errorf("%s %s answered %v, not %q", c.name, c.args, err, c.want)
		}
	}
	reader := &SearchTrustReader{}
	for want, args := range map[string]*SearchToolArgs{
		"filters.since: a time is like 2026-12-29T09:12:00-06:00, and a day like 2026-12-29": {Query: "x", Filters: &SearchToolFilters{Since: given}},
		"repos: no repository has the name or id \"" + given + `"`:                           {Query: "x", Repos: []string{given}},
		"filters.member takes an id as a tool wrote it":                                      {Query: "x", Filters: &SearchToolFilters{Member: given}},
		"search needs a query, or filters":                                                   {},
		"scope repo and ref need repos":                                                      {Query: "x", Scope: "repo"},
		"include takes spam and trash":                                                       {Query: "x", Include: []string{given}},
	} {
		if _, err := searchToolRequest(args, reader, 10, NewEvsPlaces(&EvsPlacesArgs{}), nil); !errors.Is(err, ErrSearchToolArguments) || err.Error() != want ||
			harnessSearchError(err).Error() != want || !errors.Is(harnessSearchError(err), errHarnessSearchArguments) {
			t.Errorf("search answered %v, not %q", err, want)
		}
	}
	for args, want := range map[string]string{
		`{"connection":"mail","method":"FETCH","path":"/x"}`:          "method takes GET, HEAD, POST, PUT, PATCH and DELETE",
		`{"method":"GET","path":"/x"}`:                                "connection takes a connection's label, as connections_list wrote it",
		`{"connection":"mail","method":"GET","path":"/x","body":{}}`:  "a GET or a HEAD takes no body: give what it asks for in query",
		`{"connection":"mail","method":"GET","path":"/x","since":""}`: serviceCallTakes,
	} {
		if _, err := serviceCallArgumentsOf([]byte(args), DefaultOauthSettings()); !errors.Is(err, ErrServiceToolArgs) || err.Error() != want {
			t.Errorf("service_call %s answered %v, not %q", args, err, want)
		}
	}
	for want, args := range map[string]FileFindArgs{
		"a search of names needs a pattern, as *.md, or a query, words of the name": {Path: "src"},
		"sort takes rank or time":            {Query: "visits", Sort: given},
		"untrusted takes exclude or include": {Query: "visits", Untrusted: given},
		"limit takes 1 or more":              {Query: "visits", Limit: -1},
	} {
		if _, err := findFileNames(t.Context(), args, DefaultFileFindSettings(), testHarnessTime, nil, &fileFindAccess{}); !errors.Is(err, errFileFindOptions) || err.Error() != want {
			t.Errorf("find answered %v, not %q", err, want)
		}
	}
	// the reason a parser gives itself stays, and so does an error that is no refusal
	locked := errors.New("the store is locked")
	if err := refusalNaming(errHarnessRecordArgument, locked, "run", ToolTakesId); err != locked {
		t.Errorf("another error was reworded: %v", err)
	}
	if err := refusalNaming(ErrSearchToolArguments, refusalOfMember(ErrSearchToolArguments, "limit", "1 to 5"), "since", ToolTakesTime); err.Error() != "limit takes 1 to 5" {
		t.Errorf("a named member was renamed: %v", err)
	}
}

// SKL-19. ur's answer to a command that isn't there names the ones that are, and only those that the agent has.
func TestUrNamesTheCommandsThereAre(t *testing.T) {
	all := func(harnessUrCommand) bool { return true }
	for _, c := range []struct {
		words   []string
		offered func(command harnessUrCommand) bool
		want    string
	}{
		{words: []string{"mail", "search", "Aunt Pell"}, offered: all,
			want: "No such command in this run. ur mail has: ur mail list [--unread] [--alias <address>]; ur mail read <id>. ur search <words> looks in files and mail."},
		{words: []string{"mail", "show"}, offered: func(command harnessUrCommand) bool {
			return command.name != "mail list" && command.tool != HarnessToolSearch
		},
			want: "No such command in this run. ur mail has: ur mail read <id>."},
		{words: []string{"serach", "warranty"}, offered: all, want: "No such command in this run. Did you mean ur search <words>?"},
		{words: []string{"mail", "search"}, offered: func(harnessUrCommand) bool { return false }, want: "No such command in this run. Try ur help."},
		{offered: all, want: "No such command in this run. Try ur help."},
	} {
		if text := harnessUrUnknown(c.words, 1024, c.offered); text != c.want {
			t.Errorf("ur %q answers %q, not %q", c.words, text, c.want)
		}
	}
	// the repository that ur mail list shows is taken by ur mail read
	for _, command := range harnessUrCommands() {
		if command.name != "mail read" {
			continue
		}
		shape, _ := readHarnessToolSchemaJSON(harnessMailReadSchema)
		args, err := command.arguments(t.Context(), nil, []string{"202612/x", "--repo", "mailbox"}, nil, compileHarnessToolSchema(shape).taking(command.tool), 1024)
		if err != nil || string(args) != `{"id":"202612/x","repo":"mailbox"}` {
			t.Errorf("ur mail read takes %s, %v", args, err)
		}
	}
}
