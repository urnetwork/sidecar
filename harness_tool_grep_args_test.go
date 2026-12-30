//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Checks route selection before a grep call can use either file frontend.

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Pi objects keep the file tool's original names, types, and optional fields.
func TestHarnessGrepCommandPiObject(t *testing.T) {
	input := []byte(`{"pattern":"a+","path":"notes","glob":"*.txt","ignoreCase":true,"literal":true,"context":2.5,"limit":7,"previousSessionField":null}`)
	pi, gnu, err := harnessParseGrepCommand(input, defaultRgArgsSettings())
	if err != nil || pi == nil || gnu != nil {
		t.Fatalf("Pi route: %+v, GNU %+v, %v", pi, gnu, err)
	}
	if pi.Pattern != "a+" || pi.Path != "notes" || pi.Glob != "*.txt" || !pi.IgnoreCase || !pi.Literal ||
		pi.Context == nil || *pi.Context != 2.5 || pi.Limit == nil || *pi.Limit != 7 {
		t.Fatalf("Pi fields: %+v", pi)
	}
	for _, input := range []string{"", "{}", "null", `{"path":null}`} {
		pi, gnu, err := harnessParseGrepCommand([]byte(input), defaultRgArgsSettings())
		if err != nil || pi == nil || *pi != (harnessGrepArgs{}) || gnu != nil {
			t.Errorf("%q: Pi %+v, GNU %+v, %v", input, pi, gnu, err)
		}
	}
}

// The GNU encoding budget does not apply to legacy Pi whitespace or ignored members.
func TestHarnessGrepCommandLargePiObject(t *testing.T) {
	bounds := defaultRgArgsSettings()
	legacyByteCount := 6*bounds.MaxArgByteCount + 3*bounds.MaxArgCount + 1025
	for _, input := range []string{
		strings.Repeat(" ", legacyByteCount) + `{"pattern":"literal","path":"notes"}`,
		`{"ignored":{"args":"` + strings.Repeat("x", legacyByteCount) + `"},"pattern":"literal","path":"notes"}`,
	} {
		pi, gnu, err := harnessParseGrepCommand([]byte(input), rgArgsSettings{MaxArgCount: 2, MaxArgByteCount: 5})
		if err != nil || pi == nil || pi.Pattern != "literal" || pi.Path != "notes" || gnu != nil {
			t.Errorf("%d input bytes: Pi %+v, GNU %+v, %v", len(input), pi, gnu, err)
		}
	}
}

// Only the object's own keys select argv, including escaped keys decoded by JSON.
func TestHarnessGrepCommandArgvDiscriminatorScope(t *testing.T) {
	input := []byte(`{"args\"suffix":[{"args":[1,true]}],"pattern":"quoted \"args\" : and [braces]"}`)
	pi, gnu, err := harnessParseGrepCommand(input, defaultRgArgsSettings())
	if err != nil || pi == nil || pi.Pattern != `quoted "args" : and [braces]` || gnu != nil {
		t.Fatalf("nested keys: Pi %+v, GNU %+v, %v", pi, gnu, err)
	}
	input = []byte(`{"pattern":"valid","ignored":[{"x":"} ] \\ \" ,"}],"\u0041rgs":["b","file"]}`)
	pi, gnu, err = harnessParseGrepCommand(input, defaultRgArgsSettings())
	if err == nil || pi != nil || gnu != nil {
		t.Fatalf("mixed object: Pi %+v, GNU %+v, %v", pi, gnu, err)
	}
}

// The sole argv member sends words directly to GNU parsing, without a shell or Pi defaults.
func TestHarnessGrepCommandGnuArgv(t *testing.T) {
	input := []byte(`{"\u0061rgs":["-En","-e","a|aa","--","-notes"]}`)
	pi, gnu, err := harnessParseGrepCommand(input, defaultRgArgsSettings())
	if err != nil || pi != nil || gnu == nil {
		t.Fatalf("Pi %+v, GNU route %+v, %v", pi, gnu, err)
	}
	wantSources := []rgGnuPatternSource{{Kind: rgGnuPatternText, Value: "a|aa"}}
	if gnu.PatternMode != rgGnuExtended || !gnu.LineNumber || !gnu.Hidden || !slices.Equal(gnu.Paths, []string{"-notes"}) ||
		!slices.Equal(gnu.PatternSources, wantSources) {
		t.Fatalf("GNU command: %+v", gnu)
	}
}

// An invalid argv envelope has no callable Pi or GNU result, regardless of member order.
func TestHarnessGrepCommandRejectsMixedOrMalformedArgv(t *testing.T) {
	for _, input := range []string{
		`["a","file"]`,
		`{"args":["a","file"],"args":["b","file"]}`,
		`{"args":["a","file"],"pattern":"a"}`,
		`{"pattern":"a","args":["a","file"]}`,
		`{"args":["a","file"],"unused":true}`,
		`{"Args":["a","file"]}`,
		`{"args":null}`,
		`{"args":{}}`,
		`{"args":["a",null]}`,
		`{"args":["a",4]}`,
		`{"args":["a","file"]} {}`,
		`{"args":["a"]}`,
		`{"args":[]}`,
	} {
		pi, gnu, err := harnessParseGrepCommand([]byte(input), defaultRgArgsSettings())
		if err == nil || pi != nil || gnu != nil {
			t.Errorf("%q: Pi %+v, GNU %+v, %v", input, pi, gnu, err)
		}
	}
}

// Both the JSON array and its decoded argument bytes have explicit limits.
func TestHarnessGrepCommandArgvLimits(t *testing.T) {
	input := []byte(`{"args":["a","\u0066ile"]}`)
	for _, c := range []struct {
		limits rgArgsSettings
		want   string
	}{
		{limits: rgArgsSettings{MaxArgCount: 2, MaxArgByteCount: 5}},
		{limits: rgArgsSettings{MaxArgCount: 1, MaxArgByteCount: 5}, want: "argument count limit"},
		{limits: rgArgsSettings{MaxArgCount: 2, MaxArgByteCount: 4}, want: "exceed 4 bytes"},
	} {
		pi, gnu, err := harnessParseGrepCommand(input, c.limits)
		if c.want == "" {
			if err != nil || pi != nil || gnu == nil {
				t.Errorf("limits %+v: Pi %+v, GNU %+v, %v", c.limits, pi, gnu, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) || pi != nil || gnu != nil {
			t.Errorf("limits %+v: Pi %+v, GNU %+v, want %q, got %v", c.limits, pi, gnu, c.want, err)
		}
	}
}

// The supplied raw limit is checked as soon as the top-level argv key is recognized.
func TestHarnessGrepCommandArgvEncodedLimit(t *testing.T) {
	limits := rgArgsSettings{MaxArgCount: 2, MaxArgByteCount: 5}
	rawLimit := 6*limits.MaxArgByteCount + 3*limits.MaxArgCount + 1024
	const envelope = `{"args":["a","file"]}`
	exact := envelope + strings.Repeat(" ", rawLimit-len(envelope))
	pi, gnu, err := harnessParseGrepCommand([]byte(exact), limits)
	if err != nil || pi != nil || gnu == nil {
		t.Fatalf("exact encoded limit: Pi %+v, GNU %+v, %v", pi, gnu, err)
	}
	for _, oversize := range []string{
		exact + " ",
		`{"\u0061rgs":[` + strings.Repeat(" ", rawLimit) + "malformed",
		`{"pattern":"valid","ignored":"` + strings.Repeat("x", rawLimit) + `","args":["a","file"]}`,
	} {
		pi, gnu, err := harnessParseGrepCommand([]byte(oversize), limits)
		if err == nil || !strings.Contains(err.Error(), "JSON byte limit") || pi != nil || gnu != nil {
			t.Errorf("oversize envelope: Pi %+v, GNU %+v, %v", pi, gnu, err)
		}
	}
}

// grep's two ways at once, by the declaration that takes words and by Pi's own. Where both say the same search it goes on;
// where they differ nothing is searched, and both are named.
func TestHarnessGrepReadsBothWaysAtOnce(t *testing.T) {
	const differ = `"args" and "pattern" say two searches.`
	testToolReadings(t, NewToolArguments("grep", []byte(harnessGnuGrepSchema), true), []testToolReading{
		{args: `{"args":["-i","\"Aunt Pell\""],"path":"/evs/family/","pattern":"Aunt Pell"}`,
			want: `{"args":["-r","-i","Aunt Pell","/evs/family/"]}`, note: `"pattern" and "path" as words of "args"`},
		{args: `{"args":["-rn","plum","notes"],"pattern":"plum","path":"notes/"}`, want: `{"args":["-rn","plum","notes"]}`, note: `"pattern" and "path"`},
		{args: `{"args":["-i"],"pattern":"plum|pear","path":"notes"}`, want: `{"args":["-r","-e","plum|pear","-E","-i","notes"]}`, note: `"pattern" and "path"`},
		{args: `{"args":["-iF"],"pattern":"plum","literal":false,"glob":""}`, want: `{"args":["-r","-e","plum","-iF","."]}`, note: `"pattern" and "path"`},
		{args: `{"args":["-F","absent","notes.txt"],"pattern":"a+b","path":"notes.txt"}`, refused: differ},
		{args: `{"args":["-e","a","-e","b"],"pattern":"a"}`, refused: differ},
		// one word beside a pattern is the path, where it can be one, and else another search
		{args: `{"args":["-n","/evs/family"],"pattern":"plum"}`, want: `{"args":["-e","plum","-E","-n","/evs/family"]}`, note: `"pattern" and "path"`},
		{args: `{"args":["-o","train [0-9]{1,2}:[0-9]{2}"],"pattern":"plum"}`, refused: differ},
		{args: `{"args":["-F","a+b","notes.txt"],"pattern":"a+b","path":"other.txt"}`, refused: `"args" and "path" say two searches.`},
		{args: `{"args":["a+b"],"pattern":"a+b","glob":"*.md"}`, refused: `"args" and "glob" both say how to search.`},
		// a command line in one text is its words, and a text that may be a pattern is one
		{args: `{"args":"-rn \"Aunt Pell\" /evs/family"}`, want: `{"args":["-rn","Aunt Pell","/evs/family"]}`, note: `"args" as the words of its line`},
		{args: `{"args":"Aunt Pell"}`, want: `{"args":["Aunt Pell"]}`, note: `"args" as a list of one`},
		{args: `{"args":"-n \"\\\\bPell\" /evs"}`, want: `{"args":["-n \"\\\\bPell\" /evs"]}`, note: `"args" as a list of one`},
		// words alone stay as they are, a quote inside one too
		{args: `{"args":["-F","\"Aunt Pell\"","notes.txt"]}`},
		{args: `{"pattern":"\"Aunt Pell\"","path":"notes.txt"}`},
	})
	testToolReadings(t, NewToolArguments("grep", []byte(harnessGrepSchema), true), []testToolReading{
		{args: `{"args":["-i","\"Aunt Pell\""],"path":"family","pattern":"Aunt Pell"}`, want: `{"pattern":"Aunt Pell","path":"family","ignoreCase":true}`, note: `"args" as "pattern"`},
		{args: `{"args":["-l","plum"],"pattern":"plum"}`, refused: `"args" says more than "pattern" and "path" do`},
		{args: `{"args":["-F","absent","notes.txt"],"pattern":"a+b"}`, refused: differ},
	})
}
