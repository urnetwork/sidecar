//go:build !ios_extension && !sidecar_http

package sidecar

// The one pass over the session entries this Harness wrote itself.

import (
	"bytes"
	"strings"
	"testing"
)

// A session's entries are read again at each model call, and nearly all of them
// were written by this Harness. The one pass that knows such a value must pass
// it on as the rewrite would, and leave to the rewrite whatever that changes.
func TestHarnessPiCompactOnePass(t *testing.T) {
	cases := []struct {
		raw       string
		compacted bool
	}{
		{raw: `null`, compacted: true},
		{raw: `-0`, compacted: true},
		{raw: `1E5`, compacted: true},
		{raw: `12345678901234567890.10`, compacted: true},
		{raw: `""`, compacted: true},
		{raw: `[]`, compacted: true},
		{raw: `{}`, compacted: true},
		{raw: `[[],{},[{}]]`, compacted: true},
		{raw: `"a<b>&c"`, compacted: true},
		{raw: `"line\nand\ttab\r \"quoted\" back\\slash"`, compacted: true},
		{raw: "\"é \U0001f600 \u2028\"", compacted: true},
		{raw: `{"b":1,"a":{"b":[{"b":true},{"b":false}],"c":"b"},"c":["a","a"]}`, compacted: true},
		{raw: `{"a":[{"a":1},{"a":2}],"b":{"a":3}}`, compacted: true},
		{raw: `{"":1," ":2}`, compacted: true},
		{raw: `{"a":1,"b":2,"a":3}`, compacted: false},
		{raw: `{"x":[{"a":1,"a":{"a":2}}]}`, compacted: false},
		{raw: `{"a":1,"\u0061":3}`, compacted: false},
		{raw: `{"a": 1}`, compacted: false},
		{raw: "[1,\n2]", compacted: false},
		{raw: `"\/ \b \f \u001f \u00e9 \u2028 \\u2028"`, compacted: false},
		{raw: "\"\xff\"", compacted: false},
	}
	for _, c := range cases {
		if compacted := harnessPiCompacted([]byte(c.raw)); compacted != c.compacted {
			t.Errorf("%q was found in Pi's form %t", c.raw, compacted)
		}
		rewritten, err := harnessPiRewrite([]byte(c.raw))
		if err != nil {
			t.Fatalf("%q: %v", c.raw, err)
		}
		if c.compacted && string(rewritten) != c.raw {
			t.Errorf("the rewrite turns %q into %q", c.raw, rewritten)
		}
		for _, raw := range []string{c.raw, " " + c.raw + "\n"} {
			got, err := harnessPiCompact([]byte(raw))
			if err != nil || !bytes.Equal(got, rewritten) {
				t.Errorf("%q became %q, wanted %q: %v", raw, got, rewritten, err)
			}
		}
	}
	for _, raw := range []string{``, `{`, `[1,]`, `{"a":1}}`, `"a`, `{"a"}`} {
		if got, err := harnessPiCompact([]byte(raw)); err == nil {
			t.Errorf("%q is not JSON and became %q", raw, got)
		}
	}
	// The value is the caller's own, whichever way it was read.
	raw := []byte(`{"a":1}`)
	got, err := harnessPiCompact(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[2] = 'b'
	if string(got) != `{"a":1}` {
		t.Errorf("a later change to its source changed the value: %q", got)
	}
}

// DUE-29. A value already in Pi's form is read once however deep it is, where the rewrite reads all that is left of it
// anew at each level and allocates there.
func TestHarnessPiCompactReadsDepthOnce(t *testing.T) {
	const depth = 64
	deep := []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth))
	allocated := testing.AllocsPerRun(10, func() {
		if _, err := harnessPiCompact(deep); err != nil {
			t.Fatal(err)
		}
	})
	if depth <= allocated {
		t.Fatalf("%d levels in Pi's form took %v allocations", depth, allocated)
	}
}
