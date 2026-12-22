//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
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
		{`null`, true},
		{`-0`, true},
		{`1E5`, true},
		{`12345678901234567890.10`, true},
		{`""`, true},
		{`[]`, true},
		{`{}`, true},
		{`[[],{},[{}]]`, true},
		{`"a<b>&c"`, true},
		{`"line\nand\ttab\r \"quoted\" back\\slash"`, true},
		{"\"é \U0001f600 \u2028\"", true},
		{`{"b":1,"a":{"b":[{"b":true},{"b":false}],"c":"b"},"c":["a","a"]}`, true},
		{`{"a":[{"a":1},{"a":2}],"b":{"a":3}}`, true},
		{`{"":1," ":2}`, true},
		{`{"a":1,"b":2,"a":3}`, false},
		{`{"x":[{"a":1,"a":{"a":2}}]}`, false},
		{`{"a":1,"\u0061":3}`, false},
		{`{"a": 1}`, false},
		{"[1,\n2]", false},
		{`"\/ \b \f \u001f \u00e9 \u2028 \\u2028"`, false},
		{"\"\xff\"", false},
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
