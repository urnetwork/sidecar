//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// SHL-23. The call that an answer gives where a sed fitted nothing does to the file what was meant, to the byte, and run once
// more it changes nothing.
func TestTheCallForASedThatFitsNothingDoesWhatWasMeant(t *testing.T) {
	const text = "# Oil\\n\\n- Fill the lamp\\n- Buy oars [new]\\n- Mend the Net\\n"
	run := sidecar.RunCopiesScriptForTest(t)
	for _, one := range []struct{ script, why, want string }{
		{`sed -i 's/- Fill the  lamp//' /evs/house/oil.md`, "line 3 of /evs/house/oil.md differs from your pattern only in white space", "# Oil\n\n- Buy oars [new]\n- Mend the Net\n"},
		{`sed -i '/- Fill  the lamp/d' /evs/house/oil.md`, "line 3 of /evs/house/oil.md differs from your pattern only in white space", "# Oil\n\n- Buy oars [new]\n- Mend the Net\n"},
		{`sed -i -e 's|mend the net|sell it|' /evs/house/oil.md`, "line 5 of /evs/house/oil.md differs from your pattern only in large and small letters", "# Oil\n\n- Fill the lamp\n- Buy oars [new]\n- sell it\n"},
		{`sed -i '/^- Buy oars [new]$/d' /evs/house/oil.md`, "line 4 of /evs/house/oil.md has your pattern letter for letter, but [ means something else in a pattern", "# Oil\n\n- Fill the lamp\n- Mend the Net\n"},
	} {
		run(`printf '` + text + `' > /evs/house/oil.md`)
		answer, _ := run(one.script)
		_, rest, isGiven := strings.Cut(answer, ": sed -i ")
		call, _, _ := strings.Cut(rest, "\n")
		if !isGiven || !strings.Contains(answer, "[sidecar] Nothing was changed: "+one.why+": ") {
			t.Errorf("%s: %s", one.script, answer)
			continue
		}
		for range 2 {
			run("sed -i " + call)
			if got, _ := run(`printf '` + strings.ReplaceAll(one.want, "\n", `\n`) + `' > /tmp/want.md; cmp /tmp/want.md /evs/house/oil.md && echo the same`); !strings.HasPrefix(got, "the same\n") {
				t.Errorf("%s, then sed -i %s: %s", one.script, call, got)
			}
		}
	}
}
