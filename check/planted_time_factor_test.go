//go:build sidecar_check

// The real-time rule and sidecartest's time factor (S-GOV-3, QD-1673): a guard may be as long as the factor makes it,
// and scaling a wait changes nothing else. A sleep, or a timer whose firing is the pass, fails the rule whatever its
// length, so the factor is no way around it. A helper that started the timer itself would hide it from the rule, which
// reads time's own functions, so the factor gives a duration and never a channel.

package check

import (
	"testing"
)

// A test file of the root package's external tests, with sidecartest and body inside its one test.
func plantedScaledTestFile(body string) string {
	return "package sidecar_test\n\nimport (\n\t\"context\"\n\t\"testing\"\n\t\"time\"\n\n\t\"@module@/sidecartest\"\n)\n\n" +
		"var plantedGuard = sidecartest.Scaled(30 * time.Second)\n\nfunc TestPlanted(t *testing.T) {\n\tchanged := make(chan struct{})\n" + body + "}\n"
}

// Guards that fail the test when they fire, each scaled: inline, held in a variable, a package's named bound, the root's
// own reading of the factor, and a context's deadline.
func TestTestRulesAllowScaledGuards(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted_test.go", plantedScaledTestFile(
		"\tselect {\n\tcase <-changed:\n\tcase <-time.After(sidecartest.Scaled(10 * time.Second)):\n\t\tt.Fatal(\"hung\")\n\t}\n"+
			"\tdeadline := time.After(sidecartest.Scaled(time.Minute))\n\tfor {\n\t\tselect {\n\t\tcase <-changed:\n\t\t\treturn\n\t\tcase <-deadline:\n\t\t\tt.Fatalf(\"hung\")\n\t\t}\n\t}\n"+
			"\tselect {\n\tcase <-changed:\n\tcase <-time.After(plantedGuard):\n\t\tt.Fatal(\"hung\")\n\t}\n"+
			"\tctx, cancel := context.WithTimeout(t.Context(), 2*plantedGuard)\n\tdefer cancel()\n\tselect {\n\tcase <-changed:\n\tcase <-ctx.Done():\n\t\tt.Fatal(\"hung\")\n\t}\n"))
	fixture.write("planted_internal_test.go", plantedTestFile("\t\"time\"\n",
		"\tchanged := make(chan struct{})\n\tselect {\n\tcase <-changed:\n\tcase <-time.After(testScaled(10 * time.Second)):\n\t\tt.Fatal(\"hung\")\n\t}\n"))
	wantFindings(t, fixture.open().realTimeWaitFindings(t))
}

// A wait whose end is the pass proves absence by waiting, and a scaled one only waits longer.
func TestTestRulesFailOnAScaledNegativeTimeout(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted_test.go", plantedScaledTestFile(
		"\tselect {\n\tcase <-changed:\n\t\tt.Fatal(\"changed\")\n\tcase <-time.After(sidecartest.Scaled(50 * time.Millisecond)):\n\t}\n"+
			"\tquiet := time.After(plantedGuard)\n\tselect {\n\tcase <-changed:\n\t\tt.Fatal(\"changed\")\n\tcase <-quiet:\n\t}\n"+
			"\t_ = context.Background\n"))
	wantFindings(t, fixture.open().realTimeWaitFindings(t),
		"planted_test.go:18: time.After starts a real timer that is no failing guard",
		"planted_test.go:20: time.After starts a real timer that is no failing guard",
	)
}

func TestTestRulesFailOnAScaledSleep(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted_test.go", plantedScaledTestFile(
		"\tclose(changed)\n\ttime.Sleep(sidecartest.Scaled(time.Millisecond))\n\t_ = context.Background\n"))
	wantFindings(t, fixture.open().realTimeWaitFindings(t), "planted_test.go:16: time.Sleep waits in real time")
}
