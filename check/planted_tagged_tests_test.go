//go:build sidecar_check

// The rule that every test file has a runner (tagged_tests_test.go), on planted files and a planted local/tagged.sh.

package check

import (
	"testing"
)

// A local/tagged.sh whose --list prints lines, whatever it is asked.
func plantedTaggedScript(lines string) string {
	return "#!/usr/bin/env bash\ncat <<'LIST'\n" + lines + "\nLIST\n"
}

// The builds that a planted repository's scripts run beside its local/tagged.sh.
func plantedLegBuilds() []*taggedTestBuild {
	return []*taggedTestBuild{
		{goos: "darwin", goarch: "arm64", runner: "the host"},
		{goos: "darwin", goarch: "arm64", tags: []string{sidecarTestHooksTag}, runner: "the host with the hooks"},
	}
}

// A test file that no build has is a finding, by its tag and by its name's system alike. One that a leg has, that
// local/tagged.sh has or that it says something else runs is none.
func TestTaggedTestsFailOnATestFileThatNothingRuns(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("local/tagged.sh", plantedTaggedScript("build|.|.|planted_known|host\nelsewhere|planted_elsewhere|.|by hand"))
	fixture.write("ordinary_test.go", plantedTestFile("", ""))
	fixture.write("hooked_test.go", "//go:build sidecar_testhooks\n\n"+plantedTestFile("", ""))
	fixture.write("known_test.go", "//go:build planted_known\n\n"+plantedTestFile("", ""))
	fixture.write("elsewhere_test.go", "//go:build planted_elsewhere\n\n"+plantedTestFile("", ""))
	fixture.write("forgotten_test.go", "//go:build planted_forgotten\n\n"+plantedTestFile("", ""))
	fixture.write("forgotten_linux_test.go", plantedTestFile("", ""))
	wantFindings(t, taggedTestFindings(t, fixture.open(), plantedLegBuilds()),
		"forgotten_linux_test.go: no leg has this test file",
		"forgotten_test.go: no leg has this test file")
}

// The Linux legs build without the test hooks, so a Linux file that needs them is run by nobody unless a row says so, by
// its build or by its name.
func TestTaggedTestsFailOnALinuxFileThatNeedsTheHooks(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("local/tagged.sh", plantedTaggedScript("elsewhere|named_linux_test.go|.|by hand"))
	for _, name := range []string{"plain_linux_test.go", "named_linux_test.go", "hooked_linux_test.go"} {
		constraint := "//go:build sidecar_testhooks\n\n"
		if name == "plain_linux_test.go" {
			constraint = ""
		}
		fixture.write(name, constraint+plantedTestFile("", ""))
	}
	builds := append(plantedLegBuilds(), &taggedTestBuild{module: ".", goos: "linux", goarch: "amd64", runner: "the leg tests linux/amd64"})
	wantFindings(t, taggedTestFindings(t, fixture.open(), builds), "hooked_linux_test.go: no leg has this test file")
}

// A leg runs the tests of its own module alone.
func TestTaggedTestsFailOnAFileOfAModuleWithoutThatLeg(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("local/tagged.sh", plantedTaggedScript("elsewhere|root_linux_test.go|.|by hand"))
	fixture.write("root_linux_test.go", plantedTestFile("", ""))
	fixture.write("cli/planted_linux_test.go", "package cli\n\nimport \"testing\"\n\nfunc TestPlanted(t *testing.T) {}\n")
	fixture.write("protocol/planted_linux_test.go", "package protocol\n\nimport \"testing\"\n\nfunc TestPlanted(t *testing.T) {}\n")
	builds := append(plantedLegBuilds(), &taggedTestBuild{module: "smtpproof", goos: "linux", goarch: "amd64", runner: "the leg tests smtpproof linux/amd64"})
	wantFindings(t, taggedTestFindings(t, fixture.open(), builds),
		"cli/planted_linux_test.go: no leg has this test file",
		"protocol/planted_linux_test.go: no leg has this test file")
}

// A tag that runs somewhere does so in the packages its row names, and nowhere else.
func TestTaggedTestsFailOnATagRunInAnotherPackageAlone(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("local/tagged.sh", plantedTaggedScript("elsewhere|planted_elsewhere|cli|by hand"))
	fixture.write("cli/planted_test.go", "//go:build planted_elsewhere\n\npackage cli\n\nimport \"testing\"\n\nfunc TestPlanted(t *testing.T) {}\n")
	fixture.write("planted_test.go", "//go:build planted_elsewhere\n\n"+plantedTestFile("", ""))
	wantFindings(t, taggedTestFindings(t, fixture.open(), plantedLegBuilds()), "planted_test.go: no leg has this test file")
}

// A row that no test file needs any more is a finding, so local/tagged.sh keeps no word of what is gone.
func TestTaggedTestsFailOnARowThatNoFileNeeds(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("local/tagged.sh", plantedTaggedScript("build|.|.|planted_gone|host\nelsewhere|planted_gone_too|.|by hand"))
	wantFindings(t, taggedTestFindings(t, fixture.open(), plantedLegBuilds()),
		"local/tagged.sh's .|.|planted_gone|host: no test file needs this build",
		"local/tagged.sh's planted_gone_too, which by hand runs: no test file needs this row")
}
