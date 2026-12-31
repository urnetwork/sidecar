//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent with ur_bash in the real shell, which registers itself in a program that has it (package scriptevs), over the
// repository orchard: for the tests of what becomes of a table that ur calc made (harness_calc_table_ext_test.go).
type CalcTableWorldForTest struct {
	t         *testing.T
	world     *harnessTestWorld
	network   *testHarnessNamedNetwork
	agent     *harnessAgent
	callCount int
}

func NewCalcTableWorldForTest(t *testing.T, files map[string]string) *CalcTableWorldForTest {
	t.Helper()
	network := newTestHarnessNamedNetwork("orchard")
	repo := network.repos[network.repoNamed(t, "orchard")]
	for name, text := range files {
		repo.put(name, text, network.identity.SidecarId, &EvsPushProvenance{})
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: harnessToolSpecs[HarnessToolUrBash]}, &HarnessArgs{Network: network})
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolUrBash}}).(*harnessAgent)
	agent.harness.settings.EndFactsCount = 1
	return &CalcTableWorldForTest{t: t, world: world, network: network, agent: agent}
}

// The answers to the scripts that the model runs for the person's words, and the looks before its end, each as testEndsOf
// gives it. last is its last message.
func (self *CalcTableWorldForTest) Run(asked string, last string, scripts ...string) (answers []string, looks []string) {
	self.t.Helper()
	ids := []string{}
	for _, script := range scripts {
		self.callCount += 1
		ids = append(ids, fmt.Sprintf("c%d", self.callCount))
		self.world.router.script(harnessToolsCall(shellCall(ids[len(ids)-1], script)))
	}
	self.world.router.script(harnessTextCall(last), harnessTextCall(last))
	harnessPromptIdle(self.t, self.agent, asked)
	harnessAwaitIdle(self.t, self.agent)
	// the second is asked for only by a look
	self.world.router.leave()
	made := self.world.router.made()
	request := made[len(made)-1]
	for _, id := range ids {
		answers = append(answers, testHarnessAskToolText(self.t, request, id))
	}
	return answers, testEndsOf(testRunEndNotes(request), asked)
}

// What a file of orchard holds, and whether it is there.
func (self *CalcTableWorldForTest) File(name string) (string, bool) {
	self.t.Helper()
	content := &strings.Builder{}
	_, err := self.network.repos[self.network.repoNamed(self.t, "orchard")].ReadHead(self.t.Context(), &EvsReadArgs{Path: name}, content)
	return content.String(), err == nil
}

// Makes a folder of the agent's own a Git checkout.
func (self *CalcTableWorldForTest) Checkout(folder string) {
	self.t.Helper()
	if err := os.MkdirAll(filepath.Join(self.agent.workspace.HostPath(), folder, ".git"), 0o700); err != nil {
		self.t.Fatal(err)
	}
}

// The .csv files that a person's words name, in whatever marks and beside whatever letters. A word that only ends like one is
// none, nor is a sentence between two apostrophes.
func TestTheTablesOfAPersonsWords(t *testing.T) {
	for asked, want := range map[string]string{
		"Put the sums into sums.csv.":                              "sums.csv",
		"Put this year's crates into 'sums.csv', please":           "sums.csv",
		"Put them into \"Autumn sums.csv\" beside crates.csv":      "Autumn sums.csv|crates.csv",
		"Schreib sie in „Ernte 2031.csv“!":                         "Ernte 2031.csv",
		"Mets-les dans «sommes.csv»":                               "sommes.csv",
		"into /evs/orchard/autumn/sums.csv: the sums":              "/evs/orchard/autumn/sums.csv",
		"autumn/Sums.CSV":                                          "autumn/Sums.CSV",
		"sums.csv, sums.csv and `more.csv`":                        "more.csv|sums.csv",
		"as .csv or .tsv, sums.tsv, sums.csvx, no table of it":     "",
		"Add up this year's crates. The picker's name comes first": "",
	} {
		if got := strings.Join(harnessCsvNames(asked), "|"); got != want {
			t.Errorf("%s: %q, want %q", asked, got, want)
		}
	}
}
