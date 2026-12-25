// A run's marks and their names in its run file (DESIGN-COMPUTE §7.8, §24.5). They stand in every build, the iOS
// extension's and the page Worker's too: each keeps the run store, which writes a lost run's file anew with every mark
// (record_run.go). A record_ file, since no build of the Worker holds a compute family's (check/compute_browser_leg_test.go).

package sidecar

import "slices"

// A run's marks, as §24.5's SessionEntryBody.marks writes them: bit 0 limited_use (§25.10), bit 1 private (§7.8).
type HarnessMark uint32

const (
	HarnessMarkLimitedUse HarnessMark = 1 << 0
	HarnessMarkPrivate    HarnessMark = 1 << 1
)

// Each mark's name in the run file, in bit order, as INFER's router and GW's run handle read them.
var harnessMarkNames = []struct {
	mark HarnessMark
	name string
}{
	{mark: HarnessMarkLimitedUse, name: "limited_use"},
	{mark: HarnessMarkPrivate, name: "private"},
}

// Every mark this build knows.
const harnessMarkAll = HarnessMarkLimitedUse | HarnessMarkPrivate

// The run file's names of the marks set, in bit order.
func (self HarnessMark) Names() []string {
	names := []string{}
	for _, entry := range harnessMarkNames {
		if self&entry.mark != 0 {
			names = append(names, entry.name)
		}
	}
	return names
}

// The marks names give. A name this build does not know is kept by the store and read here as every mark, since a
// newer build's mark restricts something this one cannot tell.
func HarnessMarkOf(names []string) HarnessMark {
	marks := HarnessMark(0)
	for _, name := range names {
		index := slices.IndexFunc(harnessMarkNames, func(entry struct {
			mark HarnessMark
			name string
		}) bool {
			return entry.name == name
		})
		if index < 0 {
			return harnessMarkAll
		}
		marks |= harnessMarkNames[index].mark
	}
	return marks
}
