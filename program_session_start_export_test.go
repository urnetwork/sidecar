//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// Registers drive as component's support-log canary driver from a test of the external package, so the corpus test
// (support_log_canary_test.go) drives it with every other component's.
func RegisterSupportLogCanaryDriverForTest(component string, drive func(t *testing.T, log *SupportLog)) {
	registerSupportLogCanaryDriver(component, drive)
}

// The support log's canary corpus: the strings and ids a driver feeds its component.
func SupportLogCanaryCorpusForTest() ([]string, [][]byte) {
	ids := [][]byte{}
	for _, id := range testSupportLogCanaryIds {
		ids = append(ids, slices.Clone(id))
	}
	return slices.Clone(testSupportLogCanaryStrings), ids
}

// The daemon's harness methods over harness, by name, as HarnessDaemonMethods serves them over a Sidecar's Harness: a
// confirmed caller whose pid is personPid is the person, and any other caller reads as one under a harness.
func HarnessDaemonMethodsForTest(harness *Harness, personPid int64) map[string]*DaemonMethod {
	methods := harnessDaemonMethods(&harnessDaemonSource{
		harness: func(call *DaemonCall) (*Harness, error) {
			return harness, nil
		},
		underHarness: func(ctx context.Context, call *DaemonCall) bool {
			return call.Hello == nil || call.Hello.PeerPid != personPid
		},
	})
	byName := map[string]*DaemonMethod{}
	for _, method := range methods {
		byName[method.Name] = method
	}
	return byName
}

// The program an agent of this package's Harness runs in, nil for none or for another HarnessAgent.
func HarnessAgentProgramForTest(agent HarnessAgent) *Id {
	inner, ok := agent.(*harnessAgent)
	if !ok {
		return nil
	}
	return harnessProgramCopy(inner.spec.Program)
}
