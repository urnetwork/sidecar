package bash

import (
	"strings"
	"testing"
)

// A program that begins with an operator is refused as awk refuses any other mistake, whatever stands before or after it.
func TestAwkRefusesAProgramThatBeginsWithAnOperator(t *testing.T) {
	refused := func(sign string, options string) (string, int) {
		_, stderr, status := corpusRun(t, corpusFiles(t), "awk "+options+"'"+sign+"'")
		return strings.ReplaceAll(stderr, sign, "@"), status
	}
	for _, options := range []string{"", "-v IGNORECASE=1 "} {
		want, wantStatus := refused("*", options)
		if wantStatus == 0 || !strings.Contains(want, "syntax error") {
			t.Fatalf("a program of * alone ends with %d, and says %q", wantStatus, want)
		}
		for _, sign := range []string{"%", "==", "!="} {
			if got, status := refused(sign, options); status != wantStatus || len(sign) == 1 && got != want || !strings.Contains(got, "syntax error") {
				t.Errorf("awk %s'%s' ends with %d, and says %q", options, sign, status, got)
			}
		}
	}
}
