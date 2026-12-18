// The deadline command only accepts a positive extension or a zoned time.
package main

import (
	"testing"
	"time"

	"github.com/docopt/docopt-go"
)

// Both input forms reject ambiguous or backwards changes.
func TestUrHarnessDeadline(t *testing.T) {
	for _, options := range []docopt.Opts{
		{"extend": true, "<duration>": "-5m"}, {"change": true, "<time>": "tomorrow"},
	} {
		if _, err := urHarnessDeadlineChange(options); err == nil {
			t.Fatalf("accepted %v", options)
		}
	}
	extend, err := urHarnessDeadlineChange(docopt.Opts{"extend": true, "<duration>": "15m"})
	if err != nil || extend == nil || extend.Extend != 15*time.Minute {
		t.Fatalf("extension %+v, %v", extend, err)
	}
	change, err := urHarnessDeadlineChange(docopt.Opts{"change": true, "<time>": "2026-02-03T15:45:00-06:00"})
	if err != nil || change == nil || change.Due.UTC().Hour() != 21 {
		t.Fatalf("change %+v, %v", change, err)
	}
}
