// Exercise the daily cache alarm with a complete and a partial history.
package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// All efforts share a model's daily sum. A full week sets its median.
// A missing observation cannot manufacture a fall or an extra day's evidence.
func TestComputeCacheAlertsOnFloorAndSevenDayDrop(t *testing.T) {
	day := time.Date(2026, time.December, 10, 0, 0, 0, 0, time.UTC)
	rows := []model.ComputeCacheDay{}
	add := func(name string, offset int, input, cached int64) {
		rows = append(rows, model.ComputeCacheDay{CatalogId: name, Day: day.AddDate(0, 0, offset), InputTokens: input, CachedTokens: cached})
	}
	for i, cached := range []int64{97, 95, 91, 90, 89, 98, 85} {
		add("test-code-high", -i-1, 100, cached)
		if i != 2 {
			add("test-partial-low", -i-1, 100, 99)
		}
	}
	add("test-code-low", 0, 10, 0)
	add("test-code-high", 0, 90, 81)
	add("test-research-low", 0, 100, 79)
	add("test-partial-high", 0, 100, 80)
	add("test-partial-high", 1, 200, 0)
	reports, err := ComputeCacheAlerts(DefaultComputeCacheAlertSettings(), day, rows)
	if err != nil || len(reports) != 3 {
		t.Fatalf("daily reports %+v %v", reports, err)
	}
	if code := reports[0]; code.Model != "test-code" || code.HitRate != .81 || code.BelowFloor || !code.MedianDrop {
		t.Fatalf("exact ten-point drop %+v", code)
	}
	if partial := reports[1]; partial.BelowFloor || partial.MedianDrop || partial.HitRate != .8 {
		t.Fatalf("partial week at the floor %+v", partial)
	}
	if research := reports[2]; !research.BelowFloor || research.MedianDrop {
		t.Fatalf("first day below the floor %+v", research)
	}
}
