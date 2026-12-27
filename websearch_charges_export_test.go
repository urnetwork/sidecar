//go:build !ios_extension && !sidecar_http && !js

// A bridge for websearch_charges_record_test.go: the searches a device's charge check reads from a record.

package sidecar

import (
	"context"
	"time"
)

// The searches the vault projection reads holds between since and until, read as a Sidecar's own check reads them.
func WebSearchChargeRecordsForTest(ctx context.Context, projection *RecordProjection, record *SidecarRecord, since time.Time, until time.Time) (*WebSearchRecordedSearches, error) {
	return webSearchChargeRecordsOf(ctx, projection, record, DefaultWebSearchSettings(), since, until)
}
