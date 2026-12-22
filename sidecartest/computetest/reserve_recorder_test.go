// The reserve recorder's reading of a move; server's computet3 runs the recorder on a database.

package computetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/model"
)

// A move is the difference of its rows: a new month sets aside its price, a draw takes from it, and its end returns the
// rest once.
func TestComputeReserveMoveReadsTheDifference(t *testing.T) {
	made := &model.ComputeReserve{AmountNanoUsd: 4_320}
	drawn := &model.ComputeReserve{AmountNanoUsd: 4_320, DrawnNanoUsd: 6}
	returned, endTime := int64(4_314), time.Unix(1, 0)
	ended := &model.ComputeReserve{AmountNanoUsd: 4_320, DrawnNanoUsd: 6, ReturnedNanoUsd: &returned, EndTime: &endTime}
	read := func(move *ComputeReserveMove) []int64 {
		return []int64{move.AmountNanoUsd(), move.DrawnNanoUsd(), move.ReturnedNanoUsd()}
	}
	connect.AssertEqual(t, read(&ComputeReserveMove{After: made}), []int64{4_320, 0, 0})
	draw := &ComputeReserveMove{Before: made, After: drawn}
	connect.AssertEqual(t, read(draw), []int64{0, 6, 0})
	connect.AssertEqual(t, draw.Ended(), false)
	end := &ComputeReserveMove{Before: drawn, After: ended}
	connect.AssertEqual(t, read(end), []int64{0, 0, 4_314})
	connect.AssertEqual(t, end.Ended(), true)
	connect.AssertEqual(t, (&ComputeReserveMove{Before: ended, After: ended}).Ended(), false)
	_, err := NewComputeReserveRecorder(nil, context.Background())
	connect.AssertEqual(t, errors.Is(err, ErrComputeReserveRecorderArgs), true)
}
