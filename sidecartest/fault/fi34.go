// FI-34's T2 log custody check. Store and gate placement on api's actual
// wrapper are tested on T3 once it delegates to the same sequencer.
package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const fi34WitnessName = "authorization-log-custody"

type fi34Copy struct {
	reader      *sidecar.ConfigSequencer
	want        *bridge.AuthPin
	interrupted bool
}

type fi34Witness struct {
	networkId sidecar.Id
	pushes    [][]byte
	copies    [2]fi34Copy
}

var _ = RegisterInvariant(34, func(ctx context.Context, oracle *Oracle) error {
	witness, ok := oracle.Net.Process(fi34WitnessName).(*fi34Witness)
	if !ok {
		return errors.New("log custody has no store witnesses")
	}
	var previous *sidecar.ConfigProjection
	for i, held := range witness.copies {
		read, err := held.reader.Read(ctx, witness.networkId, 0)
		if held.interrupted && errors.Is(err, sidecar.ErrConfigRestoreRequired) {
			continue
		}
		if err != nil {
			return fmt.Errorf("store %d: %w", i, err)
		}
		if held.interrupted || !proto.Equal(read.Tip, held.want) || read.More {
			return fmt.Errorf("store %d published pin %v, expected %v", i, read.Tip, held.want)
		}
		if held.want == nil {
			continue
		}
		run, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, witness.pushes)
		if err != nil {
			return fmt.Errorf("store %d has an unverifiable log: %w", i, err)
		}
		if !proto.Equal(run.Tip(), held.want) {
			return fmt.Errorf("store %d cannot verify pin %v", i, held.want)
		}
		if previous != nil {
			if !bytes.Equal(previous.SignedGenesis, read.SignedGenesis) {
				return errors.New("the holder changed the signed Genesis")
			}
			for j := range min(len(previous.Entries), len(read.Entries)) {
				if !bytes.Equal(previous.Entries[j], read.Entries[j]) {
					return fmt.Errorf("the holders disagree at log position %d", j+1)
				}
			}
		}
		previous = read
	}
	return nil
})
