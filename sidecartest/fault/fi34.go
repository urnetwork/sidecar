// FI-34's T2 log custody check. Store and gate placement on api's actual
// wrapper are tested on T3 once it delegates to the same sequencer.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const fi34WitnessName = "authorization-log-custody"
const fi34NoWriter = -1

type fi34Copy struct {
	reader      *sidecar.ConfigSequencer
	want        *bridge.AuthPin
	interrupted bool
}

type fi34Witness struct {
	networkId sidecar.Id
	pushes    [][]byte
	copies    [2]fi34Copy

	writerLock sync.Mutex
	writer     int
	writes     []fi34Write
}

type fi34Write struct {
	position uint64
	store    int
	writer   int
}

func (self *fi34Witness) allowWriter(store int) {
	self.writerLock.Lock()
	defer self.writerLock.Unlock()
	self.writer = store
}

// Observe appends independently of the schedule's choice of writer. An
// adopted run's copy preserves the previous writer's sequence.
func (self *fi34Witness) landed(store int) func(context.Context, sidecar.Id, *bridge.AuthPin, *sidecar.ConfigState, []byte) {
	return func(_ context.Context, _ sidecar.Id, pin *bridge.AuthPin, _ *sidecar.ConfigState, _ []byte) {
		self.writerLock.Lock()
		defer self.writerLock.Unlock()
		self.writes = append(self.writes, fi34Write{position: pin.GetVersion(), store: store, writer: self.writer})
	}
}

func (self *fi34Witness) checkWriters() error {
	self.writerLock.Lock()
	defer self.writerLock.Unlock()
	sequenced := make(map[uint64]int)
	for _, write := range self.writes {
		if previous, found := sequenced[write.position]; found && previous != write.store {
			return fmt.Errorf("both stores sequenced log position %d", write.position)
		}
		if write.writer == fi34NoWriter {
			return fmt.Errorf("store %d sequenced log position %d during the cut", write.store, write.position)
		}
		if write.writer != write.store {
			return fmt.Errorf("store %d sequenced log position %d while store %d held custody", write.store, write.position, write.writer)
		}
		sequenced[write.position] = write.store
	}
	return nil
}

var _ = RegisterInvariant(34, func(ctx context.Context, oracle *Oracle) error {
	witness, ok := oracle.Net.Process(fi34WitnessName).(*fi34Witness)
	if !ok {
		return errors.New("log custody has no store witnesses")
	}
	if err := witness.checkCopies(ctx); err != nil {
		return err
	}
	return witness.checkWriters()
})

func (self *fi34Witness) checkCopies(ctx context.Context) error {
	var genesis []byte
	positions := make(map[uint64][]byte)
	for i, held := range self.copies {
		read, err := readFi34Projection(ctx, held.reader, self.networkId)
		if held.interrupted && errors.Is(err, sidecar.ErrConfigRestoreRequired) {
			continue
		}
		if err != nil {
			return fmt.Errorf("store %d: %w", i, err)
		}
		if held.interrupted || !proto.Equal(read.Tip, held.want) {
			return fmt.Errorf("store %d published pin %v, expected %v", i, read.Tip, held.want)
		}
		if held.want == nil {
			continue
		}
		run, err := sidecar.VerifyConfigHandoff(read.SignedGenesis, read.Entries, read.Rows, self.pushes)
		if err != nil {
			return fmt.Errorf("store %d has an unverifiable log: %w", i, err)
		}
		if !proto.Equal(run.Tip(), held.want) {
			return fmt.Errorf("store %d cannot verify pin %v", i, held.want)
		}
		if genesis == nil {
			genesis = read.SignedGenesis
		} else if !bytes.Equal(genesis, read.SignedGenesis) {
			return errors.New("the holder changed the signed Genesis")
		}
		for _, raw := range read.Entries {
			entry := &bridge.AuthEntry{}
			if err := proto.Unmarshal(raw, entry); err != nil {
				return err
			}
			if previous, found := positions[entry.GetN()]; found && !bytes.Equal(previous, raw) {
				return fmt.Errorf("the holders disagree at log position %d", entry.GetN())
			}
			positions[entry.GetN()] = raw
		}
	}
	return nil
}

func readFi34Projection(ctx context.Context, reader *sidecar.ConfigSequencer, id sidecar.Id) (*sidecar.ConfigProjection, error) {
	read := &sidecar.ConfigProjection{}
	var after uint64
	for {
		page, err := reader.Read(ctx, id, after)
		if err != nil {
			return nil, err
		}
		if after == 0 {
			read.SignedGenesis = page.SignedGenesis
		}
		read.Entries = append(read.Entries, page.Entries...)
		read.Rows = append(read.Rows, page.Rows...)
		if page.Tip != nil {
			read.Tip = page.Tip
		}
		if !page.More {
			return read, nil
		}
		if page.Tip.GetVersion() <= after {
			return nil, fmt.Errorf("projection stalled after log position %d", after)
		}
		after = page.Tip.GetVersion()
	}
}
