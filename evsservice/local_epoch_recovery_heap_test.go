package evsservice

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"runtime"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// Generates a large namespace without keeping its file names or individual bodies in the test heap.
type localEpochRecoveryProbeStore struct {
	sidecar.BlobStore
	sidecar.BlobCluster
	headCount int
	headBody  []byte
	readCount int
}

func (self *localEpochRecoveryProbeStore) FirstCluster() (sidecar.BlobCluster, error) {
	return self, nil
}

func (self *localEpochRecoveryProbeStore) List(ctx context.Context, prefix string, after string, limit int) ([]*sidecar.BlobInfo, bool, error) {
	start := 0
	if after != "" {
		index, err := strconv.ParseUint(after[len(after)-16:], 16, 64)
		if err != nil {
			return nil, false, err
		}
		start = int(index) + 1
	}
	end := min(start+limit, self.headCount)
	page := make([]*sidecar.BlobInfo, 0, end-start)
	repoId := testId("recovery probe")
	for index := start; index < end; index += 1 {
		var refId sidecar.Id
		binary.BigEndian.PutUint64(refId[8:], uint64(index))
		page = append(page, &sidecar.BlobInfo{Key: HeadKey(repoId, refId)})
	}
	if start == 0 {
		heapprobe.Sample()
		runtime.KeepAlive(page)
	}
	return page, end < self.headCount, nil
}

func (self *localEpochRecoveryProbeStore) Get(ctx context.Context, key string) (*sidecar.BlobObject, error) {
	self.readCount += 1
	return &sidecar.BlobObject{Body: io.NopCloser(bytes.NewReader(self.headBody))}, nil
}

func TestLocalEpochRecoveryStaysWithinTheWorkingSet(t *testing.T) {
	// Each placeholder head is valid and carries an unknown protobuf field. The aggregate exceeds the working set
	// even for a reader that retains only the names.
	headBytes := protowire.AppendTag(nil, 250, protowire.BytesType)
	headBytes = protowire.AppendBytes(headBytes, make([]byte, 1024))
	store := &localEpochRecoveryProbeStore{headCount: 96_000, headBody: headBytes}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tasks := sidecartest.NewFakeTasks(clock, sidecartest.NewFaultQueue(), nil)
	host := &sidecar.ServiceHost{Blobs: store, Tasks: tasks}
	local := &LocalEvs{EvsEngine: &EvsEngine{heads: &HeadStore{}, clock: clock}}
	pageCount := DefaultLocalEvsJobSettings().EpochRecoveryPageCount
	tasks.Register(localEpochRecoveryTaskName, func(ctx context.Context, args []byte) error {
		return local.recoverEpochCopies(ctx, host, string(args), pageCount)
	})
	if err := tasks.Schedule(t.Context(), localEpochRecoveryRequest("", clock.Now())); err != nil {
		t.Fatal(err)
	}
	heapprobe.Run(t, "holder epoch recovery", func() {
		if _, err := tasks.RunDue(t.Context()); err != nil {
			t.Fatal(err)
		}
		if store.readCount != store.headCount {
			t.Fatalf("recovery read %d of %d heads", store.readCount, store.headCount)
		}
	}, 4*1024*1024)
}
