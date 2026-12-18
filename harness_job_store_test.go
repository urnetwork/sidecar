//go:build !ios_extension && !sidecar_http && !js

// A store cache miss can continue in a job only in a job-capable Harness.
// The existing standalone tool contract still answers offline immediately.

package sidecar

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// A holder away on the first read, then reconnected or stopped.
type testHarnessJobStore struct {
	harnessEvsRepo
	offline  *EvsHolderOfflineError
	cancel   context.CancelFunc
	attempts int
}

// The failed cache lookup must never prefix a later successful read.
func (self *testHarnessJobStore) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	self.attempts += 1
	if args.NoWait {
		_, _ = io.WriteString(out, "partial")
		return nil, self.offline
	}
	if self.cancel != nil {
		self.cancel()
		return nil, ctx.Err()
	}
	_, _ = io.WriteString(out, "verified")
	return &EvsFileInfo{Version: 8}, nil
}

// The guarded retry keeps the version and restores the holder name on stop.
func TestHarnessJobStoreMiss(t *testing.T) {
	args := &EvsReadArgs{NoWait: true, Path: "notes", Version: 8}
	for _, stop := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		repo := &testHarnessJobStore{offline: &EvsHolderOfflineError{HolderId: NewId(), Holder: "Home NAS"}}
		if stop {
			repo.cancel = cancel
		}
		content := &harnessLimitedBuffer{limit: 64}
		info, err := harnessReadForJob(ctx, &harnessJob{}, repo, args, content)
		if repo.attempts != 2 || !args.NoWait {
			t.Fatal("miss did not retry independently")
		}
		if stop {
			if !errors.Is(err, ErrEvsHolderOffline) || !strings.Contains(err.Error(), "Home NAS") || content.buffer.Len() != 0 {
				t.Fatalf("missing holder on stop: %v", err)
			}
		} else if err != nil || info.Version != 8 || content.buffer.String() != "verified" {
			t.Fatalf("stale bytes reached the agent: %q, %v", content.buffer.String(), err)
		}
	}
}
