//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// SDK coverage for the one-invocation read adapter. All counts supplied by the
// test reader are synthetic. Concrete queue eligibility is tested in sidecar.
package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

var _ mcpEvsStorageReader = (*sidecar.EvsRepo)(nil)

type testEvsObservedRepo struct {
	McpEvsRepo
	count    *int64
	observed bool
}

func (self *testEvsObservedRepo) ReadWithStorageObservation(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer, queued bool) (*sidecar.EvsFileInfo, *int64, error) {
	self.observed = true
	info, _, err := (*mcpEvsReadResponses)(nil).fetch(ctx, self.McpEvsRepo, args, out, queued)
	return info, self.count, err
}

// The SDK issues a tool read followed by a separate resource read. Only the
// observation differs, even on the next pair of calls to the very same path.
func TestMcpEvsMeterInvocationSdk(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		var calls atomic.Int64
		profile := &mcpEvsReadResponses{observe: func(ctx context.Context, repo McpEvsRepo, args *sidecar.EvsReadArgs, out io.Writer, queued bool) (*sidecar.EvsFileInfo, mcpEvsReadReport, error) {
			reader := &testEvsObservedRepo{McpEvsRepo: repo}
			var count int64
			switch calls.Add(1) {
			case 1, 4:
				reader.count = &count
			case 2, 3:
				// Unknown.
			case 5:
				count = -1
				reader.count = &count
			case 6:
				count = 1<<53 + 1
				reader.count = &count
			default:
				return nil, mcpEvsReadReport{}, errors.New("unexpected second read")
			}
			if !queued || !args.NoWait || !args.Provenance || args.MaxByteCount <= 0 || args.Path != "notes" {
				return nil, mcpEvsReadReport{}, errors.New("lost the read options")
			}
			info, report, err := mcpEvsObserveStorage(ctx, reader, args, out, queued)
			count = 73 // An already returned report owns its count.
			return info, report, err
		}}
		env := newTestEvsToolEnv(t)
		if err := env.server.enableEvsReadExtension(testEvsReadExtension, profile); err != nil {
			t.Fatal(err)
		}
		env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
		env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
		legacy := testEvsClient(t, env, version, nil, false)
		compatible := testEvsClient(t, env, version, testEvsReadSettings(), true)
		testEvsClientReadCounts(t, env, compatible, true, "0", "null")
		testEvsClientRead(t, env, legacy, false)
		testEvsClientReadCounts(t, env, compatible, true, "null", "0")
		testEvsClientReadCounts(t, env, compatible, true, "null", "9007199254740993")
		repo := env.evs.repos[env.general]
		repo.stateLock.Lock()
		reads := len(repo.readArgs)
		repo.stateLock.Unlock()
		if calls.Load() != 6 || reads != 8 {
			t.Fatalf("observed %d times across %d reads", calls.Load(), reads)
		}
	}
}

// An unsupported wrapper cannot opt in by promoting a method from a wrapped
// repo. Preserve head versus queue selection and discard any count on errors.
func TestMcpEvsMeterInvocationSelection(t *testing.T) {
	repo := newFakeMcpEvsRepo()
	repo.files["notes"] = &fakeEvsFile{content: []byte("head")}
	repo.queue = []*fakeEvsQueued{{queueId: sidecar.NewId(), args: &sidecar.EvsWriteArgs{Path: "notes"}, content: []byte("queued")}}
	reader := &testEvsObservedRepo{McpEvsRepo: repo, count: new(int64)}
	args := &sidecar.EvsReadArgs{Path: "notes", NoWait: true}
	for _, profile := range []*mcpEvsReadResponses{nil, {}} {
		for queued, want := range map[bool]string{true: "queued", false: "head"} {
			var out bytes.Buffer
			info, report, err := profile.fetch(t.Context(), reader, args, &out, queued)
			if err != nil || info == nil || (info.Queued != nil) != queued || reader.observed || out.String() != want || report.relayBytes() != nil {
				t.Fatalf("queued %t, output %q, info %+v, report %+v, error %v", queued, out.String(), info, report, err)
			}
		}
	}
	stopped := errors.New("stopped")
	repo.files["notes"].readErr = stopped
	info, report, err := mcpEvsObserveStorage(t.Context(), reader, args, io.Discard, false)
	if !reader.observed || err != stopped || info != nil || report.relayBytes() != nil {
		t.Fatalf("failed read info %+v, report %+v, error %v", info, report, err)
	}
}
