//go:build !ios_extension

// A push in parts (§11.8's parts, lease and seal rows; D-EVS-20): past 1 MiB or 1,024 entry writes the statement
// signs part_count, parts_sha256 and changes_root, each part posts to .../push/<P>/<k> with the receipts of the
// segments its entry versions name, its body streamed from the blob its builder put it in with its exact length
// (owner decision 815), at most PartConcurrency at once, and the seal posts the statement with the
// parts' places, in part order, and the push's slot bodies, which no part carries (QD-819), the same bytes on every
// try, which evs answers as a one-part push. Git mode first takes the seal lease, after
// its segments and before its parts, so no other push lands on its tip meanwhile; an expired lease costs only a
// refused seal, since the seal still commits only by TIP.
//
// A part's answer is evs's record of it, never a commit: a part posted twice is two records and the seal names one.
// A seal answered 409 PARTS_MISSING, which records and refuses nothing, posts the parts again and seals the same
// push id again, at most PartsMissingRetryCount times. A kill between parts leaves records no seal names, which
// evacuation drops; nothing of them is visible (§11.8's linearizability).
//
// A format-2 part carries the staged segments its entry versions name beside it (evs_write_versionless.go), which the
// statement builder counted against its 1 MiB, the same bytes each time the part is posted.
//
// On every leg.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Posts attempt's parts, then its seal, git mode's lease first and taken again each SealLeaseRenewInterval.
func (self *EvsRepo) sendParts(ctx context.Context, attempt *evsPushAttempt) (*protocol.EvsPushReply, error) {
	if attempt.refMode == protocol.EvsRefMode_EVS_REF_GIT {
		if err := self.takeLease(ctx, attempt); err != nil {
			return nil, err
		}
		attempt.leaseAt = self.client.clock.Now()
	}
	admitted, _ := ctx.Value(evsConfigCommitAdmissionKey{}).(func())
	beforeSealSend := evsConfigCommitAdmission(attempt.beforeSend, admitted)
	for tries := 0; ; tries += 1 {
		places, err := self.postParts(ctx, attempt)
		if err != nil {
			return nil, err
		}
		if err := self.renewLease(ctx, attempt); err != nil {
			return nil, err
		}
		seal := &protocol.EvsPushRequest{Statement: attempt.built.Statement.Bytes, PartPlaces: places, SlotBodies: attempt.built.SlotBodies}
		if attempt.beforeSeal != nil {
			if err := attempt.beforeSeal(seal); err != nil {
				return nil, err
			}
		}
		reply, err := self.postPushBody(ctx, attempt.pushId, seal, nil, attempt.scope, beforeSealSend)
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING) && tries < self.client.settings.PartsMissingRetryCount {
			continue
		}
		return reply, err
	}
}

// Posts every part, at most PartConcurrency at once, and gives their places in part order. The first refusal ends the
// rest and is answered.
func (self *EvsRepo) postParts(ctx context.Context, attempt *evsPushAttempt) ([]*protocol.EvsPlace, error) {
	return self.postPartRequests(ctx, len(attempt.built.Parts), func(ctx context.Context, index int) (*protocol.EvsPlace, error) {
		return self.postPart(ctx, attempt, index)
	})
}

// Posts parts with bounded concurrency, cancels on failure and returns the places in part order.
func (self *EvsRepo) postPartRequests(
	ctx context.Context, partCount int, post func(context.Context, int) (*protocol.EvsPlace, error),
) ([]*protocol.EvsPlace, error) {
	places := make([]*protocol.EvsPlace, partCount)
	partCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	work := make(chan int)
	errs := make(chan error, partCount)
	wait := sync.WaitGroup{}
	for range max(1, min(self.client.settings.PartConcurrency, partCount)) {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for index := range work {
				place, err := post(partCtx, index)
				if err != nil {
					errs <- err
					cancel()
					continue
				}
				places[index] = place
			}
		}()
	}
	func() {
		defer close(work)
		for index := range partCount {
			select {
			case work <- index:
			case <-partCtx.Done():
				return
			}
		}
	}()
	wait.Wait()
	close(errs)
	for err := range errs {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, place := range places {
		if place == nil {
			return nil, fmt.Errorf("%w: a part answered with no place", ErrEvsReplyInvalid)
		}
	}
	return places, nil
}

// Takes a git-mode push's seal lease again once it has held it SealLeaseRenewInterval, one taker at a time: a push
// whose parts take longer than one lease keeps it, and a lease that lapsed meanwhile costs only a refused seal.
func (self *EvsRepo) renewLease(ctx context.Context, attempt *evsPushAttempt) error {
	interval := self.client.settings.SealLeaseRenewInterval
	if attempt.refMode != protocol.EvsRefMode_EVS_REF_GIT || interval <= 0 {
		return nil
	}
	attempt.leaseLock.Lock()
	defer attempt.leaseLock.Unlock()
	if self.client.clock.Now().Sub(attempt.leaseAt) < interval {
		return nil
	}
	if err := self.takeLease(ctx, attempt); err != nil {
		return err
	}
	attempt.leaseAt = self.client.clock.Now()
	return nil
}

// POST .../push/<P>/<k> for part index (k = index + 1), retried as a push is. Its body, an EvsPartRequest, streams:
// the statement, receipts and staged bytes encoded, then the part's field read from its blob (owner decision 815), the
// part's field last, which a protobuf reader takes in any order. Content-Length is the exact count, every attempt
// sends the same bytes from the first, and a part that fails to read ends the post after that attempt.
func (self *EvsRepo) postPart(ctx context.Context, attempt *evsPushAttempt, index int) (*protocol.EvsPlace, error) {
	if err := self.renewLease(ctx, attempt); err != nil {
		return nil, err
	}
	body, err := evsPartRequestBody(attempt.built.Statement.Bytes, attempt.built.PartSource(index), attempt.partReceipts[index], attempt.partStaged[index])
	if err != nil {
		return nil, err
	}
	return self.postPartBody(ctx, attempt.pushId, index, attempt.scope, body, attempt.beforeSend)
}

// Posts the prepared body at the part's one-based position, retrying transient refusals.
func (self *EvsRepo) postPartBody(ctx context.Context, pushId Id, index int, scope string, body *evsRawBody, beforeSend func() error) (*protocol.EvsPlace, error) {
	call := &evsCall{
		route:      "POST /evs/v1/repos/{repo_id}/push/{push_id}/{part}",
		method:     http.MethodPost,
		path:       "/evs/v1/repos/" + evsUrlId(self.repoId) + "/push/" + evsUrlId(pushId) + "/" + strconv.Itoa(index+1),
		repoId:     self.repoId,
		role:       scope,
		rawBody:    body,
		beforeSend: beforeSend,
	}
	reply := &protocol.EvsPushReply{}
	err := self.client.retryRefusingNothing(ctx, func() error {
		reply = &protocol.EvsPushReply{}
		return self.client.http.callMessage(ctx, call, reply)
	})
	if err != nil {
		return nil, err
	}
	return reply.GetPlace(), nil
}

// An EvsPartRequest's bytes as a raw body: its statement, receipts and staged bytes encoded, and then part's field,
// field 2, its tag and length before part's bytes, which each opening reads from part's first byte.
func evsPartRequestBody(statement []byte, part BlobSource, receipts []*protocol.EvsUploadReceipt, staged []byte) (*evsRawBody, error) {
	fields, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EvsPartRequest{Statement: statement, Receipts: receipts, Staged: staged})
	if err != nil {
		return nil, fmt.Errorf("evs: a part request: %w", err)
	}
	partNumber := (&protocol.EvsPartRequest{}).ProtoReflect().Descriptor().Fields().ByName("part").Number()
	fields = protowire.AppendTag(fields, partNumber, protowire.BytesType)
	fields = protowire.AppendVarint(fields, uint64(part.Size()))
	return &evsRawBody{
		byteCount: int64(len(fields)) + part.Size(), contentType: evsHttpContentType,
		open: func() (io.ReadCloser, error) {
			partReader := NewBlobReader(part)
			return &evsMultiReadCloser{Reader: io.MultiReader(bytes.NewReader(fields), partReader), closer: partReader}, nil
		},
	}, nil
}

// A reader of several, closing the one that holds a buffer.
type evsMultiReadCloser struct {
	io.Reader
	closer io.Closer
}

// Closes what holds a buffer.
func (self *evsMultiReadCloser) Close() error {
	return self.closer.Close()
}

// POST .../push/<P>/lease {ref_id, base_version, ms}: the seal lease of a git-mode push, retried while another push's
// lease answers 429.
func (self *EvsRepo) takeLease(ctx context.Context, attempt *evsPushAttempt) error {
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/push/{push_id}/lease",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/push/" + evsUrlId(attempt.pushId) + "/lease",
		repoId: self.repoId,
		role:   evsScopeWrite,
		body: &protocol.EvsLeaseRequest{
			RefId: attempt.refId.Bytes(), BaseVersion: attempt.baseVersion,
			Ms: uint32(self.client.settings.SealLeaseDuration.Milliseconds()),
		},
	}
	return self.client.retryRefusingNothing(ctx, func() error { return self.client.http.callMessage(ctx, call, nil) })
}
