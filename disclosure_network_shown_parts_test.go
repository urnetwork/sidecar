//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Use a signed multipart Queue fixture for the sender and a separate signed Settings
// fixture for the operation guard. The part posts must never count as a commit.
func TestNetworkDisclosureMultipartAdmission(t *testing.T) {
	for _, phase := range []string{"retry", "journal refused", "policy changed", "unanswered then changed"} {
		testNetworkDisclosureMultipartAdmissionPhase(t, phase)
	}
}

// One phase of a guarded multipart Queue seal.
func testNetworkDisclosureMultipartAdmissionPhase(t *testing.T, phase string) {
	world := newTestNetworkDisclosureReview(t, false)
	review, _ := world.open("inference:directtest", "en")
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.PartConcurrency = 1
	client.settings.PushRetryCount = 1
	signer := newEvsTestSigner("review multipart")
	plan := evsTestSlotPlan(t, signer, "review multipart", 1025, 2)
	built, _ := evsTestBuildAndCheck(t, signer, plan)
	defer built.Close()
	if len(built.Parts) < 2 || len(built.SlotBodies) == 0 {
		t.Fatalf("%s: expected a multipart statement with seal-only slots", phase)
	}
	ctx, endpoint := client.http.withQueueEndpoint(t.Context())
	source, err := client.queueSource(endpoint)
	if err != nil {
		t.Fatalf("%s: %v", phase, err)
	}
	queue := client.writeQueue()
	store, err := queue.store()
	if err != nil {
		t.Fatalf("%s: %v", phase, err)
	}
	checks, admissions, seals, posts, parts := 0, 0, 0, 0, 0
	attempt := &evsPushAttempt{
		pushId: plan.PushId, built: built, refMode: plan.RefMode, scope: evsScopeWrite,
		partReceipts: make([][]*protocol.EvsUploadReceipt, len(built.Parts)),
		partStaged:   make([][]byte, len(built.Parts)),
		beforeSend: func() error {
			checks++
			return review.Current(t.Context())
		},
	}
	record := &evsQueueRecord{QueueId: NewId(), Source: &source}
	if err := queue.keepFileRequests(store, record, attempt); err != nil {
		t.Fatalf("%s: %v", phase, err)
	}
	prefix := evsQueueFileAttemptName(record.QueueId, attempt.pushId)
	refused := errors.New("seal journal unavailable")
	keep := attempt.beforeSeal
	attempt.beforeSeal = func(seal *protocol.EvsPushRequest) error {
		seals++
		if phase == "journal refused" {
			return refused
		}
		if err := keep(seal); err != nil {
			return err
		}
		if phase == "policy changed" {
			world.showVersionFour()
		}
		return nil
	}
	ctx = context.WithValue(ctx, evsConfigCommitAdmissionKey{}, func() { admissions++ })
	writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		reply := &protocol.EvsPushReply{}
		if !strings.HasSuffix(r.URL.Path, "/push") {
			parts++
			if admissions != posts {
				t.Error("a part marked the commit admitted")
			}
			reply.Place = &protocol.EvsPlace{Minute: 100, Seq: uint32(parts), Length: uint32(len(body))}
		} else {
			posts++
			wire, err := evsCacheReadJson[evsQueueWireFile](store, prefix+"seal")
			if err != nil || wire == nil || wire.Sha256 != sha256.Sum256(body) || wire.ByteCount != int64(len(body)) {
				t.Error("the Queue did not keep the exact seal before posting")
			}
			seal := &protocol.EvsPushRequest{}
			if proto.Unmarshal(body, seal) != nil || !bytes.Equal(seal.Statement, built.Statement.Bytes) ||
				!bytes.Equal(seal.SlotBodies, built.SlotBodies) || len(seal.PartPlaces) != len(built.Parts) || admissions != posts {
				t.Error("the authorized seal changed or did not follow admission")
			}
			if phase == "retry" && posts == 1 {
				evsTestRefuse(w, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
					PushId: plan.PushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING}})
				return
			}
			if phase == "unanswered then changed" {
				world.showVersionFour()
				evsTestRefuse(w, &evsTestRefusal{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{
					PushId: plan.PushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE,
					Outcome: protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN}})
				return
			}
			reply.Version = 8
		}
		encoded, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
		w.Write(encoded)
	})}
	reply, err := client.Repo(plan.RepoId).sendPush(ctx, attempt)
	if admissions != posts || parts != seals*len(built.Parts) {
		t.Fatalf("%s: %d parts, %d journal calls, %d admissions and %d posts", phase, parts, seals, admissions, posts)
	}
	switch phase {
	case "retry":
		if err != nil || reply.GetVersion() != 8 || seals != 2 || posts != 2 || checks != parts+posts {
			t.Fatalf("%s: missing-parts retry returned %v after %d checks, %d seals and %d posts", phase, err, checks, seals, posts)
		}
	case "journal refused":
		if !errors.Is(err, refused) || reply != nil || seals != 1 || posts != 0 || checks != parts {
			t.Fatalf("%s: journal failure returned %v after %d checks and %d posts", phase, err, checks, posts)
		}
	case "policy changed":
		if !errors.Is(err, ErrDisclosureChanged) || reply != nil || seals != 1 || posts != 0 || checks <= parts {
			t.Fatalf("%s: changed review returned %v after %d checks and %d posts", phase, err, checks, posts)
		}
	case "unanswered then changed":
		var unsettled *evsUnsettledPushError
		if !errors.As(err, &unsettled) || !errors.Is(err, ErrDisclosureChanged) || reply != nil || seals != 1 || posts != 1 || checks != parts+2 {
			t.Fatalf("%s: unanswered seal returned %v after %d checks and %d posts", phase, err, checks, posts)
		}
	}
}
