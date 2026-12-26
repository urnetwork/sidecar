// A request that nobody waits for any more, on every leg (§16.6; RECORD §8, approval_use's state 4): a program, a parent agent or a
// deadline ended the run that asked, and no person took the request back.
//
//	says      one approval_use entry with state retired and no use, by the device that asked, beside the request and by
//	          its route. It cancels nothing (QD-2017): only a confirmed person signs a cancel
//	counts    only by the device that asked, for the very request it filed: another device's entry hides nothing and
//	          changes no row
//	shown     the request stays in its approvers' lists until it runs out, as one that is no longer waited for. A denial
//	          takes it off them as before. An approval would do nothing, so none is signed (ErrApprovalRetired)
//	decided   a request that was answered before stands as it was answered: none is filed for it where the answer is known
//	          here, and one that crosses an answer changes nothing of it
//	older     a reader that doesn't know the state drops the entry's body, and reads no use from it

package sidecar

import (
	"bytes"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// ApprovalUseBody.state of a request that its device no longer waits for. States 1 to 3 are uses (approvalUseState).
const approvalUseRetired = 4

// The device that asked no longer waits for the request, so an approval would do nothing, and none was signed.
var ErrApprovalRetired = errors.New("the run that asked for this has ended, so approving it does nothing: nothing was signed")

// Whether use is a use that was taken, and not the note that nobody waits, or a state that this version doesn't know.
func approvalUseTaken(use *protocol.ApprovalUseBody) bool {
	return 1 <= use.GetState() && use.GetState() <= 3
}

// Files that this device no longer waits for request, which it filed, in the log the request went to and by the same
// route. It takes nobody's approval back, and changes no notice.
func (self *RecordApprovals) FileRetired(request *StoredApprovalRequest) (*RecordEntryRef, error) {
	if request == nil {
		return nil, fmt.Errorf("%w: no request", ErrRecordDraftInvalid)
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalUseBody{
		ApprovalId:    request.ApprovalId().Bytes(),
		PayloadSha256: bytes.Clone(request.Request.GetPayloadSha256()),
		State:         approvalUseRetired,
		OutcomeMillis: self.writer.clock.Now().UnixMilli(),
	})
	if err != nil {
		return nil, err
	}
	return self.fileOwn(request, RecordKindApprovalUse, stored)
}

// The entries of logId that say that a request is no longer waited for, those whose writer's right was not judged not
// among them.
func (self *RecordApprovals) retiredIn(logId Id) map[Id][]*approvalRetired {
	approvalIdRetired := map[Id][]*approvalRetired{}
	entries, _ := self.reader.EntriesOfKinds(logId, 0, RecordKindApprovalUse)
	for _, entry := range entries {
		use := &protocol.ApprovalUseBody{}
		if entry.Body == nil || proto.Unmarshal(entry.Body, use) != nil || use.GetState() != approvalUseRetired || len(use.GetApprovalId()) != recordIdByteCount {
			continue
		}
		approvalId := recordIdOf(use.GetApprovalId())
		approvalIdRetired[approvalId] = append(approvalIdRetired[approvalId], &approvalRetired{
			writerSidecarId: recordIdOf(entry.Header.Header.GetWriterSidecarId()), payloadSha256: use.GetPayloadSha256(),
		})
	}
	return approvalIdRetired
}

// One such entry: who wrote it, and of which action.
type approvalRetired struct {
	writerSidecarId Id
	payloadSha256   []byte
}

// Whether it is the word of the device that filed request, which writerSidecarId wrote.
func (self *approvalRetired) of(request *StoredApprovalRequest, writerSidecarId Id) bool {
	return self.writerSidecarId == writerSidecarId && bytes.Equal(request.Request.GetRequesterSidecarId(), writerSidecarId[:]) &&
		bytes.Equal(self.payloadSha256, request.Request.GetPayloadSha256())
}
