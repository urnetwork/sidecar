//go:build !ios_extension && sidecar_http

// The sidecar_http leg follows no network's log and is no approver's device, so it delivers no answer
// (record_approval_deliver.go) and takes none.

package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// See record_approval_open.go.
func (self *Sidecar) approvalDeliveries() ApprovalDeliveries {
	return nil
}

// See record_approval_deliver.go.
func approvalSignedBy(storedSigned []byte, signerId Id) bool {
	signed := &bridge.Signed{}
	return proto.Unmarshal(storedSigned, signed) == nil && recordIdOf(signed.GetSignerId()) == signerId
}

// See record_approval_deliver.go.
type approvalDeliveryKeys interface{}

// See record_approval_deliver.go.
func (self *ApprovalApprover) deliverFiled(ctx context.Context, authority SidecarAuthority, ref *RecordEntryRef, request *StoredApprovalRequest, storedSigned []byte) {
}

// See record_approval_deliver.go.
func (self *ApprovalApprover) deliverCancel(ctx context.Context, authority SidecarAuthority, ref *RecordEntryRef, approvalId Id, storedSigned []byte) {
}
