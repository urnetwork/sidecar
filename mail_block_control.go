//go:build !ios_extension && !sidecar_http && !js

// The native and remote SDKs use the same owner operations. This is
// available only over a confirmed app call, never as an agent tool.
package sidecar

import "context"

// One confirmed operation shared by local and remote application calls.
type MailBlockRequest struct {
	Review    string `json:"review,omitempty"`
	Network   string `json:"network,omitempty"`
	Action    string `json:"action"`
	Key       string `json:"key,omitempty"`
	Choice    string `json:"choice,omitempty"`
	MessageId *Id    `json:"message_id,omitempty"`
	// The contacts' addresses of the action contacts (SetContactAddresses), none where the app may not read them.
	Contacts []string `json:"contacts,omitempty"`
}

// The optional answer to an operation, with neither keys nor request destinations.
type MailBlockResult struct {
	Count   *int32            `json:"count,omitempty"`
	Batch   *MailBlockBatch   `json:"batch,omitempty"`
	History *MailBlockHistory `json:"history,omitempty"`
}

// Rejects mixed or incomplete arguments before dispatching an owner operation.
func (self *MailClient) BlockRequest(ctx context.Context, request *MailBlockRequest) (*MailBlockResult, error) {
	if request == nil || (request.Review != "") != (request.Action == "finish_reviewed") || (request.MessageId != nil) != (request.Action == "sender" || request.Action == "preview_sender") || (request.Key != "") != (request.Action == "decide" || request.Action == "unblock") || (request.Choice != "") != (request.Action == "decide") || len(request.Contacts) != 0 && request.Action != "contacts" {
		return nil, ErrMailBlockChoice
	}
	result := &MailBlockResult{}
	var err error
	switch request.Action {
	case "count":
		var count int32
		count, err = self.BlockPreviewCount(ctx)
		if err == nil {
			result.Count = &count
		}
	case "spam":
		result.Batch, err = self.GetSpamBlockBatch(ctx)
	case "batch":
		result.Batch, err = self.GetBlockBatch(ctx)
	case "contacts":
		self.SetContactAddresses(request.Contacts)
	case "decide":
		err = self.DecideBlock(ctx, request.Key, request.Choice)
	case "finish_reviewed":
		result.Batch, err = self.finishBlockBatch(ctx, request.Review)
	case "finish":
		result.Batch, err = self.FinishBlockBatch(ctx)
	case "history":
		result.History, err = self.GetBlockHistory(ctx)
	case "unblock":
		err = self.Unblock(ctx, request.Key)
	case "preview_sender":
		if *request.MessageId == (Id{}) {
			return nil, ErrMailBlockChoice
		}
		result.Batch, err = self.beginBlockBatch(ctx, *request.MessageId, false, true)
	case "sender":
		result.Batch, err = self.BlockSender(ctx, *request.MessageId)
	default:
		err = ErrMailBlockChoice
	}
	return result, err
}
