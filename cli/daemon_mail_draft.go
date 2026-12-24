// The daemon's methods for the messages a person has not sent (mail_draft.go; DESIGN-UI.md B1, B12; §18.5): a
// remote-mode app's drafts are in ur daemon's sealed state, since the app has none of its own.
//
//	mail.drafts        the drafts of this device's member, the one kept last first (MailClient.Drafts), as many as one
//	                   answer holds: next says where the rest begins, and the next call's after is that
//	mail.keep_draft    keeps one (MailClient.KeepDraft); reason says why it was not: full or erased
//	mail.drop_draft    lets one go (MailClient.DropDraft)
//
// They are for the person's own app: a caller under a harness, or one nobody can name, gets none of them, so an agent
// neither reads what a person is writing nor writes into it. None of them sends, signs or asks for an approval.

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
)

const (
	urMethodMailDrafts    = "mail.drafts"
	urMethodMailKeepDraft = "mail.keep_draft"
	urMethodMailDropDraft = "mail.drop_draft"
)

// Why a draft was not kept (urMailKeepDraftReply.Reason).
const (
	urMailDraftFull   = "full"
	urMailDraftErased = "erased"
)

// The most bytes of drafts one mail.drafts answers, as its JSON: 16 MiB, far under what a client reads
// (DaemonClientSettings.AnswerByteCount), and four of the longest drafts.
const urMailDraftsMaxByteCount = 16 * 1024 * 1024

// A draft's place among the others, the one kept last first.
type urMailDraftPlace struct {
	UpdatedMillis int64      `json:"updated_ms"`
	Id            sidecar.Id `json:"id"`
}

// mail.drafts' params: After is the next of the answer before, none for the first ones.
type urMailDraftsParams struct {
	Network string            `json:"network,omitempty"`
	After   *urMailDraftPlace `json:"after,omitempty"`
}

// mail.keep_draft's params.
type urMailKeepDraftParams struct {
	Network string             `json:"network,omitempty"`
	Draft   *sidecar.MailDraft `json:"draft"`
}

// mail.drop_draft's params.
type urMailDropDraftParams struct {
	Network string      `json:"network,omitempty"`
	Id      *sidecar.Id `json:"id"`
}

// mail.drafts' reply: Next is set where more drafts follow.
type urMailDraftsReply struct {
	Drafts []*sidecar.MailDraft `json:"drafts"`
	Next   *urMailDraftPlace    `json:"next,omitempty"`
}

// The part of drafts, the one kept last first, that comes after a place, within maxByteCount and never without the first
// of it. One kept since the answer before is at the front again, so the parts after it lose none.
func urMailDraftsPart(drafts []*sidecar.MailDraft, after *urMailDraftPlace, maxByteCount int) (*urMailDraftsReply, error) {
	reply := &urMailDraftsReply{Drafts: []*sidecar.MailDraft{}}
	byteCount := 0
	for _, draft := range drafts {
		if after != nil && cmp.Or(cmp.Compare(after.UpdatedMillis, draft.UpdatedMillis), strings.Compare(draft.Id.String(), after.Id.String())) <= 0 {
			continue
		}
		encoded, err := json.Marshal(draft)
		if err != nil {
			return nil, err
		}
		if byteCount += len(encoded); 0 < len(reply.Drafts) && maxByteCount < byteCount {
			last := reply.Drafts[len(reply.Drafts)-1]
			reply.Next = &urMailDraftPlace{UpdatedMillis: last.UpdatedMillis, Id: last.Id}
			break
		}
		reply.Drafts = append(reply.Drafts, draft)
	}
	return reply, nil
}

// mail.keep_draft's reply: empty where it was kept.
type urMailKeepDraftReply struct {
	Reason string `json:"reason,omitempty"`
}

// The methods, the mailbox by screen: the person's own app's alone.
func urMailDraftMethods(screen func(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailInboxClient, error)) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodMailDrafts,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailDraftsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				drafts, err := inbox.Drafts(ctx)
				if err != nil {
					return nil, err
				}
				return urMailDraftsPart(drafts, params.After, urMailDraftsMaxByteCount)
			},
		},
		{
			Name: urMethodMailKeepDraft,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailKeepDraftParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				err = inbox.KeepDraft(ctx, params.Draft)
				switch {
				case errors.Is(err, sidecar.ErrMailDraftErased):
					return &urMailKeepDraftReply{Reason: urMailDraftErased}, nil
				case errors.Is(err, sidecar.ErrMailDraftFull):
					return &urMailKeepDraftReply{Reason: urMailDraftFull}, nil
				case err != nil:
					return nil, err
				}
				return &urMailKeepDraftReply{}, nil
			},
		},
		{
			Name: urMethodMailDropDraft,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailDropDraftParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if params.Id == nil {
					return nil, errors.New("no draft id")
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				if err := inbox.DropDraft(ctx, *params.Id); err != nil {
					return nil, err
				}
				return &urMailDoneReply{}, nil
			},
		},
	}
}
