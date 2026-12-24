// The daemon's methods for the messages a person has not sent (mail_draft.go; DESIGN-UI.md B1, B12; §18.5): a
// remote-mode app's drafts are in ur daemon's sealed state, since the app has none of its own.
//
//	mail.drafts        the drafts of this device's member, the one kept last first (MailClient.Drafts), as many as one
//	                   answer holds: rest names the others, which the next call asks for
//	mail.keep_draft    keeps one (MailClient.KeepDraft); reason says why it was not: full or erased
//	mail.drop_draft    lets one go (MailClient.DropDraft)
//
// They are for the person's own app: a caller under a harness, or one nobody can name, gets none of them, so an agent
// neither reads what a person is writing nor writes into it. None of them sends, signs or asks for an approval.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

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

// mail.drafts' params: Ids is the rest of the answer before, none for the first one.
type urMailDraftsParams struct {
	Network string       `json:"network,omitempty"`
	Ids     []sidecar.Id `json:"ids,omitempty"`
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

// mail.drafts' reply: Rest names the drafts that did not fit, the one kept last first.
type urMailDraftsReply struct {
	Drafts []*sidecar.MailDraft `json:"drafts"`
	Rest   []sidecar.Id         `json:"rest,omitempty"`
}

// The first of drafts, the one kept last first, within maxByteCount and never without one, and the ids of the others.
// With ids, of the drafts they name alone: by name, so that one kept again since the answer before is still among them,
// as it is now, and one that is gone is not.
func urMailDraftsPart(drafts []*sidecar.MailDraft, ids []sidecar.Id, maxByteCount int) (*urMailDraftsReply, error) {
	reply := &urMailDraftsReply{Drafts: []*sidecar.MailDraft{}}
	byteCount := 0
	for _, draft := range drafts {
		if len(ids) != 0 && !slices.Contains(ids, draft.Id) {
			continue
		}
		if len(reply.Rest) == 0 {
			encoded, err := json.Marshal(draft)
			if err != nil {
				return nil, err
			}
			if byteCount += len(encoded); len(reply.Drafts) == 0 || byteCount <= maxByteCount {
				reply.Drafts = append(reply.Drafts, draft)
				continue
			}
		}
		reply.Rest = append(reply.Rest, draft.Id)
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
				return urMailDraftsPart(drafts, params.Ids, urMailDraftsMaxByteCount)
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
