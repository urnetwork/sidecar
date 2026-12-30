//go:build !ios_extension

// How a message is named, wherever a list, a draft or an app names one: also where no inbox is read (sidecar_http), as an
// approval's one completion names the message it acts on there (mail_completion.go).

package sidecar

import (
	"fmt"
	"strings"
)

// A message as a list names it.
type MailMessageRef struct {
	// Its IndexEntry's month, a group message's own for a group message.
	Month MailYearMonth
	Id    Id
}

// <yyyymm>/<message id>, the id mail_list and the apps name a message by.
func (self MailMessageRef) String() string {
	return self.Month.String() + "/" + self.Id.String()
}

// The message an id names, <yyyymm>/<message id>; ErrMailClientInvalid for anything else.
func ParseMailMessageRef(text string) (MailMessageRef, error) {
	monthText, idText, ok := strings.Cut(text, "/")
	if !ok {
		return MailMessageRef{}, fmt.Errorf("%w: a message id is <yyyymm>/<message id>", ErrMailClientInvalid)
	}
	month, ok := ParseMailYearMonth(monthText)
	if !ok {
		return MailMessageRef{}, fmt.Errorf("%w: a message id's month is six digits, like 202603", ErrMailClientInvalid)
	}
	messageId, err := ParseId(idText)
	if err != nil || messageId == (Id{}) {
		return MailMessageRef{}, fmt.Errorf("%w: a message id names no message", ErrMailClientInvalid)
	}
	return MailMessageRef{Month: month, Id: messageId}, nil
}
