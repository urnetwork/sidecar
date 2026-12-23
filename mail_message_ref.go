//go:build !ios_extension

// The name of a stored message, on every leg: an approval's one completion names the message it acts on on the HTTP
// leg too (mail_completion.go), which links no mail client.

package sidecar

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
