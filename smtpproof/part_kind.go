package smtpproof

// What a part's records are for (DESIGN-DETAILS 3.2.5), which a part is of one kind of.
type partKind uint8

const (
	// Part 1, the key part: Z1 and the EHLO record.
	partKindKey partKind = iota + 1
	// A group of envelope commands, or none, and the replies to what came before.
	partKindEnvelope
	// BDAT's command (BDAT mode) and the header block's first record, with the envelope's last replies.
	partKindMessage
	// One later header record.
	partKindHeader
	// One DATA body record, and on the last part the end mark.
	partKindBody
)
