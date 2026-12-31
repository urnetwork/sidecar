package sidecar

import (
	"encoding/hex"
)

// An id from the one text that we write it in ourselves: 32 lowercase hex digits, as in a stored file's name, a record and
// signed bytes. An id that a person, an agent or another program gives is read with ParseId (owner decision 1740).
func ParseIdDigits(text string) (Id, error) {
	id, err := ParseId(text)
	if err != nil || hex.EncodeToString(id[:]) != text {
		return Id{}, errInvalidId
	}
	return id, nil
}

// Whether text is an id as ParseIdDigits reads it.
func isIdDigits(text string) bool {
	_, err := ParseIdDigits(text)
	return err == nil
}
