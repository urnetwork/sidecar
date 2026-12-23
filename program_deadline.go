//go:build !ios_extension && !sidecar_http

// The program digest, signed body and agentx archive all use positive,
// integral seconds. No deadline means no member (QD-2046).
package sidecar

import (
	"encoding/json/jsontext"
	"fmt"
	"math"
	"strconv"
	"time"
)

// A continuous program uses each item's arrival and cannot set a deadline
// for the whole program.
func (self *Program) checkDeadlines() error {
	if self.QuestionTimeout < 0 || self.QuestionTimeout%time.Second != 0 {
		return fmt.Errorf("%w: choose whole seconds for a question to wait", ErrProgramInvalid)
	}
	open := self.DeclaredWork != nil && self.DeclaredWork.OpenEnded
	if self.Deadline < 0 || self.ItemDeadline < 0 || self.Deadline%time.Second != 0 || self.ItemDeadline%time.Second != 0 ||
		open && self.Deadline != 0 || !open && self.ItemDeadline != 0 {
		return fmt.Errorf("%w: choose whole seconds per run, or per item for open-ended work", ErrProgramInvalid)
	}
	return nil
}

// Validate unsigned input before converting to a signed duration.
func (self *Program) setDeadlineSeconds(run, item, question uint64) error {
	if most := math.MaxInt64 / uint64(time.Second); most < run || most < item || most < question {
		return fmt.Errorf("%w: program deadline too long", ErrProgramInvalid)
	}
	self.Deadline = time.Duration(run) * time.Second
	self.ItemDeadline = time.Duration(item) * time.Second
	self.QuestionTimeout = time.Duration(question) * time.Second
	return self.checkDeadlines()
}

// An absent archive field is distinct from a supplied zero or null.
type agentxDeadlineSeconds uint64

// Never round a fraction or decode through a float.
func (self *agentxDeadlineSeconds) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	if decoder.PeekKind() != jsontext.KindNumber {
		return agentxRefusal("archive deadline")
	}
	value, err := decoder.ReadValue()
	if err != nil {
		return err
	}
	seconds, err := strconv.ParseUint(string(value), 10, 64)
	if err != nil || seconds == 0 || seconds > math.MaxInt64/uint64(time.Second) {
		return agentxRefusal("archive deadline")
	}
	*self = agentxDeadlineSeconds(seconds)
	return nil
}
