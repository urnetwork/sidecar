//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The broker's stored result a use's reference holds.
func ParseComputeBudgetRaiseReference(reference []byte) (*protocol.ComputeBudgetRaiseAnswer, error) {
	answer := &protocol.ComputeBudgetRaiseAnswer{}
	if err := proto.Unmarshal(reference, answer); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrComputeBudgetRaiseAnswer, err)
	}
	return answer, nil
}

// When the broker took answer's raise, whose UTC day or month it lifts: a lost answer can reach the device in a later
// one. An answer that does not say is taken when it completed.
func computeBudgetRaiseTime(answer *protocol.ComputeBudgetRaiseAnswer, completed time.Time) time.Time {
	if createMs := answer.GetCreateMs(); 0 < createMs {
		return time.UnixMilli(createMs)
	}
	return completed
}
