//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether err is the end of a request's stream because the two devices' session moved under it (stream_session.go), which
// says nothing of the request: a stream opened now runs on the new session.
func storageLogSessionMoved(err error) bool {
	var ended *SocketCodeError
	return errors.As(err, &ended) && errors.Is(ended.Err, ErrSocketReset) && ended.ResetCode == protocol.StreamResetCode_RST_IDENTITY
}
