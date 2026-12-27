// The native host's frames, which sidecar's nativehost has for every host of URnetwork's extension.

package cli

import (
	"encoding/json"
	"io"

	"github.com/urnetwork/sidecar/nativehost"
)

// Chrome's limit on one message from a native host.
const nativeHostMaxFrameByteCount = nativehost.MaxFrameByteCount

type nativeHostChunk = nativehost.Chunk

func readNativeHostFrame(reader io.Reader, maxByteCount int) ([]byte, error) {
	return nativehost.ReadFrame(reader, maxByteCount)
}

func writeNativeHostFrame(writer io.Writer, message []byte) error {
	return nativehost.WriteFrame(writer, message)
}

func writeNativeHostReply(writer io.Writer, id json.RawMessage, reply []byte, chunkByteCount int) error {
	return nativehost.WriteReply(writer, id, reply, chunkByteCount)
}
