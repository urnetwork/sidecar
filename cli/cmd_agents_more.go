package cli

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// ur agents' --wait: ur search's, but with --more and no --wait the longest a call may take, on a terminal or off it,
// since the older index is fetched first. What has landed by then is kept, so the same command run again goes on from
// there.
func urAgentsWaitMs(cli *urCli, text string, more bool) (*int, error) {
	if more && text == "" {
		waitMs := int(sidecar.DefaultSearchToolSettings().WaitMax / time.Millisecond)
		return &waitMs, nil
	}
	return urSearchWaitMs(cli, text)
}

// What an incomplete answer of ur agents says of itself.
func urAgentsPartial(more bool) string {
	if more {
		return "partial: not all of the older index was read; run it again to go on, or narrow it with --since"
	}
	return "partial: the wait elapsed"
}
