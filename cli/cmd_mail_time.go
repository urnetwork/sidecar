// A mail command uses one snapshot for every date it shows or
// confirms. Access it lazily so a command without dates can stay local.

package cli

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The zone of one network for the duration of this command.
type urMailClock func() *sidecar.TimeZone

// Read the zone at most once, including a failed read on an older daemon.
func (self *urCli) mailClock(ctx context.Context, network string) urMailClock {
	return sync.OnceValue(func() *sidecar.TimeZone { return self.networkZone(ctx, network) })
}

// A time as a person reads it. A nil clock is UTC for a test without a daemon.
func (self urMailClock) text(millis int64) string {
	if millis == 0 {
		return ""
	}
	if self == nil {
		return sidecar.ToolMillisText(millis)
	}
	zone := self()
	text := time.UnixMilli(millis).In(zone.Location).Format(time.RFC3339Nano)
	if !zone.IsNetworks {
		text += " (" + zone.Text() + ")"
	}
	return text
}

// An id's timestamp can be wider than a signed millisecond count.
func (self urMailClock) message(millis uint64) string {
	return self.text(urMailMillisOf(millis))
}

// The attribution in an outgoing message must never disclose the
// device or network's zone to the recipient.
func urMailQuotedTime(millis uint64) string {
	if millis == 0 {
		return ""
	}
	return time.UnixMilli(urMailMillisOf(millis)).UTC().Format(time.RFC3339)
}
