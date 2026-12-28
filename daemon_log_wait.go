//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A call's wait for its network's log. A daemon that a command has just started reads that log for some seconds before
// it can name one of the record's logs or judge a push, so the call waits (Sidecar.AwaitLogStanding), and:
//   - the log is read now, not at the follower's next interval
//   - the person hears of a wait that takes more than a moment, and why (DaemonLogWait)
//   - a caller that leaves meanwhile ends it, and nothing the call would have done is done
//   - a log that this device has failed to read for longer than a wait takes, as with no network, is waited for shortly
//   - the wait is not the request's own work, so its bound stands still (daemon_request_bound.go)

package sidecar

import (
	"context"
	"errors"
	"time"
)

// The notification a call sends its caller once it has waited a moment for the network's log, its params DaemonLogWait.
const DaemonLogWaitMethod = "network.log_wait"

// DaemonLogWaitMethod's params.
type DaemonLogWait struct {
	// The most the call waits, from its start.
	TimeoutMs int64 `json:"timeout_ms"`
	// What keeps this device from the log so far, a person's words, empty while its first read is still under way.
	Reason string `json:"reason,omitempty"`
}

// How a call waits for its network's log. DefaultDaemonLogWaitSettings has the values below.
type DaemonLogWaitSettings struct {
	// 20 s: a device's first log lands some seconds after its sign-in, and a daemon's start reads it again.
	Timeout time.Duration
	// 5 s: the wait once the reads have failed for longer than Timeout already, enough for the one asked for now. A
	// script on a device with no network waits this long at each command, not Timeout.
	FailingTimeout time.Duration
	// 1 s: how long a call waits before its caller hears of it.
	NoticeDelay time.Duration
}

// The values in the settings' comments.
func DefaultDaemonLogWaitSettings() *DaemonLogWaitSettings {
	return &DaemonLogWaitSettings{Timeout: 20 * time.Second, FailingTimeout: 5 * time.Second, NoticeDelay: 1 * time.Second}
}

// The call's caller left while it waited, so there is nobody to act for.
var errDaemonCallerLeft = errors.New("the caller left while the call waited for the network's log")

// The context key of a daemon's call.
type daemonCallKey struct{}

// ctx, carrying the call it runs for.
func withDaemonCall(ctx context.Context, call *DaemonCall) context.Context {
	return context.WithValue(ctx, daemonCallKey{}, call)
}

// The call ctx runs for, nil for none.
func daemonCallOf(ctx context.Context) *DaemonCall {
	call, _ := ctx.Value(daemonCallKey{}).(*DaemonCall)
	return call
}

// Waits until this device's follower stands or refuses the network's log, as settings say (the file's comment). An error
// only where the wait's own caller is gone, ctx's end or the session's: the call then does nothing more. A log that does
// not stand in time is what comes next to say, with SidecarConfigFollower.UnreadReason. Nil settings are the defaults.
func (self *Sidecar) AwaitLogStanding(ctx context.Context, settings *DaemonLogWaitSettings) error {
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() != nil {
		return nil
	}
	if settings == nil {
		settings = DefaultDaemonLogWaitSettings()
	}
	timeout := settings.Timeout
	if since := follower.Status().FailingSince; !since.IsZero() && timeout < clockOrReal(self.clock).Now().Sub(since) {
		timeout = min(timeout, settings.FailingTimeout)
	}
	follower.FollowNow()
	defer daemonPersonWait(ctx)()
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	left := make(<-chan struct{})
	if call := daemonCallOf(ctx); call != nil {
		if call.SessionDone != nil {
			left = call.SessionDone
		}
		if call.Notify != nil && settings.NoticeDelay < timeout {
			defer clockOrReal(self.clock).AfterFunc(settings.NoticeDelay, func() {
				wait := &DaemonLogWait{TimeoutMs: timeout.Milliseconds(), Reason: follower.unreadCause()}
				// refused once the call has answered, and then there is nothing to say
				_ = call.Notify(DaemonLogWaitMethod, wait)
			})()
		}
	}
	go func() {
		select {
		case <-left:
			cancel()
		case <-waitCtx.Done():
		}
	}()
	// what it answers, ctx's end and the caller's aside, comes next to say
	_, _ = follower.WaitStanding(waitCtx)
	select {
	case <-left:
		return errDaemonCallerLeft
	default:
		return ctx.Err()
	}
}
