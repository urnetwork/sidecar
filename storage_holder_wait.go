//go:build !ios_extension

// Whether somebody waits for what a call asks of the device that holds the store (§9.9, §11.11's offline row). A
// link to a holder that is away tries it again on a long schedule, which after a night's sleep stands at ten minutes; a
// call marked here that finds it away has the link try soon and often instead (StorageHolderLink.Await), since the
// person who asked would otherwise wait out that schedule with the holder up again. An app's reads, lists and searches,
// a request at the daemon's socket and a read that waits for its holder are marked; upkeep, syncs, the write queue, the
// record's pushes and an open view's refreshes by its own clock are not, so a device nobody uses keeps the long schedule.
// An app that reads through the daemon says of such a refresh that nobody waits for it (daemonRpcRequest.UrUnwaited),
// since the daemon can't tell it from a person's own request.

package sidecar

import "context"

// The context key of a call somebody waits for.
type holderWaitKey struct{}

// ctx for the calls of somebody who waits for their answers (see the file header).
func WithHolderWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, holderWaitKey{}, true)
}

// ctx for what goes on with nobody waiting inside the calls of somebody who does, a view's refresh by its own clock.
func WithoutHolderWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, holderWaitKey{}, false)
}

// Whether ctx says that nobody waits for its call. One that says neither may have somebody waiting.
func holderUnwaited(ctx context.Context) bool {
	waited, ok := ctx.Value(holderWaitKey{}).(bool)
	return ok && !waited
}

// Whether somebody waits for the call of ctx.
func HolderWaited(ctx context.Context) bool {
	waited, _ := ctx.Value(holderWaitKey{}).(bool)
	return waited
}
