//go:build !sidecar_http && !ios_extension

// The check that stands before each delete of a removal whose repo can come back (§11.12's Migration). A shredding repo
// never does, but a moved one turns arriving again whenever its person moves it back up, also while the store still
// deletes what the move away left. evs's job puts the check on the context it runs under, and whoever deletes for it,
// evs or gkm's ShredGroup, asks it at each delete: the check reads repo/ anew and answers until when that read lets a
// delete land, which the store itself holds the delete to. So a delete lands within a known time of the read that
// allowed it, and an arrival that waits that time out before it takes a copy as standing loses nothing to one
// (evsservice's shred.go and place.go).

package sidecar

import (
	"context"
	"time"
)

// The context key for the removal check.
type evsRemovalCheckKey struct{}

// ctx for a removal's deletes: check answers the time a delete it allows must land by, or why the removal ends.
func WithEvsRemovalCheck(ctx context.Context, check func(ctx context.Context) (time.Time, error)) context.Context {
	return context.WithValue(ctx, evsRemovalCheckKey{}, check)
}

// The context one delete of a removal goes under, asked right before that delete: ctx with the deadline its check gives,
// ctx itself where it carries no check, or the check's error, after which nothing more is deleted.
func EvsRemovalDeleteContext(ctx context.Context) (context.Context, error) {
	check, ok := ctx.Value(evsRemovalCheckKey{}).(func(ctx context.Context) (time.Time, error))
	if !ok {
		return ctx, nil
	}
	deadline, err := check(ctx)
	if err != nil {
		return nil, err
	}
	return WithBlobDeadline(ctx, deadline), nil
}
