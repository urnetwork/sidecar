//go:build ios_extension || sidecar_http

package sidecar

import (
	"context"
	"time"
)

// These builds sign nothing that api judges by who is let in; the app does, and tells api (identity_let_in_api.go).
type sidecarLetIns struct{}

// Does nothing on these builds, which report no restored let-ins to api.
func (self *sidecarLetIns) restored(sinceMs int64) {}

// Does nothing on these builds, which keep no let-ins to tell api about.
func (self *Sidecar) letInsNow(ctx context.Context) {}

// Does nothing on these builds, which have no let-ins to follow.
func (self *Sidecar) followLetIns(ctx context.Context) {}

// No wait: these builds hold no removal back for who was let in.
func (self *Sidecar) removeWaitsLetIn(remove *sidecarPendingRemove) time.Duration { return 0 }

// Nil: these builds remove no other devices along with one.
func (self *Sidecar) cascadeWith(remove *sidecarPendingRemove) *LetInCascade { return nil }

// Always false, so that an error of a removal is treated as any other.
func (self *Sidecar) removeNotLetIn(remove *sidecarPendingRemove, err error) bool { return false }
