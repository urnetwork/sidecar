//go:build ios_extension || sidecar_http

package sidecar

import (
	"context"
	"time"
)

// These builds sign nothing that api judges by who is let in; the app does, and tells api (identity_let_in_api.go).
type sidecarLetIns struct{}

// Nothing: see the file's header.
func (self *sidecarLetIns) restored(sinceMs int64) {}

// Nothing: see the file's header.
func (self *Sidecar) letInsNow(ctx context.Context) {}

// Nothing: see the file's header.
func (self *Sidecar) followLetIns(ctx context.Context) {}

// No wait: see the file's header.
func (self *Sidecar) removeWaitsLetIn(remove *sidecarPendingRemove) time.Duration { return 0 }

// Nothing is said of the others: see the file's header.
func (self *Sidecar) cascadeWith(remove *sidecarPendingRemove) *LetInCascade { return nil }

// No answer of api's is about who is let in here: see the file's header.
func (self *Sidecar) removeNotLetIn(remove *sidecarPendingRemove, err error) bool { return false }
