//go:build ios_extension || sidecar_http

package sidecar

import (
	"context"
	"time"
)

// These builds sign nothing that api judges by who is let in; the app does, and tells api (identity_let_in_api.go).
type sidecarLetIns struct{}

func (self *sidecarLetIns) restored(sinceMs int64) {}

func (self *Sidecar) letInsNow(ctx context.Context) {}

func (self *Sidecar) followLetIns(ctx context.Context) {}

func (self *Sidecar) removeWaitsLetIn(remove *sidecarPendingRemove) time.Duration { return 0 }

func (self *Sidecar) cascadeWith(remove *sidecarPendingRemove) *LetInCascade { return nil }

func (self *Sidecar) removeNotLetIn(remove *sidecarPendingRemove, err error) bool { return false }
