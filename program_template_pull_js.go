//go:build js && !ios_extension && !sidecar_http

// A page runs no template and pushes nothing.
package sidecar

import (
	"context"
	"time"
)

// See program_template_pull.go. A page makes no host of it.
type templatePullHostArgs struct {
	member     *Sidecar
	owner      ProgramTemplateOwner
	program    Id
	run        Id
	connection Id
	repository string
	prefix     string
	base       string
	pauseLimit time.Duration
	clock      Clock
	settings   *ThreadSettings
	current    func(ctx context.Context) error
}

// None, so a branch stays in EVS.
func newTemplatePublishHost(args templatePullHostArgs) templatePublishHost {
	return nil
}
