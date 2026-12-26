//go:build !ios_extension && !sidecar_http

package tuning

import (
	"context"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// What a Sidecar has for Models.
type coreModels interface {
	// The catalog's entry for a model named without its effort.
	HarnessTunedEntry(ctx context.Context, model string) (*sidecar.InferCatalogEntry, error)
	HarnessListedModel(ctx context.Context, name string) (string, error)
	RunHarnessTrial(ctx context.Context, args *sidecar.HarnessTrialArgs) (*sidecar.HarnessTrialResult, error)
}

type catalogModels struct {
	coreModels
}

// The models of a Sidecar's catalog.
func modelsOf(core coreModels) Models {
	return &catalogModels{coreModels: core}
}

// See Models.
func (self *catalogModels) Subject(ctx context.Context, model string) (*Subject, error) {
	entry, err := self.HarnessTunedEntry(ctx, model)
	if err != nil {
		return nil, err
	}
	if !entry.Tools {
		return nil, fmt.Errorf("%w: %s calls no tools", ErrState, model)
	}
	return NewSubject(entry), nil
}
