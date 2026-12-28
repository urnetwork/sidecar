package goapp

import (
	"context"
	"sync"
)

// Runs one call for each input, at most maxCount at once, and returns the results in the inputs' order. The first error
// ends the calls that haven't begun, and cancels the context of those that have.
func inParallel[In any, Out any](ctx context.Context, maxCount int, inputs []In, run func(ctx context.Context, input In) (Out, error)) ([]Out, error) {
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	outputs := make([]Out, len(inputs))
	slots := make(chan struct{}, max(1, maxCount))
	waitGroup := sync.WaitGroup{}
	for i, input := range inputs {
		slots <- struct{}{}
		if runCtx.Err() != nil {
			break
		}
		waitGroup.Go(func() {
			defer func() { <-slots }()
			output, err := run(runCtx, input)
			if err != nil {
				cancel(err)
				return
			}
			outputs[i] = output
		})
	}
	waitGroup.Wait()
	if err := context.Cause(runCtx); err != nil {
		return nil, err
	}
	return outputs, nil
}
