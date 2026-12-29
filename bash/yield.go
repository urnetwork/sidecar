//go:build !js

package bash

import (
	"context"
	"io"
)

// Only a page has to stop for others: see yield_js.go.
func yielding(ctx context.Context) context.Context { return ctx }

func yieldingInput(_ context.Context, input io.Reader) io.Reader { return input }

const hasAwk = true
