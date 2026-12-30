package bash

import (
	"context"
	"io"
)

const copiesOwnInput = false

// The interpreter puts a struct around it, and no pipe.
func openOwnInput(_ context.Context, stdin io.Reader) (io.Reader, error) { return stdin, nil }
