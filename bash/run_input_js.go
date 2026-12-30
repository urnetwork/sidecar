package bash

import "io"

const copiesOwnInput = false

// The interpreter puts a struct around it, and no pipe.
func openOwnInput(stdin io.Reader) (io.Reader, error) { return stdin, nil }
