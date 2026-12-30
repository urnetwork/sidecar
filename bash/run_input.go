//go:build !js

package bash

import (
	"context"
	"io"
	"os"
)

const copiesOwnInput = true

// A script's own standard input as a file, which the interpreter then takes as it is. Of any other reader it would make a
// pipe that nobody else can tell from a command's.
func openOwnInput(ctx context.Context, stdin io.Reader) (io.Reader, error) {
	if file, ok := stdin.(*os.File); ok {
		return file, nil
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go func() {
		// it ends with the input, or with the reader once the script is over
		_ = Guard(ctx, func() error {
			_, err := io.Copy(writer, stdin)
			return err
		})
		_ = writer.Close()
	}()
	return reader, nil
}
