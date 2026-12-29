package bash

import (
	"context"
	"io"
)

// Commands that lay text out, put it in another order or cut it into files: column, fmt, pr, shuf, tsort, ptx, split,
// csplit, dd, install, shred and df.
var layoutCommands = map[string]Command{
	"column":  column,
	"fmt":     refill,
	"pr":      pages,
	"shuf":    shuffle,
	"tsort":   topologicalSort,
	"split":   split,
	"csplit":  contextSplit,
	"dd":      copyBlocks,
	"install": install,
	"df":      freeSpace,
	"shred":   shred,
	"ptx":     permutedIndex,
}

// Every line of the inputs, held.
func (self *Call) allLines(ctx context.Context, names []string, end byte) ([]string, int) {
	lines, held := []string{}, int64(0)
	status := self.eachInput(ctx, names, func(_ string, reader io.Reader) error {
		return self.lines(reader, end).each(func(line []byte, _ bool) error {
			if held += int64(len(line)) + 1; self.Settings.HoldByteCount < held {
				return errHoldLimit
			}
			lines = append(lines, string(line))
			return nil
		})
	})
	return lines, status
}
