package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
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
	"shred": func(ctx context.Context, call *Call) int {
		return call.Fail("overwriting doesn't erase these files, whose history is kept; ur evs erase does")
	},
	"ptx": permutedIndex,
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

func copyBlocks(ctx context.Context, call *Call) (status int) {
	settings := map[string]string{}
	for _, word := range call.Args {
		name, value, ok := strings.Cut(word, "=")
		if !ok || !slices.Contains([]string{"if", "of", "bs", "ibs", "obs", "count", "skip", "seek", "status", "conv", "iflag", "oflag"}, name) {
			return call.Fail("unrecognized operand %s", quoteOperand(word))
		}
		settings[name] = value
	}
	sizes := map[string]int64{"bs": 512, "count": -1, "skip": 0, "seek": 0}
	for _, name := range []string{"bs", "ibs", "count", "skip", "seek"} {
		if settings[name] == "" {
			continue
		}
		size, err := parseSize(settings[name])
		if err != nil {
			return call.Fail("invalid number: %s", quoteOperand(settings[name]))
		}
		if name == "ibs" {
			name = "bs"
		}
		sizes[name] = size
	}
	if sizes["bs"] < 1 || call.Settings.HoldByteCount < sizes["bs"] {
		return call.Fail("invalid number: %s", quoteOperand(settings["bs"]))
	}
	reader, err := call.openInput(ctx, cmp.Or(settings["if"], "-"))
	if err != nil {
		return call.Fail("failed to open %s: %s", quoteOperand(settings["if"]), errorText(err))
	}
	defer reader.Close()
	buffered := bufio.NewReader(reader)
	_, _ = io.CopyN(io.Discard, buffered, sizes["skip"]*sizes["bs"])
	writer := io.Writer(call.Stdout)
	if name := settings["of"]; name != "" {
		flag := writeNew
		if strings.Contains(settings["conv"], "notrunc") || strings.Contains(settings["oflag"], "append") || 0 < sizes["seek"] {
			if strings.Contains(settings["oflag"], "append") {
				flag = writeAppend
			} else {
				// what is there stays, so the whole is held and written again
				old := []byte{}
				if side, err := call.compared(ctx, name); err == nil {
					old = side.content
				}
				patched := &overwriter{content: old, at: int(sizes["seek"] * sizes["bs"]), limit: int(call.Settings.HoldByteCount), cut: !strings.Contains(settings["conv"], "notrunc")}
				writer = patched
				defer func() {
					if err := call.writeFile(ctx, name, patched.result()); err != nil {
						status = call.Fail("failed to open %s: %s", quoteOperand(name), errorText(err))
					}
				}()
				flag = 0
			}
		}
		if flag != 0 {
			file, err := call.openStream(ctx, name, flag)
			if err != nil {
				return call.Fail("failed to open %s: %s", quoteOperand(name), errorText(err))
			}
			defer func() {
				if err := file.Close(); err != nil {
					status = call.Fail("closing output file %s: %s", quoteOperand(name), errorText(err))
				}
			}()
			writer = file
		}
	}
	full, partial, byteCount := 0, 0, int64(0)
	block := make([]byte, sizes["bs"])
	for sizes["count"] < 0 || int64(full+partial) < sizes["count"] {
		if ctx.Err() != nil {
			return 1
		}
		count, err := io.ReadFull(buffered, block)
		if count == 0 {
			break
		}
		if count == len(block) {
			full += 1
		} else {
			partial += 1
		}
		data := block[:count]
		if strings.Contains(settings["conv"], "ucase") {
			data = bytes.ToUpper(data)
		}
		if strings.Contains(settings["conv"], "lcase") {
			data = bytes.ToLower(data)
		}
		if _, writeErr := writer.Write(data); writeErr != nil {
			if !isPipeClosed(writeErr) {
				status = call.Fail("error writing: %s", errorText(writeErr))
			}
			break
		}
		byteCount += int64(count)
		if err != nil {
			break
		}
	}
	if settings["status"] != "none" {
		fmt.Fprintf(call.Stderr, "%d+%d records in\n%d+%d records out\n", full, partial, full, partial)
		if settings["status"] != "noxfer" {
			fmt.Fprintf(call.Stderr, "%d bytes copied\n", byteCount)
		}
	}
	return status
}

// Writes over a content from a place on.
type overwriter struct {
	content []byte
	at      int
	limit   int
	cut     bool
}

func (self *overwriter) Write(data []byte) (int, error) {
	if self.limit < self.at+len(data) {
		return 0, errHoldLimit
	}
	if missing := self.at + len(data) - len(self.content); 0 < missing {
		self.content = append(self.content, make([]byte, missing)...)
	}
	copy(self.content[self.at:], data)
	self.at += len(data)
	return len(data), nil
}

func (self *overwriter) result() []byte {
	if self.cut {
		return self.content[:min(self.at, len(self.content))]
	}
	return self.content
}

func install(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCdDg:m:o:pst:Tv", long: map[string]string{"directory": "d", "mode=": "m", "owner=": "o", "group=": "g", "target-directory=": "t", "no-target-directory": "T",
		"verbose": "v", "preserve-timestamps": "p", "strip": "s", "compare": "C"}})
	if parsed == nil {
		return status
	}
	if parsed.has("d") {
		for _, name := range parsed.operands {
			call.makeParents(ctx, joinName(name, "x"))
			if info, err := call.Files.Stat(ctx, call.Path(name)); err != nil || !info.IsDir() {
				status = call.Fail("cannot create directory %s: %s", quoteOperand(name), errorText(cmp.Or(err, ErrNotDirectory)))
			}
		}
		return status
	}
	if parsed.has("D") && 1 < len(parsed.operands) && !parsed.has("t") {
		call.makeParents(ctx, parsed.operands[len(parsed.operands)-1])
	}
	sources, target, folder, status := call.targets(ctx, parsed)
	if sources == nil {
		return status
	}
	copies := &copier{call: call, follow: true, keepTimes: parsed.has("p"), verbose: parsed.has("v")}
	for _, source := range sources {
		status = max(status, copies.copy(ctx, source, placeOf(source, target, folder)))
	}
	return status
}

func freeSpace(ctx context.Context, call *Call) int {
	return call.Fail("these files have no disk of their own; ur status tells what is used")
}
