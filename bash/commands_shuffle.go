package bash

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Numbers drawn from a source of bytes as GNU's randint draws them, so that the same source gives the same order.
type drawer struct {
	source io.Reader
	// What is left of the bytes drawn: a number that may be anything up to most.
	number uint64
	most   uint64
}

const largestChoice = math.MaxUint64

// A number from 0 to last.
func (self *drawer) draw(last uint64) (uint64, error) {
	number, most := self.number, self.most
	for {
		for most < last {
			part := [1]byte{}
			if _, err := io.ReadFull(self.source, part[:]); err != nil {
				return 0, err
			}
			number, most = number<<8+uint64(part[0]), most<<8+0xff
		}
		if most == last {
			self.number, self.most = 0, 0
			return number, nil
		}
		// only as many as can be shared out evenly are taken
		choices := last + 1
		more := most - last
		over := more % choices
		if number <= most-over {
			self.number, self.most = number/choices, more/choices
			return number % choices, nil
		}
		number, most = number%choices, over-1
	}
}

// The first count places of an order of total, drawn at random.
func (self *drawer) order(count uint64, total uint64) ([]uint64, error) {
	if total <= 1 {
		return make([]uint64, min(count, total)), nil
	}
	places, moved := []uint64{}, map[uint64]uint64{}
	at := func(place uint64) uint64 {
		if value, ok := moved[place]; ok {
			return value
		}
		return place
	}
	for i := range count {
		drawn, err := self.draw(total - i - 1)
		if err != nil {
			return nil, err
		}
		other := i + drawn
		here := at(i)
		places = append(places, at(other))
		moved[other] = here
		delete(moved, i)
	}
	return places, nil
}

// Opens the bytes that --random-source names, or the computer's own.
func (self *Call) openDrawer(ctx context.Context, source string) (*drawer, func(), error) {
	if source == "" {
		return &drawer{source: bufio.NewReader(rand.Reader)}, func() {}, nil
	}
	reader, err := self.openInput(ctx, source)
	if err != nil {
		return nil, nil, err
	}
	return &drawer{source: bufio.NewReader(reader)}, func() { _ = reader.Close() }, nil
}

// A file of more bytes, or a pipe, is not held whole for shuf -n: each line that comes takes the place of another one or
// goes.
const reservoirByteCount = 8 * 1024 * 1024

func shuffle(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "ei:n:o:rz", order: "echo input-range head-count output random-source repeat zero-terminated",
		long: map[string]string{"echo": "e", "input-range=": "i", "head-count=": "n", "output=": "o", "repeat": "r", "zero-terminated": "z", "random-source=": "source"}})
	if parsed == nil {
		return status
	}
	end, most := byte('\n'), uint64(math.MaxInt64)
	from, total, ranged := uint64(0), uint64(0), false
	output, hasOutput, source := "", false, ""
	for _, given := range parsed.given {
		switch given.name {
		case "i":
			if ranged {
				return call.Fail("multiple -i options specified")
			}
			first, last, ok := strings.Cut(given.value, "-")
			low, lowErr := strconv.ParseUint(strings.TrimPrefix(first, "+"), 10, 64)
			high, highErr := strconv.ParseUint(strings.TrimPrefix(last, "+"), 10, 64)
			if err := errors.Join(lowErr, highErr); !ok || err != nil || high-low == largestChoice && low <= high || high < low && high+1 != low {
				reason := ""
				if errors.Is(err, strconv.ErrRange) {
					reason = ": " + tooLarge
				}
				return call.Fail("invalid input range: %s%s", call.quoteWord(given.value), reason)
			}
			from, total, ranged = low, high-low+1, true
		case "n":
			value, _, err := parseUnits(given.value, "")
			if err != nil {
				return call.Fail("invalid line count: %s", call.quoteWord(given.value))
			}
			most = min(most, uint64(value))
		case "o":
			if hasOutput && output != given.value {
				return call.Fail("multiple output files specified")
			}
			output, hasOutput = given.value, true
		case "source":
			if source != "" && source != given.value {
				return call.Fail("multiple random sources specified")
			}
			source = given.value
		case "z":
			end = 0
		}
	}
	operands, echoes, repeats := parsed.operands, parsed.has("e"), parsed.has("r")
	switch {
	case echoes && ranged:
		return call.Fail("cannot combine -e and -i options")
	case ranged && 0 < len(operands):
		return call.Fail("extra operand %s", call.quoteWord(operands[0]))
	case !echoes && 1 < len(operands):
		return call.Fail("extra operand %s", call.quoteWord(operands[1]))
	}
	draws, closeSource, sourceErr := call.openDrawer(ctx, source)
	if sourceErr == nil {
		defer closeSource()
	}
	failSource := func(err error) int {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return call.Fail("%s: end of file", call.quoteFile(source))
		}
		return call.Fail("%s: read error: %s", call.quoteFile(source), errorText(err))
	}
	lines, samples := []string{}, false
	switch {
	case most == 0:
		total, ranged = 0, false
	case ranged:
	case echoes:
		lines = operands
	default:
		name := "-"
		if 0 < len(operands) {
			name = operands[0]
		}
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		if samples = !repeats && most < math.MaxInt64; samples {
			full := call.inputFileName()
			if name != "-" {
				full = call.Path(name)
			}
			if info, err := call.Files.Stat(ctx, full); full != "" && err == nil && info.Mode().IsRegular() && info.Size() <= reservoirByteCount {
				samples = false
			}
		}
		if samples && sourceErr != nil {
			_ = reader.Close()
			return call.FailFile(source, sourceErr)
		}
		number, heldByteCount, drawErr := uint64(0), int64(0), error(nil)
		err = call.lines(reader, end).each(func(line []byte, _ bool) error {
			at := number
			if samples && most <= number {
				if at, drawErr = draws.draw(number); drawErr != nil {
					return drawErr
				}
			}
			number += 1
			switch {
			case at < uint64(len(lines)):
				heldByteCount += int64(len(line)) - int64(len(lines[at]))
				lines[at] = string(line)
			case !samples || at < most:
				heldByteCount += int64(len(line)) + 1
				lines = append(lines, string(line))
			}
			if call.Settings.HoldByteCount < heldByteCount {
				return errHoldLimit
			}
			return nil
		})
		_ = reader.Close()
		if err == nil && samples && most <= number {
			// GNU's draws before it knows that there is no other line
			_, drawErr = draws.draw(number)
		}
		if drawErr != nil {
			return failSource(drawErr)
		}
		if err != nil {
			return call.Fail("read error: %s", errorText(err))
		}
	}
	if sourceErr != nil {
		return call.FailFile(source, sourceErr)
	}
	if !ranged {
		total = uint64(len(lines))
	}
	shown := func(at uint64) string {
		if ranged {
			return strconv.FormatUint(from+at, 10)
		}
		return lines[at]
	}
	order := []uint64{}
	if !repeats {
		count := min(most, total)
		if uint64(call.Settings.LineCount) < count {
			return call.Fail("too many lines, more than %d", call.Settings.LineCount)
		}
		var err error
		if order, err = draws.order(count, total); err != nil {
			return failSource(err)
		}
	} else if total == 0 && 0 < most {
		return call.Fail("no lines to repeat")
	}
	target := io.WriteCloser(nopWriteCloser{Writer: call.Stdout})
	if hasOutput {
		file, err := call.openStream(ctx, output, writeNew)
		if err != nil {
			return call.FailFile(output, err)
		}
		target = file
	}
	out := bufio.NewWriterSize(target, call.Settings.CopyByteCount)
	write := func(at uint64) error {
		out.WriteString(shown(at))
		return out.WriteByte(end)
	}
	var err error
	for _, at := range order {
		if err = write(at); err != nil {
			break
		}
	}
	for i := uint64(0); repeats && err == nil && i < most; i++ {
		var at uint64
		if at, err = draws.draw(total - 1); err != nil {
			_ = errors.Join(out.Flush(), target.Close())
			return failSource(err)
		}
		if err = write(at); err == nil && i%compareInterval == 0 {
			err = ctx.Err()
		}
	}
	if err = errors.Join(err, out.Flush(), target.Close()); err != nil && !isPipeClosed(err) && ctx.Err() == nil {
		return call.Fail("write error: %s", errorText(err))
	}
	return 0
}

// A name of tsort, and those that come after it.
type sortNode struct {
	name    string
	before  int
	after   []*sortNode
	printed bool
	// The one it was reached from in the search for a loop.
	link *sortNode
}

func topologicalSort(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	if 1 < len(parsed.operands) {
		return call.Fail("extra operand %s", call.quoteWord(parsed.operands[1]))
	}
	name := "-"
	if 0 < len(parsed.operands) {
		name = parsed.operands[0]
	}
	reader, err := call.openInput(ctx, name)
	if err != nil {
		return call.FailFile(name, err)
	}
	content, err := call.hold(reader)
	_ = reader.Close()
	if err != nil {
		return call.Fail("%s: read error: %s", call.quoteName(name), errorText(err))
	}
	words := strings.FieldsFunc(string(content), func(c rune) bool { return c == ' ' || c == '\t' || c == '\n' })
	if len(words)%2 != 0 {
		return call.Fail("%s: input contains an odd number of tokens", call.quoteName(name))
	}
	// a name takes about as much as this in memory
	const nodeByteCount = 128
	nodes, nameNodes := []*sortNode{}, map[string]*sortNode{}
	find := func(name string) *sortNode {
		if nameNodes[name] == nil {
			nameNodes[name] = &sortNode{name: name}
			nodes = append(nodes, nameNodes[name])
		}
		return nameNodes[name]
	}
	for pair := range slices.Chunk(words, 2) {
		if call.Settings.HoldByteCount < int64(len(nodes))*nodeByteCount {
			return call.FailFile(name, errHoldLimit)
		}
		one, two := find(pair[0]), find(pair[1])
		if one != two {
			two.before += 1
			one.after = append(one.after, two)
		}
	}
	slices.SortFunc(nodes, func(a *sortNode, b *sortNode) int { return strings.Compare(a.name, b.name) })
	for _, node := range nodes {
		// the last that was named comes first
		slices.Reverse(node.after)
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	for left := len(nodes); 0 < left; {
		ready := slices.DeleteFunc(slices.Clone(nodes), func(node *sortNode) bool { return node.before != 0 || node.printed })
		for ; 0 < len(ready); ready = ready[1:] {
			node := ready[0]
			out.WriteString(node.name)
			if err := out.WriteByte('\n'); err != nil {
				return 1
			}
			node.printed = true
			left -= 1
			for _, next := range node.after {
				if next.before -= 1; next.before == 0 {
					ready = append(ready, next)
				}
			}
		}
		if left == 0 {
			break
		}
		if ctx.Err() != nil {
			return 1
		}
		out.Flush()
		status = call.Fail("%s: input contains a loop:", call.quoteName(name))
		breakLoop(ctx, call, nodes)
	}
	return status
}

// Finds a loop among the names that are left, says its names and takes one of its steps away.
func breakLoop(ctx context.Context, call *Call, nodes []*sortNode) {
	var loop *sortNode
	for ctx.Err() == nil {
		for _, node := range nodes {
			if node.before == 0 {
				continue
			}
			if loop == nil {
				loop = node
				continue
			}
			at := slices.Index(node.after, loop)
			if at < 0 {
				continue
			}
			if node.link == nil {
				node.link, loop = loop, node
				continue
			}
			for loop != nil {
				next := loop.link
				call.Fail("%s", loop.name)
				if loop == node {
					node.after[at].before -= 1
					node.after = slices.Delete(node.after, at, at+1)
					break
				}
				loop.link, loop = nil, next
			}
			for loop != nil {
				loop.link, loop = nil, loop.link
			}
			return
		}
	}
}
