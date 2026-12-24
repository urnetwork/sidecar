//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

var errNoYield = errors.New("the file can't be made to pause")

// The sections and import kinds of a wasm file that this reads.
const (
	wasmImportSection = 2
	wasmGlobalSection = 6
	wasmCodeSection   = 10

	wasmImportFunction = 0
	wasmImportTable    = 1
	wasmImportMemory   = 2
	wasmImportGlobal   = 3
)

// A Go program's file whose code calls WASI's sched_yield, which Go's runtime imports, once in every loopCount passes of
// its loops. The engine's machine code can't be interrupted: while it runs, the garbage collector of this whole process
// waits for it, and a run that was stopped goes on. wazero's own remedy leaves the machine code at every pass
// (WithCloseOnContextDone). In Go's wasm every function that calls another begins with a loop, so recursion counts too.
// What the program computes stays the same.
func withYields(file []byte, loopCount uint32) ([]byte, error) {
	reader := &wasmReader{content: file}
	if string(reader.take(8)) != "\x00asm\x01\x00\x00\x00" {
		return nil, fmt.Errorf("%w: it is no wasm file", errNoYield)
	}
	yielding := append(make([]byte, 0, len(file)+len(file)/8), file[:8]...)
	yieldFunction, importedGlobalCount, globalIndex := int64(-1), uint32(0), int64(-1)
	for reader.offset < len(file) && reader.err == nil {
		id := reader.byte()
		section := &wasmReader{content: reader.take(int(reader.uint32()))}
		switch id {
		case wasmImportSection:
			yieldFunction, importedGlobalCount = section.imports()
		case wasmGlobalSection:
			count := section.uint32()
			globalIndex = int64(importedGlobalCount) + int64(count)
			changed := binary.AppendUvarint(nil, uint64(count)+1)
			changed = append(changed, section.content[section.offset:]...)
			// a changeable i32
			changed = append(changed, 0x7f, 0x01, 0x41)
			changed = append(appendSigned(changed, int64(loopCount)), 0x0b)
			section.content = changed
		case wasmCodeSection:
			if yieldFunction < 0 || globalIndex < 0 {
				return nil, fmt.Errorf("%w: it has no sched_yield or no globals", errNoYield)
			}
			section.content = section.code(yieldAtLoop(uint32(globalIndex), uint32(yieldFunction), loopCount))
		}
		if section.err != nil {
			return nil, section.err
		}
		yielding = append(yielding, id)
		yielding = binary.AppendUvarint(yielding, uint64(len(section.content)))
		yielding = append(yielding, section.content...)
	}
	return yielding, reader.err
}

// What stands at the head of each loop: count down, and at zero begin again and yield.
func yieldAtLoop(global uint32, function uint32, loopCount uint32) []byte {
	get, set := binary.AppendUvarint([]byte{0x23}, uint64(global)), binary.AppendUvarint([]byte{0x24}, uint64(global))
	again := append(appendSigned([]byte{0x41}, int64(loopCount)), set...)
	yield := append(binary.AppendUvarint([]byte{0x10}, uint64(function)), 0x1a)
	// i32.const 1, i32.sub; i32.eqz, if; end
	return slices.Concat(get, []byte{0x41, 0x01, 0x6b}, set, get, []byte{0x45, 0x04, 0x40}, again, yield, []byte{0x0b})
}

func appendSigned(content []byte, value int64) []byte {
	for {
		low := byte(value & 0x7f)
		value >>= 7
		if value == 0 && low&0x40 == 0 || value == -1 && low&0x40 != 0 {
			return append(content, low)
		}
		content = append(content, low|0x80)
	}
}

// Reads a wasm file's bytes in order. After a fault it answers zeros, and err says what the first was.
type wasmReader struct {
	content []byte
	offset  int
	err     error
}

func (self *wasmReader) take(count int) []byte {
	if count < 0 || len(self.content)-self.offset < count {
		if self.err == nil {
			self.err = fmt.Errorf("%w: it ends too early", errNoYield)
		}
		self.offset = len(self.content)
		return nil
	}
	self.offset += count
	return self.content[self.offset-count : self.offset]
}

func (self *wasmReader) byte() byte {
	if taken := self.take(1); taken != nil {
		return taken[0]
	}
	return 0
}

func (self *wasmReader) uint32() uint32 {
	value := uint64(0)
	for shift := 0; shift < 35; shift += 7 {
		part := self.byte()
		value |= uint64(part&0x7f) << shift
		if part&0x80 == 0 {
			return uint32(value)
		}
	}
	if self.err == nil {
		self.err = fmt.Errorf("%w: a number is too long", errNoYield)
	}
	return 0
}

// Goes past count numbers of any length.
func (self *wasmReader) numbers(count int) {
	for i := 0; i < count && self.err == nil; i += 1 {
		for self.byte()&0x80 != 0 {
		}
	}
}

// The index of sched_yield among the functions, -1 for none, and how many globals are imported.
func (self *wasmReader) imports() (yieldFunction int64, globalCount uint32) {
	yieldFunction = -1
	functionCount := int64(0)
	limits := func() {
		self.numbers(1 + int(self.byte()&1))
	}
	for range self.uint32() {
		module := string(self.take(int(self.uint32())))
		name := string(self.take(int(self.uint32())))
		if self.err != nil {
			break
		}
		switch self.byte() {
		case wasmImportFunction:
			self.numbers(1)
			if module == wasiModule && name == "sched_yield" {
				yieldFunction = functionCount
			}
			functionCount += 1
		case wasmImportTable:
			self.take(1)
			limits()
		case wasmImportMemory:
			limits()
		case wasmImportGlobal:
			self.take(2)
			globalCount += 1
		}
	}
	return yieldFunction, globalCount
}

// The code section with inserted at the head of every loop.
func (self *wasmReader) code(inserted []byte) []byte {
	count := self.uint32()
	changed := binary.AppendUvarint(make([]byte, 0, len(self.content)+len(self.content)/8), uint64(count))
	body := []byte{}
	for range count {
		function := &wasmReader{content: self.take(int(self.uint32()))}
		if self.err != nil {
			break
		}
		for locals := function.uint32(); 0 < locals && function.err == nil; locals -= 1 {
			function.numbers(1)
			function.take(1)
		}
		body = body[:0]
		kept := 0
		for function.offset < len(function.content) {
			if function.instruction() {
				body = append(body, function.content[kept:function.offset]...)
				body = append(body, inserted...)
				kept = function.offset
			}
		}
		if function.err != nil {
			self.err = function.err
			break
		}
		body = append(body, function.content[kept:]...)
		changed = binary.AppendUvarint(changed, uint64(len(body)))
		changed = append(changed, body...)
	}
	return changed
}

// Goes past one instruction, and tells whether it opened a loop. It knows what Go's compiler writes and what else has a
// number for its operand, but no vectors, threads or exceptions.
func (self *wasmReader) instruction() (isLoop bool) {
	code := self.byte()
	switch {
	case code == 0x03:
		self.numbers(1)
		return true
	case code == 0x02, code == 0x04, code == 0x0c, code == 0x0d, code == 0x10, 0x20 <= code && code <= 0x26, 0x3f <= code && code <= 0x42,
		code == 0xd0, code == 0xd2:
		// block, if, br, br_if, call, a local's, a global's and a table's, memory.size and grow, the whole constants, references
		self.numbers(1)
	case code == 0x0e:
		self.numbers(int(self.uint32()) + 1)
	case code == 0x11, 0x28 <= code && code <= 0x3e:
		// call_indirect, loads and stores
		self.numbers(2)
	case code == 0x1c:
		self.take(int(self.uint32()))
	case code == 0x43:
		self.take(4)
	case code == 0x44:
		self.take(8)
	case code <= 0x01, code == 0x05, code == 0x0b, code == 0x0f, code == 0x1a, code == 0x1b, 0x45 <= code && code <= 0xc4, code == 0xd1:
	case code == 0xfc:
		switch bulk := self.uint32(); {
		case bulk <= 7:
		case bulk == 9, bulk == 11, bulk == 13, 15 <= bulk && bulk <= 17:
			self.numbers(1)
		case bulk <= 14:
			self.numbers(2)
		default:
			self.unknown(code)
		}
	default:
		self.unknown(code)
	}
	return false
}

func (self *wasmReader) unknown(code byte) {
	if self.err == nil {
		self.err = fmt.Errorf("%w: unknown instruction %#x", errNoYield, code)
	}
	self.offset = len(self.content)
}
