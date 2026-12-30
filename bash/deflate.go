package bash

import (
	"bufio"
	"context"
	"io"
	"sync"
)

// Packs as gzip and zip do, so that a packed file has the bytes and the size that theirs has: the deflate of gzip 1.13,
// which zip 3.0 shares, with its window, its search for matches and its choice of codes.

const (
	windowByteCount = 32 * 1024
	leastMatch      = 3
	mostMatch       = 258
	leastAhead      = mostMatch + leastMatch + 1
	mostDistance    = windowByteCount - leastAhead
	hashCount       = 1 << 15
	// A match of three bytes farther back than this costs more than the bytes do.
	tooFar = 4096
	// How many literals and matches a block may hold.
	blockSymbolCount = 32 * 1024

	lengthCodeCount   = 29
	literalCount      = 256
	endOfBlock        = 256
	literalCodeCount  = literalCount + 1 + lengthCodeCount
	distanceCodeCount = 30
	lengthTreeCount   = 19
	heapCount         = 2*literalCodeCount + 1
	mostBits          = 15
)

// How hard each level looks for matches.
var packLevels = [10]struct{ good, lazy, nice, chain int }{{}, {4, 4, 8, 4}, {4, 5, 16, 8}, {4, 6, 32, 32}, {4, 4, 16, 16}, {8, 16, 32, 32}, {8, 16, 128, 128}, {8, 32, 128, 256}, {32, 128, 258, 1024}, {32, 258, 258, 4096}}

const defaultPackLevel = 6

type codeCell struct {
	// Counted first, and then the code itself.
	count int
	// The node above, and then how many bits the code has.
	length int
}

var (
	lengthExtras   = [lengthCodeCount]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distanceExtras = [distanceCodeCount]int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	treeExtras     = [lengthTreeCount]int{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7}
	treeOrder      = [lengthTreeCount]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}
)

// What the format fixes: the codes of a block without its own, and the code each length and distance has.
type packTables struct {
	literals       [literalCodeCount + 2]codeCell
	distances      [distanceCodeCount]codeCell
	lengthCodes    [mostMatch - leastMatch + 1]int
	lengthStarts   [lengthCodeCount]int
	distanceCodes  [512]int
	distanceStarts [distanceCodeCount]int
}

var fixedTables = sync.OnceValue(func() *packTables {
	tables := &packTables{}
	length := 0
	for code := range lengthCodeCount - 1 {
		tables.lengthStarts[code] = length
		for range 1 << lengthExtras[code] {
			tables.lengthCodes[length] = code
			length += 1
		}
	}
	// the longest match has a code of its own
	tables.lengthCodes[length-1] = lengthCodeCount - 1
	distance := 0
	for code := range 16 {
		tables.distanceStarts[code] = distance
		for range 1 << distanceExtras[code] {
			tables.distanceCodes[distance] = code
			distance += 1
		}
	}
	distance >>= 7
	for code := 16; code < distanceCodeCount; code++ {
		tables.distanceStarts[code] = distance << 7
		for range 1 << (distanceExtras[code] - 7) {
			tables.distanceCodes[256+distance] = code
			distance += 1
		}
	}
	lengthCounts := [mostBits + 1]int{}
	for i := range tables.literals {
		bits := 8
		switch {
		case 143 < i && i <= 255:
			bits = 9
		case 255 < i && i <= 279:
			bits = 7
		}
		tables.literals[i].length = bits
		lengthCounts[bits] += 1
	}
	makeCodes(tables.literals[:], literalCodeCount+1, &lengthCounts)
	for i := range tables.distances {
		tables.distances[i] = codeCell{count: reversedBits(i, 5), length: 5}
	}
	return tables
})

func reversedBits(code int, length int) int {
	out := 0
	for range length {
		out = out<<1 | code&1
		code >>= 1
	}
	return out
}

func makeCodes(tree []codeCell, last int, lengthCounts *[mostBits + 1]int) {
	next, code := [mostBits + 1]int{}, 0
	for bits := 1; bits <= mostBits; bits++ {
		code = (code + lengthCounts[bits-1]) << 1
		next[bits] = code
	}
	for i := 0; i <= last; i++ {
		if bits := tree[i].length; bits != 0 {
			tree[i].count = reversedBits(next[bits], bits)
			next[bits] += 1
		}
	}
}

// One of a block's trees of codes.
type packTree struct {
	cells     []codeCell
	fixed     []codeCell
	extras    []int
	extraBase int
	codeCount int
	mostBits  int
	last      int
}

type packer struct {
	ctx    context.Context
	reader io.Reader
	out    *bufio.Writer
	err    error
	level  int
	// The content is written as it is where that is no longer than the one block it would be, as zip has it.
	mayStore bool
	isStored bool
	// What there is of it at first reads as a text.
	isText bool

	window             []byte
	previous, heads    []uint16
	hash               int
	at, ahead          int
	blockStart         int
	matchStart         int
	previousLength     int
	isOver             bool
	bitBuffer          uint64
	bitCount           int
	packedBits         int64
	inputByteCount     int64
	outputByteCount    int64
	literals, distance *packTree
	lengths            *packTree
	symbols            []packSymbol
	matchCount         int
	bestBits           int
	fixedBits          int
	heap               [heapCount]int
	heapLength         int
	heapMost           int
	depths             [heapCount]int
	lengthCounts       [mostBits + 1]int
}

// A byte, or with a distance a match by its length less the least.
type packSymbol struct{ distance, value int }

// Packs all of a reader. level is 1 to 9.
func pack(ctx context.Context, writer io.Writer, reader io.Reader, level int, mayStore bool) (*packer, error) {
	self := &packer{ctx: ctx, reader: reader, out: bufio.NewWriter(writer), level: level, mayStore: mayStore,
		window: make([]byte, 2*windowByteCount+mostMatch), previous: make([]uint16, windowByteCount), heads: make([]uint16, hashCount)}
	tables := fixedTables()
	extras := make([]int, literalCodeCount)
	copy(extras[literalCount+1:], lengthExtras[:])
	self.literals = &packTree{cells: make([]codeCell, heapCount), fixed: tables.literals[:], extras: extras, codeCount: literalCodeCount, mostBits: mostBits}
	self.distance = &packTree{cells: make([]codeCell, 2*distanceCodeCount+1), fixed: tables.distances[:], extras: distanceExtras[:], codeCount: distanceCodeCount, mostBits: mostBits}
	self.lengths = &packTree{cells: make([]codeCell, 2*lengthTreeCount+1), extras: treeExtras[:], codeCount: lengthTreeCount, mostBits: 7}
	self.beginBlock()
	self.fill()
	for i := range leastMatch - 1 {
		self.addHash(self.window[i])
	}
	if level <= 3 {
		self.packFast()
	} else {
		self.packLazy()
	}
	if self.err == nil {
		self.err = self.out.Flush()
	}
	return self, self.err
}

func (self *packer) addHash(c byte) { self.hash = (self.hash<<5 ^ int(c)) & (hashCount - 1) }

// Notes the three bytes at a place and answers where they stood last, 0 for nowhere.
func (self *packer) insert(at int) int {
	self.addHash(self.window[at+leastMatch-1])
	head := self.heads[self.hash]
	self.previous[at&(windowByteCount-1)] = head
	self.heads[self.hash] = uint16(at)
	return int(head)
}

// Reads on, and moves the window where it is full.
func (self *packer) fill() {
	if self.isOver {
		return
	}
	if err := self.ctx.Err(); err != nil {
		self.err, self.isOver = err, true
		return
	}
	if windowByteCount+mostDistance <= self.at {
		copy(self.window, self.window[windowByteCount:2*windowByteCount])
		self.matchStart -= windowByteCount
		self.at -= windowByteCount
		self.blockStart -= windowByteCount
		for _, table := range [][]uint16{self.heads, self.previous} {
			for i, place := range table {
				if table[i] = 0; windowByteCount <= place {
					table[i] = place - windowByteCount
				}
			}
		}
	}
	count, err := io.ReadFull(self.reader, self.window[self.at+self.ahead:2*windowByteCount])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		self.err, self.isOver = err, true
		return
	}
	if self.ahead += count; count == 0 {
		self.isOver = true
		clear(self.window[self.at+self.ahead:][:leastMatch-1])
	}
}

func (self *packer) longestMatch(place int) int {
	level := packLevels[self.level]
	chain, best, window, at := level.chain, self.previousLength, self.window, self.at
	limit := max(0, at-mostDistance)
	if level.good <= self.previousLength {
		chain >>= 2
	}
	for {
		if window[place+best] == window[at+best] && window[place+best-1] == window[at+best-1] && window[place] == window[at] && window[place+1] == window[at+1] {
			length := 2
			for length < mostMatch && window[place+length] == window[at+length] {
				length += 1
			}
			if best < length {
				self.matchStart, best = place, length
				if level.nice <= length {
					break
				}
			}
		}
		place = int(self.previous[place&(windowByteCount-1)])
		if chain -= 1; place <= limit || chain == 0 {
			break
		}
	}
	return best
}

func (self *packer) packFast() {
	self.previousLength = leastMatch - 1
	length := 0
	for self.ahead != 0 && self.err == nil {
		head := self.insert(self.at)
		if head != 0 && self.at-head <= mostDistance && self.at <= 2*windowByteCount-leastAhead {
			length = min(self.longestMatch(head), self.ahead)
		}
		isFull := false
		if leastMatch <= length {
			isFull = self.add(self.at-self.matchStart, length-leastMatch)
			self.ahead -= length
			if length <= packLevels[self.level].lazy {
				for length -= 1; length != 0; length-- {
					self.at += 1
					self.insert(self.at)
				}
				self.at += 1
			} else {
				self.at += length
				length = 0
				self.hash = int(self.window[self.at])
				self.addHash(self.window[self.at+1])
			}
		} else {
			isFull = self.add(0, int(self.window[self.at]))
			self.ahead -= 1
			self.at += 1
		}
		if isFull {
			self.endBlock(false)
		}
		for self.ahead < leastAhead && !self.isOver {
			self.fill()
		}
	}
	self.endBlock(true)
}

// Puts a match off by one byte, to see whether the next one is longer.
func (self *packer) packLazy() {
	isWaiting, length := false, leastMatch-1
	for self.ahead != 0 && self.err == nil {
		head := self.insert(self.at)
		self.previousLength = length
		earlier := self.matchStart
		length = leastMatch - 1
		if head != 0 && self.previousLength < packLevels[self.level].lazy && self.at-head <= mostDistance && self.at <= 2*windowByteCount-leastAhead {
			length = min(self.longestMatch(head), self.ahead)
			if length == leastMatch && tooFar < self.at-self.matchStart {
				length -= 1
			}
		}
		if leastMatch <= self.previousLength && length <= self.previousLength {
			isFull := self.add(self.at-1-earlier, self.previousLength-leastMatch)
			self.ahead -= self.previousLength - 1
			for left := self.previousLength - 2; left != 0; left-- {
				self.at += 1
				self.insert(self.at)
			}
			isWaiting, length = false, leastMatch-1
			if self.at += 1; isFull {
				self.endBlock(false)
			}
		} else if isWaiting {
			if self.add(0, int(self.window[self.at-1])) {
				self.endBlock(false)
			}
			self.at += 1
			self.ahead -= 1
		} else {
			isWaiting = true
			self.at += 1
			self.ahead -= 1
		}
		for self.ahead < leastAhead && !self.isOver {
			self.fill()
		}
	}
	if isWaiting {
		self.add(0, int(self.window[self.at-1]))
	}
	self.endBlock(true)
}

func distanceCode(distance int) int {
	if distance < 256 {
		return fixedTables().distanceCodes[distance]
	}
	return fixedTables().distanceCodes[256+distance>>7]
}

func (self *packer) beginBlock() {
	for _, tree := range []*packTree{self.literals, self.distance, self.lengths} {
		clear(tree.cells)
	}
	self.literals.cells[endOfBlock].count = 1
	self.symbols, self.matchCount, self.bestBits, self.fixedBits = self.symbols[:0], 0, 0, 0
}

// Takes a literal or a match in. It answers whether the block should end here.
func (self *packer) add(distance int, value int) bool {
	self.symbols = append(self.symbols, packSymbol{distance: distance, value: value})
	if distance == 0 {
		self.literals.cells[value].count += 1
	} else {
		self.literals.cells[fixedTables().lengthCodes[value]+literalCount+1].count += 1
		self.distance.cells[distanceCode(distance-1)].count += 1
		self.matchCount += 1
	}
	if 2 < self.level && len(self.symbols)&0xfff == 0 {
		// about how long it would be
		out := len(self.symbols) * 8
		for code := range distanceCodeCount {
			out += self.distance.cells[code].count * (5 + distanceExtras[code])
		}
		if self.matchCount < len(self.symbols)/2 && out>>3 < (self.at-self.blockStart)/2 {
			return true
		}
	}
	return len(self.symbols) == blockSymbolCount-1 || self.matchCount == blockSymbolCount
}

func (self *packer) isSmaller(cells []codeCell, a int, b int) bool {
	return cells[a].count < cells[b].count || cells[a].count == cells[b].count && self.depths[a] <= self.depths[b]
}

func (self *packer) sink(cells []codeCell, at int) {
	node := self.heap[at]
	for below := at << 1; below <= self.heapLength; below <<= 1 {
		if below < self.heapLength && self.isSmaller(cells, self.heap[below+1], self.heap[below]) {
			below += 1
		}
		if self.isSmaller(cells, node, self.heap[below]) {
			break
		}
		self.heap[at] = self.heap[below]
		at = below
	}
	self.heap[at] = node
}

// Gives a tree's symbols codes by how often they stand in the block.
func (self *packer) buildTree(tree *packTree) {
	cells, last := tree.cells, -1
	self.heapLength, self.heapMost = 0, heapCount
	for i := range tree.codeCount {
		if cells[i].count != 0 {
			self.heapLength += 1
			self.heap[self.heapLength], last = i, i
			self.depths[i] = 0
		} else {
			cells[i].length = 0
		}
	}
	// at least two, as the format has it
	for self.heapLength < 2 {
		node := 0
		if last < 2 {
			last += 1
			node = last
		}
		self.heapLength += 1
		self.heap[self.heapLength] = node
		cells[node].count, self.depths[node] = 1, 0
		self.bestBits -= 1
		if tree.fixed != nil {
			self.fixedBits -= tree.fixed[node].length
		}
	}
	tree.last = last
	for at := self.heapLength / 2; 1 <= at; at-- {
		self.sink(cells, at)
	}
	node := tree.codeCount
	for {
		least := self.heap[1]
		self.heap[1] = self.heap[self.heapLength]
		self.heapLength -= 1
		self.sink(cells, 1)
		next := self.heap[1]
		self.heapMost -= 1
		self.heap[self.heapMost] = least
		self.heapMost -= 1
		self.heap[self.heapMost] = next
		cells[node].count = cells[least].count + cells[next].count
		self.depths[node] = max(self.depths[least], self.depths[next]) + 1
		cells[least].length, cells[next].length = node, node
		self.heap[1] = node
		node += 1
		self.sink(cells, 1)
		if self.heapLength < 2 {
			break
		}
	}
	self.heapMost -= 1
	self.heap[self.heapMost] = self.heap[1]
	self.setLengths(tree)
	makeCodes(cells, last, &self.lengthCounts)
}

func (self *packer) setLengths(tree *packTree) {
	cells, overflow := tree.cells, 0
	self.lengthCounts = [mostBits + 1]int{}
	cells[self.heap[self.heapMost]].length = 0
	at := self.heapMost + 1
	for ; at < heapCount; at++ {
		node := self.heap[at]
		bits := cells[cells[node].length].length + 1
		if tree.mostBits < bits {
			bits = tree.mostBits
			overflow += 1
		}
		cells[node].length = bits
		if tree.last < node {
			continue
		}
		self.lengthCounts[bits] += 1
		extra := 0
		if node < len(tree.extras) {
			extra = tree.extras[node]
		}
		self.bestBits += cells[node].count * (bits + extra)
		if tree.fixed != nil {
			self.fixedBits += cells[node].count * (tree.fixed[node].length + extra)
		}
	}
	if overflow == 0 {
		return
	}
	for ; 0 < overflow; overflow -= 2 {
		bits := tree.mostBits - 1
		for self.lengthCounts[bits] == 0 {
			bits -= 1
		}
		self.lengthCounts[bits] -= 1
		self.lengthCounts[bits+1] += 2
		self.lengthCounts[tree.mostBits] -= 1
	}
	at = heapCount
	for bits := tree.mostBits; bits != 0; bits-- {
		for left := self.lengthCounts[bits]; left != 0; {
			at -= 1
			node := self.heap[at]
			if tree.last < node {
				continue
			}
			if cells[node].length != bits {
				self.bestBits += (bits - cells[node].length) * cells[node].count
				cells[node].length = bits
			}
			left -= 1
		}
	}
}

// Calls visit with the codes that write a tree's lengths: a length, or one of the three for a run of them.
func (self *packer) eachLength(tree *packTree, visit func(code int, repeated int, bits int)) {
	previous, next := -1, tree.cells[0].length
	count, most, least := 0, 7, 4
	if next == 0 {
		most, least = 138, 3
	}
	for i := 0; i <= tree.last; i++ {
		current := next
		if next = 0xffff; i < tree.last {
			next = tree.cells[i+1].length
		}
		if count += 1; count < most && current == next {
			continue
		}
		switch {
		case count < least:
			for range count {
				visit(current, 0, 0)
			}
		case current != 0:
			if current != previous {
				visit(current, 0, 0)
				count -= 1
			}
			visit(16, count-3, 2)
		case count <= 10:
			visit(17, count-3, 3)
		default:
			visit(18, count-11, 7)
		}
		count, previous = 0, current
		switch {
		case next == 0:
			most, least = 138, 3
		case current == next:
			most, least = 6, 3
		default:
			most, least = 7, 4
		}
	}
}

func (self *packer) put(value int, bits int) {
	self.bitBuffer |= uint64(value) << self.bitCount
	self.bitCount += bits
	for 8 <= self.bitCount {
		self.putByte(byte(self.bitBuffer))
		self.bitBuffer >>= 8
		self.bitCount -= 8
	}
}

func (self *packer) putByte(c byte) {
	self.outputByteCount += 1
	if err := self.out.WriteByte(c); err != nil && self.err == nil {
		self.err = err
	}
}

func (self *packer) alignBits() {
	if 0 < self.bitCount {
		self.putByte(byte(self.bitBuffer))
	}
	self.bitBuffer, self.bitCount = 0, 0
}

// Writes the block, in the shortest of the three ways there are.
func (self *packer) endBlock(isLast bool) {
	if self.err != nil {
		return
	}
	var content []byte
	size := self.at - self.blockStart
	if 0 <= self.blockStart {
		content = self.window[self.blockStart:self.at]
	}
	if self.inputByteCount == 0 {
		odd, plain := 0, 0
		for c, cell := range self.literals.cells[:literalCount] {
			if c < 7 || 0x80 <= c {
				odd += cell.count
			} else {
				plain += cell.count
			}
		}
		self.isText = odd <= plain>>2
	}
	self.buildTree(self.literals)
	self.buildTree(self.distance)
	for _, tree := range []*packTree{self.literals, self.distance} {
		self.eachLength(tree, func(code int, _ int, _ int) { self.lengths.cells[code].count += 1 })
	}
	self.buildTree(self.lengths)
	last := lengthTreeCount - 1
	for 3 <= last && self.lengths.cells[treeOrder[last]].length == 0 {
		last -= 1
	}
	self.bestBits += 3*(last+1) + 5 + 5 + 4
	best, fixed := (self.bestBits+3+7)>>3, (self.fixedBits+3+7)>>3
	best = min(best, fixed)
	isFirst := self.inputByteCount == 0
	self.inputByteCount += int64(size)
	lastBit := 0
	if isLast {
		lastBit = 1
	}
	switch {
	case size <= best && isLast && isFirst && self.mayStore && content != nil:
		self.isStored = true
		for _, c := range content {
			self.putByte(c)
		}
		return
	case size+4 <= best && content != nil:
		self.put(lastBit, 3)
		self.alignBits()
		for _, value := range []int{size, ^size} {
			self.putByte(byte(value))
			self.putByte(byte(value >> 8))
		}
		for _, c := range content {
			self.putByte(c)
		}
	case fixed == best:
		self.put(1<<1+lastBit, 3)
		self.putSymbols(self.literals.fixed, self.distance.fixed)
	default:
		self.put(2<<1+lastBit, 3)
		self.put(self.literals.last+1-257, 5)
		self.put(self.distance.last+1-1, 5)
		self.put(last+1-4, 4)
		for i := range last + 1 {
			self.put(self.lengths.cells[treeOrder[i]].length, 3)
		}
		for _, tree := range []*packTree{self.literals, self.distance} {
			self.eachLength(tree, func(code int, repeated int, bits int) {
				self.put(self.lengths.cells[code].count, self.lengths.cells[code].length)
				if bits != 0 {
					self.put(repeated, bits)
				}
			})
		}
		self.putSymbols(self.literals.cells, self.distance.cells)
	}
	self.beginBlock()
	self.blockStart = self.at
	if isLast {
		self.alignBits()
	}
}

func (self *packer) putSymbols(literals []codeCell, distances []codeCell) {
	tables := fixedTables()
	for _, symbol := range self.symbols {
		if symbol.distance == 0 {
			self.put(literals[symbol.value].count, literals[symbol.value].length)
			continue
		}
		code := tables.lengthCodes[symbol.value]
		self.put(literals[code+literalCount+1].count, literals[code+literalCount+1].length)
		if extra := lengthExtras[code]; extra != 0 {
			self.put(symbol.value-tables.lengthStarts[code], extra)
		}
		distance := symbol.distance - 1
		code = distanceCode(distance)
		self.put(distances[code].count, distances[code].length)
		if extra := distanceExtras[code]; extra != 0 {
			self.put(distance-tables.distanceStarts[code], extra)
		}
	}
	self.put(literals[endOfBlock].count, literals[endOfBlock].length)
}
