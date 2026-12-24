package vole

import (
	"crypto/subtle"
	"encoding/binary"
	"runtime"
	"sync"
)

// The 16 small VOLEs of one side, a chunk of positions at a time (VOLE-in-the-head's ConvertToVOLE, FAEST v3.0 section
// 5.2). For tree i, leaf j's stream gives r_j; column b of the tree sums the r_j whose index has bit b set, and u_i sums
// them all. The prover's columns are v, its tags; the verifier numbers its leaves j XOR hidden and has no stream for
// hidden, so its columns are q = v + hidden_b·u_i, the keys of Δ's bits (Δ's octet i is tree i's hidden leaf).
type generator struct {
	prg prgKind
	iv  *[16]byte
	// Octets of each vector: L/8.
	length int
	// seeds[i][j]: the seed of the stream that the side numbers j in tree i, nil for none (the verifier's hidden leaf).
	seeds   [treeCount][leafCount]*[16]byte
	streams [treeCount][leafCount]leafStream
	at      int
	workers int
	// Each worker's leaves over a chunk.
	buffers [][]byte
	// The current chunk: the 128 columns, then each tree's sum of leaves.
	columns [128][]byte
	sums    [treeCount][]byte
	size    int
}

func newGenerator(prg prgKind, iv *[16]byte, length int, workers int) *generator {
	self := &generator{prg: prg, iv: iv, length: length, workers: workerCount(workers, treeCount)}
	self.buffers = make([][]byte, self.workers)
	for w := range self.buffers {
		self.buffers[w] = make([]byte, leafCount*chunkOctets)
	}
	for c := range self.columns {
		self.columns[c] = make([]byte, chunkOctets)
	}
	for i := range self.sums {
		self.sums[i] = make([]byte, chunkOctets)
	}
	return self
}

// Back to the first position, with fresh streams from the seeds.
func (self *generator) reset() {
	for i := range self.seeds {
		for j, seed := range self.seeds[i] {
			if seed == nil {
				self.streams[i][j] = nil
			} else {
				self.streams[i][j] = newLeafStream(self.prg, seed, self.iv)
			}
		}
	}
	self.at = 0
	self.size = 0
}

func (self *generator) done() bool {
	return self.length <= self.at
}

// Expands the next chunk into columns and sums, and returns its octet offset. withColumns false skips the columns,
// for a pass that only needs the sums.
func (self *generator) next(withColumns bool) int {
	at := self.at
	size := min(chunkOctets, self.length-at)
	each(treeCount, self.workers, func(worker int, i int) {
		b := self.buffers[worker]
		for j := range leafCount {
			leaf := b[j*size : (j+1)*size]
			if stream := self.streams[i][j]; stream != nil {
				stream.read(leaf)
			} else {
				clear(leaf)
			}
		}
		// Each round halves the leaves: column b takes the odd ones, and each pair becomes their sum.
		for bit := range treeDepth {
			var column []byte
			if withColumns {
				column = self.columns[i*treeDepth+bit][:size]
				clear(column)
			}
			half := leafCount >> (bit + 1)
			for j := range half {
				even := b[2*j*size : (2*j+1)*size]
				odd := b[(2*j+1)*size : (2*j+2)*size]
				if withColumns {
					subtle.XORBytes(column, column, odd)
				}
				subtle.XORBytes(b[j*size:(j+1)*size], even, odd)
			}
		}
		copy(self.sums[i][:size], b[:size])
	})
	self.at += size
	self.size = size
	return at
}

func (self *generator) clear() {
	for w := range self.buffers {
		clear(self.buffers[w])
	}
	for c := range self.columns {
		clear(self.columns[c])
	}
	for i := range self.sums {
		clear(self.sums[i])
	}
}

// Rows from columns: row r's bit c is column c's bit r, for the size octets of a chunk. rows holds 8·size.
func transposeColumns(columns *[128][]byte, size int, rows []gf, workers int) {
	words := size / 8
	parts := (words + 63) / 64
	each(parts, workers, func(worker int, part int) {
		var m [64]uint64
		for w := part * 64; w < min((part+1)*64, words); w++ {
			out := rows[64*w : 64*w+64]
			for half := range 2 {
				for c := range m {
					m[c] = binary.LittleEndian.Uint64(columns[64*half+c][8*w:])
				}
				transpose64(&m)
				for r := range m {
					out[r][half] = m[r]
				}
			}
		}
	})
}

// A 64 by 64 bit matrix transposed in place: afterwards a[r]'s bit c is a[c]'s bit r before.
func transpose64(a *[64]uint64) {
	m := uint64(0x00000000ffffffff)
	for j := 32; j != 0; j, m = j>>1, m^m<<(j>>1) {
		for k := 0; k < 64; k = (k + j + 1) &^ j {
			t := (a[k]>>j ^ a[k+j]) & m
			a[k+j] ^= t
			a[k] ^= t << j
		}
	}
}

func workerCount(workers int, jobs int) int {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	return max(1, min(workers, jobs))
}

// f(worker, i) for each i below n, on up to workers goroutines (0: GOMAXPROCS), each with its own worker number below
// that count. Returns when all have.
func each(n int, workers int, f func(worker int, i int)) {
	workers = workerCount(workers, n)
	if workers == 1 {
		for i := range n {
			f(0, i)
		}
		return
	}
	var wait sync.WaitGroup
	var nextLock sync.Mutex
	next := 0
	for w := range workers {
		wait.Go(func() {
			for {
				nextLock.Lock()
				i := next
				next++
				nextLock.Unlock()
				if n <= i {
					return
				}
				f(w, i)
			}
		})
	}
	wait.Wait()
}
