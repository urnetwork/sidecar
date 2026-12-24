package vole

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/zk/f2"
)

// The three Builders a circuit runs against (plan/PROOF-V2.md section 1): witnessBuilder finds the witness and counts
// (Measure's count run is the same with no witness kept), proveBuilder gives each wire its tag and batches the
// prover's side of every constraint, and verifyBuilder gives each wire its key and batches the verifier's side. A
// Builder method cannot return an error, so a limit, a failed stream or a cancelled context panics with an abort, which
// Prove, Verify and Measure recover; nothing else is recovered. Not safe for concurrent use.

type abort struct {
	err error
}

func recoverAbort(err *error) {
	if r := recover(); r != nil {
		a, ok := r.(abort)
		if !ok {
			panic(r)
		}
		*err = a.err
	}
}

// Cancellation and the js event loop's turns: checked every 2^15 calls and at every chunk.
type pacer struct {
	ctx   context.Context
	yield func()
	last  time.Time
	calls int
}

const (
	pacerCallMask = 1<<15 - 1
	yieldInterval = 40 * time.Millisecond
)

func newPacer(ctx context.Context, yield func()) *pacer {
	return &pacer{ctx: ctx, yield: yield, last: time.Now()}
}

func (self *pacer) call() {
	self.calls++
	if self.calls&pacerCallMask == 0 {
		self.check()
	}
}

func (self *pacer) check() {
	if err := self.ctx.Err(); err != nil {
		panic(abort{err})
	}
	if self.yield != nil {
		if now := time.Now(); yieldInterval <= now.Sub(self.last) {
			self.yield()
			self.last = time.Now()
		}
	}
}

// The witness run (keep true) and Measure's count run (keep false). The count run's bits are all 0: its claim is the
// verifier's, which has no witness.
type witnessBuilder struct {
	keep  bool
	check bool
	ops   *opDigest
	pace  *pacer
	// Packed, bit i at octet i/8, bit i%8.
	witness         []byte
	witnessBitCount int
	constraintCount int
	// The first constraint the witness fails, -1 for none.
	failedAt int
}

func newWitnessBuilder(ctx context.Context, keep bool, check bool) *witnessBuilder {
	return &witnessBuilder{keep: keep, check: check, ops: newOpDigest(), pace: newPacer(ctx, nil), failedAt: -1}
}

func (self *witnessBuilder) constraint(holds bool) {
	self.pace.call()
	if ConstraintLimit <= self.constraintCount {
		panic(abort{ErrTooLarge})
	}
	if self.keep && self.check && !holds && self.failedAt < 0 {
		self.failedAt = self.constraintCount
	}
	self.constraintCount++
}

func (self *witnessBuilder) Constant(bit uint64) f2.Wire {
	bit &= 1
	self.ops.add(opConstant0 + byte(bit))
	return f2.Wire{Bit: bit}
}

func (self *witnessBuilder) Input(bit uint64) f2.Wire {
	self.pace.call()
	self.ops.add(opInput)
	if WitnessBitLimit <= self.witnessBitCount {
		panic(abort{ErrTooLarge})
	}
	i := self.witnessBitCount
	self.witnessBitCount++
	if !self.keep {
		return f2.Wire{}
	}
	bit &= 1
	if i%8 == 0 {
		self.witness = append(self.witness, 0)
	}
	self.witness[i/8] |= byte(bit) << (i % 8)
	return f2.Wire{Bit: bit}
}

func (self *witnessBuilder) AssertProduct(a f2.Wire, b f2.Wire, c f2.Wire) {
	self.ops.add(opProduct)
	self.constraint(a.Bit&b.Bit&1 == c.Bit&1)
}

func (self *witnessBuilder) AssertZero(a f2.Wire) {
	self.ops.add(opZero)
	self.constraint(a.Bit&1 == 0)
}

func (self *witnessBuilder) AssertGf8Product(a *[8]f2.Wire, b *[8]f2.Wire, c *[8]f2.Wire) {
	self.ops.add(opGf8Product)
	self.constraint(gf8Mul(octetOf(a), octetOf(b)) == octetOf(c))
}

func octetOf(wires *[8]f2.Wire) (v uint8) {
	for i := range wires {
		v |= uint8(wires[i].Bit&1) << i
	}
	return
}

// Where proveBuilder and verifyBuilder take the rows of the next chunk from: rows for the chunk's positions, the first
// of them base. The verifier's also gives the masked witness's octets for the chunk.
type rowSource func() (rows []gf, base int, maskedWitness []byte)

// The prover's tags. Each constraint adds a0 + a1·Δ, its value under the verifier's keys with the Δ² term left out, to
// two polynomial hashes keyed by chi_0 and chi_1 (Horner's rule, so the newest constraint has the coefficient 1). Every
// product here has a secret operand, so mul's constant time is needed.
type proveBuilder struct {
	ops  *opDigest
	pace *pacer
	// From the witness run.
	witness         []byte
	witnessBitCount int
	next            int
	rows            []gf
	rowBase         int
	source          rowSource
	chi             [2]gf
	// [key][coefficient of 1, of Δ]
	acc             [2][2]gf
	constraintCount int
	// The test build's forger also batches each constraint's error, the Δ² coefficient.
	errorAcc   [2]gf
	keepErrors bool
}

func (self *proveBuilder) constrain(a0 gf, a1 gf) {
	self.pace.call()
	self.constraintCount++
	self.acc[0][0] = mul(self.acc[0][0], self.chi[0]).xor(a0)
	self.acc[0][1] = mul(self.acc[0][1], self.chi[0]).xor(a1)
	self.acc[1][0] = mul(self.acc[1][0], self.chi[1]).xor(a0)
	self.acc[1][1] = mul(self.acc[1][1], self.chi[1]).xor(a1)
}

func (self *proveBuilder) constrainError(e gf) {
	if self.keepErrors {
		self.errorAcc[0] = mul(self.errorAcc[0], self.chi[0]).xor(e)
		self.errorAcc[1] = mul(self.errorAcc[1], self.chi[1]).xor(e)
	}
}

func (self *proveBuilder) Constant(bit uint64) f2.Wire {
	bit &= 1
	self.ops.add(opConstant0 + byte(bit))
	return f2.Wire{Bit: bit}
}

func (self *proveBuilder) Input(bit uint64) f2.Wire {
	self.pace.call()
	self.ops.add(opInput)
	i := self.next
	if self.witnessBitCount <= i {
		// the run diverged from the witness run: its structure depends on a value
		panic(abort{errDiverged})
	}
	self.next++
	for self.rowBase+len(self.rows) <= i {
		self.rows, self.rowBase, _ = self.source()
	}
	value := uint64(self.witness[i/8]>>(i%8)) & 1
	return f2.Wire{Tag: self.rows[i-self.rowBase], Bit: value}
}

func (self *proveBuilder) AssertProduct(a f2.Wire, b f2.Wire, c f2.Wire) {
	self.ops.add(opProduct)
	ma, mb, mc := gf(a.Tag), gf(b.Tag), gf(c.Tag)
	self.constrain(mul(ma, mb), mb.and(a.Bit&1).xor(ma.and(b.Bit&1)).xor(mc))
	self.constrainError(gf{(a.Bit & b.Bit & 1) ^ c.Bit&1, 0})
}

func (self *proveBuilder) AssertZero(a f2.Wire) {
	self.ops.add(opZero)
	self.constrain(gf{}, gf(a.Tag))
	self.constrainError(gf{a.Bit & 1, 0})
}

func (self *proveBuilder) AssertGf8Product(a *[8]f2.Wire, b *[8]f2.Wire, c *[8]f2.Wire) {
	self.ops.add(opGf8Product)
	va, ma := liftSecret(a)
	vb, mb := liftSecret(b)
	vc, mc := liftSecret(c)
	self.constrain(mul(ma, mb), mul(va, mb).xor(mul(vb, ma)).xor(mc))
	self.constrainError(mul(va, vb).xor(vc))
}

// An octet's value and tag in F_2^128, by the embedding of aesBasis. Constant time.
func liftSecret(wires *[8]f2.Wire) (value gf, tag gf) {
	for i := range wires {
		value = value.xor(aesBasis[i].and(wires[i].Bit & 1))
		tag = tag.xor(mul(aesBasis[i], gf(wires[i].Tag)))
	}
	return
}

// The verifier's keys: an input's is its row plus Δ where the masked witness has a 1, a constant's Δ times its bit.
// Each constraint adds the verifier's side, v + l·Δ, to the same two hashes: v and l are batched apart, and Δ joins at
// the end. Everything here is public.
type verifyBuilder struct {
	ops  *opDigest
	pace *pacer
	// The shape's.
	witnessBitCount int
	constraintLimit int
	delta           gf
	next            int
	rows            []gf
	rowBase         int
	maskedWitness   []byte
	source          rowSource
	chi             [2]fixed
	acc             [2]gf
	linear          [2]gf
	constraintCount int
}

func (self *verifyBuilder) constrain(v gf, l gf) {
	self.pace.call()
	if self.constraintLimit <= self.constraintCount {
		panic(abort{ErrRefused})
	}
	self.constraintCount++
	self.acc[0] = self.chi[0].mul(self.acc[0]).xor(v)
	self.linear[0] = self.chi[0].mul(self.linear[0]).xor(l)
	self.acc[1] = self.chi[1].mul(self.acc[1]).xor(v)
	self.linear[1] = self.chi[1].mul(self.linear[1]).xor(l)
}

func (self *verifyBuilder) Constant(bit uint64) f2.Wire {
	bit &= 1
	self.ops.add(opConstant0 + byte(bit))
	return f2.Wire{Tag: self.delta.and(bit)}
}

func (self *verifyBuilder) Input(bit uint64) f2.Wire {
	self.pace.call()
	self.ops.add(opInput)
	i := self.next
	if self.witnessBitCount <= i {
		panic(abort{ErrRefused})
	}
	self.next++
	for self.rowBase+len(self.rows) <= i {
		self.rows, self.rowBase, self.maskedWitness = self.source()
	}
	at := i - self.rowBase
	d := uint64(self.maskedWitness[at/8]>>(at%8)) & 1
	return f2.Wire{Tag: self.rows[at].xor(self.delta.and(d))}
}

func (self *verifyBuilder) AssertProduct(a f2.Wire, b f2.Wire, c f2.Wire) {
	self.ops.add(opProduct)
	self.constrain(mul(gf(a.Tag), gf(b.Tag)), gf(c.Tag))
}

func (self *verifyBuilder) AssertZero(a f2.Wire) {
	self.ops.add(opZero)
	self.constrain(gf{}, gf(a.Tag))
}

func (self *verifyBuilder) AssertGf8Product(a *[8]f2.Wire, b *[8]f2.Wire, c *[8]f2.Wire) {
	self.ops.add(opGf8Product)
	self.constrain(mul(liftPublic(a), liftPublic(b)), liftPublic(c))
}

var (
	aesBasisFixedOnce sync.Once
	aesBasisFixed     [8]fixed
)

func liftPublic(wires *[8]f2.Wire) (key gf) {
	aesBasisFixedOnce.Do(func() {
		for i := range aesBasisFixed {
			aesBasisFixed[i] = newFixed(aesBasis[i])
		}
	})
	for i := range wires {
		key = key.xor(aesBasisFixed[i].mul(gf(wires[i].Tag)))
	}
	return
}
