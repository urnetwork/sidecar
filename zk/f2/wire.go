// Package f2 holds smtpproof's statements as circuits over F2, for the VOLE-in-the-head prover with
// QuickSilver's check that replaces Groth16 (owner decision 1214; plan/PHONE-PROVER.md 4.6). A circuit here
// is Go code that runs against a Builder: once to find the witness, once more for the prover to prove it,
// and once for the verifier to check it, each time over the same public statement. So a circuit's shape,
// which gates it has in which order, is a function of public values alone, which enter as constants, and
// never of a wire's value. There are no public wires.
//
// What costs is a witness bit: every Input, which includes each AND gate's output and every hint such as an
// S-box's inverse. A XOR, a constant and a product with a constant cost nothing. A constraint costs no
// witness bit, only the prover's and the verifier's field products, about a tenth of a witness bit's time.
//
// The package imports nothing outside the standard library, so it builds for every platform the prover runs
// on (native amd64 and arm64, js/wasm) and its tests build in seconds.
package f2

// One bit of a circuit, as its Builder represents it. The prover knows Bit, 0 or 1, and holds a tag in
// Tag; the verifier holds its key's side of the same tag there and ignores Bit. A circuit reads Bit only
// to compute what it hands Input, never to choose a gate.
type Wire struct {
	Tag [2]uint64
	Bit uint64
}

// The sum of two wires over F2, which is the sum of their tags and their bits: free.
func Xor(a Wire, b Wire) Wire {
	return Wire{Tag: [2]uint64{a.Tag[0] ^ b.Tag[0], a.Tag[1] ^ b.Tag[1]}, Bit: a.Bit ^ b.Bit}
}

// The sum of any number of wires.
func XorAll(wires ...Wire) Wire {
	var sum Wire
	for _, wire := range wires {
		sum = Xor(sum, wire)
	}
	return sum
}

// What a circuit is written against: the prover's and the verifier's VOLE builders, and Evaluator, which
// only finds and checks the witness. Not safe for concurrent use.
type Builder interface {
	// A public bit. The verifier's tag of 1 is its key.
	Constant(bit uint64) Wire
	// A fresh witness bit with the prover's value bit, which the verifier never sees.
	Input(bit uint64) Wire
	// Asserts a b = c over F2. It adds a constraint and no witness bit.
	AssertProduct(a Wire, b Wire, c Wire)
	// Asserts a = 0, a linear constraint.
	AssertZero(a Wire)
	// Asserts a b = c in AES's field, GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, each octet's bits least
	// significant first. A builder lifts the three octets into its tag field, where AES's field is a
	// subfield, and adds one constraint there. No witness bit.
	AssertGf8Product(a *[8]Wire, b *[8]Wire, c *[8]Wire)
}

// The complement of a wire: free.
func Not(builder Builder, a Wire) Wire {
	return Xor(a, builder.Constant(1))
}

// a AND b: one witness bit, the product, held to it by one constraint.
func And(builder Builder, a Wire, b Wire) Wire {
	c := builder.Input(a.Bit & b.Bit)
	builder.AssertProduct(a, b, c)
	return c
}

// a OR b, which is a + b + a b: one witness bit.
func Or(builder Builder, a Wire, b Wire) Wire {
	return XorAll(a, b, And(builder, a, b))
}

// The product of wires, 1 when all are: one witness bit for each wire after the first. A balanced tree,
// so a long product's gates are no deeper than they need be; depth costs nothing here, but the order of
// Inputs is the tree's either way.
func AndAll(builder Builder, wires ...Wire) Wire {
	switch len(wires) {
	case 0:
		return builder.Constant(1)
	case 1:
		return wires[0]
	}
	half := len(wires) / 2
	return And(builder, AndAll(builder, wires[:half]...), AndAll(builder, wires[half:]...))
}

// The bit c chooses: a where c is 1, b where it is 0, which is b + c (a + b): one witness bit.
func Select(builder Builder, c Wire, a Wire, b Wire) Wire {
	return Xor(b, And(builder, c, Xor(a, b)))
}

// Asserts a = b.
func AssertEqual(builder Builder, a Wire, b Wire) {
	builder.AssertZero(Xor(a, b))
}

// Asserts a = bit, a public value.
func AssertBit(builder Builder, a Wire, bit uint64) {
	builder.AssertZero(Xor(a, builder.Constant(bit)))
}

// Asserts a b = 0, that two bits are never both 1: one constraint, no witness bit.
func AssertNand(builder Builder, a Wire, b Wire) {
	builder.AssertProduct(a, b, builder.Constant(0))
}

// Asserts a implies b: a (1 + b) = 0. One constraint.
func AssertImplies(builder Builder, a Wire, b Wire) {
	AssertNand(builder, a, Not(builder, b))
}
