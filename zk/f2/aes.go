package f2

// AES-128 (FIPS 197) over F2, in the manner of FAEST: an S-box of a private octet x costs 8 witness bits,
// its inverse y in AES's field, held to it by x^2 y = x and x y^2 = y. Squaring is linear over F2, so each
// is one product in the field (Builder.AssertGf8Product), and together they force y = x^-1, and y = 0 for
// x = 0: x^2 y = x gives x y = 1 for any x but 0, and x y^2 = y gives y = 0 at x = 0. The affine map, ShiftRows,
// MixColumns and every round key's sum are linear and free. So a block costs 160 S-boxes, 1,280 bits, and a
// key schedule 40, 320 bits; AesCtr shares the first two rounds' S-boxes across a record's blocks.

const AesBlockBytes = 16

// The squaring map's matrix over F2: column i is (x^i)^2.
var gf8SquareColumns = func() [8]byte {
	var columns [8]byte
	for i := range columns {
		columns[i] = Gf8Multiply(1<<i, 1<<i)
	}
	return columns
}()

// The S-box, from its definition: the inverse, then the affine map.
var aesSbox = func() [256]byte {
	var table [256]byte
	for x := range 256 {
		y := Gf8Inverse(byte(x))
		table[x] = y ^ rotateOctet(y, 1) ^ rotateOctet(y, 2) ^ rotateOctet(y, 3) ^ rotateOctet(y, 4) ^ 0x63
	}
	return table
}()

func rotateOctet(value byte, count uint) byte {
	return value<<count | value>>(8-count)
}

// x^254 in AES's field: the inverse, and 0 for 0.
func Gf8Inverse(x byte) byte {
	y := byte(1)
	for i := 7; 0 <= i; i -= 1 {
		y = Gf8Multiply(y, y)
		if (254>>i)&1 == 1 {
			y = Gf8Multiply(y, x)
		}
	}
	return y
}

// x^2 as wires, linear in x's.
func gf8Square(builder Builder, x *[8]Wire) [8]Wire {
	var out [8]Wire
	for bit := range out {
		out[bit] = builder.Constant(0)
	}
	for i, column := range gf8SquareColumns {
		for bit := range out {
			if (column>>bit)&1 == 1 {
				out[bit] = Xor(out[bit], x[i])
			}
		}
	}
	return out
}

// The S-box: a public octet's from the table, a private one's by its witnessed inverse.
func AesSubOctet(builder Builder, x Octet) Octet {
	if value, ok := x.Public(); ok {
		return PublicOctet(aesSbox[value])
	}
	inverse := Gf8Inverse(x.Value())
	var y [8]Wire
	for i := range y {
		y[i] = builder.Input(uint64(inverse>>i) & 1)
	}
	xWires := x.wires
	xSquare := gf8Square(builder, &xWires)
	ySquare := gf8Square(builder, &y)
	builder.AssertGf8Product(&xSquare, &y, &xWires)
	builder.AssertGf8Product(&xWires, &ySquare, &y)
	var out [8]Wire
	for i := range out {
		out[i] = XorAll(y[i], y[(i+4)&7], y[(i+5)&7], y[(i+6)&7], y[(i+7)&7])
		if (0x63>>i)&1 == 1 {
			out[i] = Not(builder, out[i])
		}
	}
	return PrivateOctet(out)
}

// The eleven round keys of a 16-octet key.
type AesRoundKeys [11][16]Octet

func AesExpandKey(builder Builder, key []Octet) *AesRoundKeys {
	var words [44][4]Octet
	for i := range 4 {
		copy(words[i][:], key[4*i:4*i+4])
	}
	rcon := byte(1)
	for i := 4; i < len(words); i++ {
		last := words[i-1]
		if i%4 == 0 {
			last = [4]Octet{
				XorOctet(builder, AesSubOctet(builder, words[i-1][1]), PublicOctet(rcon)),
				AesSubOctet(builder, words[i-1][2]),
				AesSubOctet(builder, words[i-1][3]),
				AesSubOctet(builder, words[i-1][0]),
			}
			rcon = rcon<<1 ^ 0x1b&-(rcon>>7)
		}
		for j := range 4 {
			words[i][j] = XorOctet(builder, words[i-4][j], last[j])
		}
	}
	keys := &AesRoundKeys{}
	for round := range keys {
		for i := range 16 {
			keys[round][i] = words[4*round+i/4][i%4]
		}
	}
	return keys
}

// 2 a in AES's field, linear.
func aesDouble(builder Builder, a Octet) Octet {
	if value, ok := a.Public(); ok {
		return PublicOctet(value<<1 ^ 0x1b&-(value>>7))
	}
	var out [8]Wire
	for i := range out {
		out[i] = a.wires[(i+7)&7]
		if i == 0 {
			out[i] = a.wires[7]
		} else if i == 1 || i == 3 || i == 4 {
			out[i] = Xor(out[i], a.wires[7])
		}
	}
	return PrivateOctet(out)
}

// ShiftRows of SubBytes' output: byte 4 c + r takes the S-box of byte 4 ((c + r) mod 4) + r.
func aesShiftedPosition(position int) int {
	column, row := position/4, position%4
	return 4*((column+row)%4) + row
}

// MixColumns of one column, then the round key's octets.
func aesMixColumn(builder Builder, column []Octet, key []Octet) [4]Octet {
	all := XorOctet(builder, XorOctet(builder, column[0], column[1]), XorOctet(builder, column[2], column[3]))
	var out [4]Octet
	for row := range 4 {
		doubled := aesDouble(builder, XorOctet(builder, column[row], column[(row+1)%4]))
		out[row] = XorOctet(builder, XorOctet(builder, XorOctet(builder, column[row], all), doubled), key[row])
	}
	return out
}

// One AES-128 encryption under expanded keys.
func AesEncrypt(builder Builder, keys *AesRoundKeys, block []Octet) []Octet {
	state := XorOctets(builder, block, keys[0][:])
	for round := 1; round <= 10; round++ {
		state = aesRound(builder, keys, round, state, nil)
	}
	return state
}

// One round over the state after the previous round's key: SubBytes and ShiftRows, MixColumns but in the
// last round, and the round's key. sub, if given, is the S-box of each position, so that a caller may share
// them.
func aesRound(builder Builder, keys *AesRoundKeys, round int, state []Octet, sub func(position int) Octet) []Octet {
	var shifted [16]Octet
	for position := range shifted {
		source := aesShiftedPosition(position)
		if sub != nil {
			shifted[position] = sub(source)
		} else {
			shifted[position] = AesSubOctet(builder, state[source])
		}
	}
	out := make([]Octet, 16)
	if round == 10 {
		for i := range out {
			out[i] = XorOctet(builder, shifted[i], keys[10][i])
		}
		return out
	}
	for column := range 4 {
		mixed := aesMixColumn(builder, shifted[4*column:4*column+4], keys[round][4*column:4*column+4])
		copy(out[4*column:4*column+4], mixed[:])
	}
	return out
}
