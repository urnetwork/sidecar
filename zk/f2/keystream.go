package f2

import (
	"encoding/binary"
)

// Z2's keystream (SPEC.md section 7) for one direction of a connection, over a private key and IV:
//
//	N = iv XOR (0^32 || high)      high is 1.3's seq, or 1.2's explicit nonce under an IV of the salt and 8 zero octets
//	AES-128-GCM        block j = AES(key, N || uint32(2 + j)), 16 octets
//	CHACHA20-POLY1305  block j = ChaCha20(key, N, counter 1 + j), 64 octets
//
// high and the counter are public, so whatever of a block depends only on the key, the IV and public
// values that another block shares is computed once and reused, which costs nothing in soundness: the
// reused wires are the same function of the same private wires. Under AES that is every S-box of the
// first round but the counter's last octet's, and three of the second round's four columns; under
// ChaCha20 the first column round's quarter rounds. Not safe for concurrent use.

// One direction's keystream source.
type Keystream interface {
	// The keystream of a record from its first data block on, length octets.
	Record(builder Builder, high uint64, length int) []Octet
}

// The nonce's octets for a record: the IV with high XORed into its last eight.
func keystreamNonce(builder Builder, iv []Octet, high uint64) []Octet {
	var highOctets [8]byte
	binary.BigEndian.PutUint64(highOctets[:], high)
	nonce := append([]Octet{}, iv[:4]...)
	for i := range 8 {
		nonce = append(nonce, XorOctet(builder, iv[4+i], PublicOctet(highOctets[i])))
	}
	return nonce
}

// AES-128-GCM's counter-mode keystream.
type AesCtr struct {
	keys *AesRoundKeys
	iv   []Octet
	// The first round's S-box at a position, by the public octet XORed into it there: high's octet at a
	// nonce position (0 at the first four), the counter's at a counter position.
	firstRound map[aesFirstRoundKey]Octet
	// The second round's S-boxes of a column, by high and the one counter octet the column depends on.
	secondRound map[aesSecondRoundKey][4]Octet
}

type aesFirstRoundKey struct {
	position int
	public   byte
}

type aesSecondRoundKey struct {
	high         uint64
	column       int
	counterOctet byte
}

// A direction's AES keystream: the key schedule once, 320 witness bits.
func NewAesCtr(builder Builder, key []Octet, iv []Octet) *AesCtr {
	return &AesCtr{
		keys:        AesExpandKey(builder, key),
		iv:          iv,
		firstRound:  map[aesFirstRoundKey]Octet{},
		secondRound: map[aesSecondRoundKey][4]Octet{},
	}
}

// One 16-octet block at a public high and block counter.
func (self *AesCtr) Block(builder Builder, high uint64, counter uint32) []Octet {
	nonce := keystreamNonce(builder, self.iv, high)
	var highOctets [8]byte
	binary.BigEndian.PutUint64(highOctets[:], high)
	var counterOctets [4]byte
	binary.BigEndian.PutUint32(counterOctets[:], counter)
	input := append(append([]Octet{}, nonce...), PublicOctets(counterOctets[:])...)
	state := XorOctets(builder, input, self.keys[0][:])
	public := func(position int) byte {
		switch {
		case position < 4:
			return 0
		case position < 12:
			return highOctets[position-4]
		default:
			return counterOctets[position-12]
		}
	}
	firstSub := func(position int) Octet {
		key := aesFirstRoundKey{position: position, public: public(position)}
		if octet, ok := self.firstRound[key]; ok {
			return octet
		}
		octet := AesSubOctet(builder, state[position])
		self.firstRound[key] = octet
		return octet
	}
	state = aesRound(builder, self.keys, 1, state, firstSub)
	// a column of the second round's input takes one octet from each of the first round's columns, and
	// from the last, the counter's, the octet of row (3 - column) mod 4
	secondSub := func(position int) Octet {
		column, row := position/4, position%4
		key := aesSecondRoundKey{high: high, column: column, counterOctet: counterOctets[(3-column+4)%4]}
		if octets, ok := self.secondRound[key]; ok {
			return octets[row]
		}
		var octets [4]Octet
		for i := range octets {
			octets[i] = AesSubOctet(builder, state[4*column+i])
		}
		self.secondRound[key] = octets
		return octets[row]
	}
	state = aesRound(builder, self.keys, 2, state, secondSub)
	for round := 3; round <= 10; round++ {
		state = aesRound(builder, self.keys, round, state, nil)
	}
	return state
}

func (self *AesCtr) Record(builder Builder, high uint64, length int) []Octet {
	stream := make([]Octet, 0, length+AesBlockBytes)
	for j := 0; len(stream) < length; j++ {
		stream = append(stream, self.Block(builder, high, uint32(2+j))...)
	}
	return stream[:length]
}

// ChaCha20's keystream (RFC 8439).
type ChachaCtr struct {
	key []Word
	iv  []Octet
	// The first column round's quarter rounds, by what each reads that varies: the counter for the first,
	// nothing for the second, high for the last two.
	quarters map[chachaQuarterKey][4]Word
}

type chachaQuarterKey struct {
	quarter int
	public  uint64
}

func NewChachaCtr(builder Builder, key []Octet, iv []Octet) *ChachaCtr {
	words := make([]Word, 8)
	for i := range words {
		words[i] = WordFromOctetsLittle(builder, key[4*i:4*i+4])
	}
	return &ChachaCtr{key: words, iv: iv, quarters: map[chachaQuarterKey][4]Word{}}
}

// The words of "expand 32-byte k".
var chachaConstants = [4]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}

// ChaCha20's quarter round on four words: four additions, 124 witness bits when all are private.
func chachaQuarter(builder Builder, a Word, b Word, c Word, d Word) (Word, Word, Word, Word) {
	a = AddWord(builder, a, b)
	d = RotateLeft(XorWord(builder, d, a), 16)
	c = AddWord(builder, c, d)
	b = RotateLeft(XorWord(builder, b, c), 12)
	a = AddWord(builder, a, b)
	d = RotateLeft(XorWord(builder, d, a), 8)
	c = AddWord(builder, c, d)
	b = RotateLeft(XorWord(builder, b, c), 7)
	return a, b, c, d
}

// One 64-octet block at a public high and block counter.
func (self *ChachaCtr) Block(builder Builder, high uint64, counter uint32) []Octet {
	nonce := keystreamNonce(builder, self.iv, high)
	var initial [16]Word
	for i, constant := range chachaConstants {
		initial[i] = PublicWord(constant)
	}
	copy(initial[4:12], self.key)
	initial[12] = PublicWord(counter)
	for i := range 3 {
		initial[13+i] = WordFromOctetsLittle(builder, nonce[4*i:4*i+4])
	}
	state := initial
	// the first column round, shared where its inputs are
	for column := range 4 {
		public := uint64(0)
		switch column {
		case 0:
			public = uint64(counter)
		case 2, 3:
			public = high
		}
		key := chachaQuarterKey{quarter: column, public: public}
		words, ok := self.quarters[key]
		if !ok {
			words[0], words[1], words[2], words[3] = chachaQuarter(builder, state[column], state[4+column], state[8+column], state[12+column])
			self.quarters[key] = words
		}
		state[column], state[4+column], state[8+column], state[12+column] = words[0], words[1], words[2], words[3]
	}
	quarter := func(a int, b int, c int, d int) {
		state[a], state[b], state[c], state[d] = chachaQuarter(builder, state[a], state[b], state[c], state[d])
	}
	for round := range 10 {
		if 0 < round {
			quarter(0, 4, 8, 12)
			quarter(1, 5, 9, 13)
			quarter(2, 6, 10, 14)
			quarter(3, 7, 11, 15)
		}
		quarter(0, 5, 10, 15)
		quarter(1, 6, 11, 12)
		quarter(2, 7, 8, 13)
		quarter(3, 4, 9, 14)
	}
	out := make([]Octet, 0, 64)
	for i := range state {
		out = append(out, AddWord(builder, state[i], initial[i]).OctetsLittle()...)
	}
	return out
}

func (self *ChachaCtr) Record(builder Builder, high uint64, length int) []Octet {
	stream := make([]Octet, 0, length+64)
	for j := 0; len(stream) < length; j++ {
		stream = append(stream, self.Block(builder, high, uint32(1+j))...)
	}
	return stream[:length]
}
