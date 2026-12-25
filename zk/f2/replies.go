package f2

// Z7 to Z9 over the server records a part covers, as smtpproof's serverContents, parseReplies,
// relationZ8 and offersChunking compute them: every record application data or, in TLS 1.3, a skipped
// session ticket; the application octets exactly ReplyCount whole replies of SPEC.md Z8's grammar; their
// codes; and CHUNKING offered where BDAT needs it.
//
// Which 1.3 records are tickets is private, so each record runs the reply automaton from the state the
// last application record left, every assertion inside it holding only where the record is application
// data, and the state passes a ticket by unchanged: one selection a state bit a record.

// What the statement fixes about a part's replies.
type ReplyRules struct {
	// TLS 1.3: each plaintext ends in its inner type octet.
	Tls13 bool
	// The whole replies the records hold.
	ReplyCount int
	// Every line of every reply coded 250 (part 2's EHLO reply).
	Every250 bool
	// The last reply coded 354 and every other 2xx; else every reply 2xx.
	Last354 bool
	// An application record holds a whole CHUNKING line that is not its reply's first (Z9).
	RequireChunking bool
}

// The reply automaton's state: where in a line the next octet falls, and what the replies so far hold.
type replyState struct {
	// One-hot: a line's first, second and third digit, its separator, its text, the LF after its CR.
	digit0, digit1, digit2, separator, text, lf Bit
	// The line in progress is its reply's last.
	final Bit
	// The line in progress began with "2", and with "354".
	first2, code354 Bit
	// A reply has begun and not ended.
	open Bit
	// The replies ended so far, least significant first.
	count []Bit
	// The last reply that ended was not 2xx, and was 354.
	pendingNot2xx, last354 Bit
}

func (self *replyState) bits() []Bit {
	bits := []Bit{self.digit0, self.digit1, self.digit2, self.separator, self.text, self.lf, self.final,
		self.first2, self.code354, self.open, self.pendingNot2xx, self.last354}
	return append(bits, self.count...)
}

func replyStateFromBits(bits []Bit) *replyState {
	return &replyState{
		digit0: bits[0], digit1: bits[1], digit2: bits[2], separator: bits[3], text: bits[4], lf: bits[5],
		final: bits[6], first2: bits[7], code354: bits[8], open: bits[9], pendingNot2xx: bits[10], last354: bits[11],
		count: append([]Bit{}, bits[12:]...),
	}
}

// The bits a counter up to value needs.
func counterBits(value int) int {
	bits := 0
	for 1<<bits <= value {
		bits += 1
	}
	return bits
}

// Checks a part's server records, each the plaintext as opened.
func CheckReplies(builder Builder, rules *ReplyRules, records [][]Octet) {
	falseBit := PublicBit(false)
	state := &replyState{
		digit0: PublicBit(true), digit1: falseBit, digit2: falseBit, separator: falseBit, text: falseBit, lf: falseBit,
		final: falseBit, first2: falseBit, code354: falseBit, open: falseBit, pendingNot2xx: falseBit, last354: falseBit,
	}
	state.count = make([]Bit, counterBits(rules.ReplyCount))
	for i := range state.count {
		state.count[i] = falseBit
	}
	chunking := PublicBit(false)
	for _, plaintext := range records {
		content := plaintext
		live := PublicBit(true)
		if rules.Tls13 {
			if len(plaintext) == 0 {
				// an empty server record
				AssertBitZero(builder, PublicBit(true))
				continue
			}
			content = plaintext[:len(plaintext)-1]
			kind := DecodeOctet(builder, plaintext[len(plaintext)-1])
			live = kind.Is(builder, 23)
			ticket := PublicBit(false)
			if 0 < len(content) {
				ticket = BitAnd(builder, kind.Is(builder, 22), DecodeOctet(builder, content[0]).Is(builder, 4))
			}
			// application data or a ticket, which cannot both hold
			AssertBitOne(builder, BitXor(builder, live, ticket))
		}
		after := replyRecord(builder, rules, state, content, live)
		if rules.RequireChunking && rules.ReplyCount == 1 {
			chunking = BitOr(builder, chunking, BitAnd(builder, live, chunkingLine(builder, content)))
		}
		before := state.bits()
		next := after.bits()
		for i := range next {
			next[i] = BitSelect(builder, live, next[i], before[i])
		}
		state = replyStateFromBits(next)
	}
	// whole replies: at a line's start with none open, exactly ReplyCount of them
	AssertBitOne(builder, state.digit0)
	AssertBitZero(builder, state.open)
	for i, bit := range state.count {
		AssertBitsEqual(builder, bit, PublicBit(rules.ReplyCount>>i&1 == 1))
	}
	if rules.Last354 {
		AssertBitOne(builder, state.last354)
	}
	if rules.RequireChunking && rules.ReplyCount == 1 {
		AssertBitOne(builder, chunking)
	}
}

// Runs the automaton over one record's application octets, every assertion holding where live is 1.
func replyRecord(builder Builder, rules *ReplyRules, in *replyState, content []Octet, live Bit) *replyState {
	both := func(a Bit, b Bit) Bit {
		return BitAnd(builder, a, b)
	}
	// a and b are never both 1 where live is: a constraint alone where every record is application data
	refuse := func(a Bit, b Bit) {
		if live.isOne() {
			AssertBitsNand(builder, a, b)
			return
		}
		AssertBitsNand(builder, live, both(a, b))
	}
	state := *in
	state.count = append([]Bit{}, in.count...)
	for _, octet := range content {
		decoder := DecodeOctet(builder, octet)
		digit := decoder.InSet(builder, replyDigits)
		cr := decoder.Is(builder, '\r')
		lf := decoder.Is(builder, '\n')
		minus := decoder.Is(builder, '-')
		space := decoder.Is(builder, ' ')
		notDigit := BitNot(builder, digit)
		// the digits
		refuse(BitXorAll(builder, state.digit0, state.digit1, state.digit2), notDigit)
		if rules.Every250 {
			refuse(state.digit0, BitNot(builder, decoder.Is(builder, '2')))
			refuse(state.digit1, BitNot(builder, decoder.Is(builder, '5')))
			refuse(state.digit2, BitNot(builder, decoder.Is(builder, '0')))
		}
		// a separator, or the line's end after three digits
		refuse(state.separator, BitNot(builder, BitXorAll(builder, minus, space, cr)))
		// text holds neither CR nor LF but its end
		refuse(state.text, lf)
		// the LF after CR
		refuse(state.lf, BitNot(builder, lf))

		// the code's digits, kept until the separator says whether the line ends its reply
		first2 := BitSelect(builder, state.digit0, decoder.Is(builder, '2'), state.first2)
		code354 := BitSelect(builder, state.digit0, decoder.Is(builder, '3'), state.code354)
		code354 = BitSelect(builder, state.digit1, both(code354, decoder.Is(builder, '5')), code354)
		code354 = BitSelect(builder, state.digit2, both(code354, decoder.Is(builder, '4')), code354)
		// a separator other than "-" ends the reply with this line
		final := BitSelect(builder, state.separator, BitNot(builder, minus), state.final)
		// CR from the separator or the text
		toLf := both(BitXor(builder, state.separator, state.text), cr)
		// a line ends at its LF
		ends := state.lf
		endsReply := both(ends, final)

		// a reply that ends: its code, and the count
		if rules.Last354 {
			// the reply before it, if any, was 2xx
			refuse(endsReply, state.pendingNot2xx)
			state.pendingNot2xx = BitSelect(builder, endsReply, BitNot(builder, first2), state.pendingNot2xx)
			state.last354 = BitSelect(builder, endsReply, code354, state.last354)
		} else {
			refuse(endsReply, BitNot(builder, first2))
		}
		carry := endsReply
		for i := range state.count {
			next := both(state.count[i], carry)
			state.count[i] = BitXor(builder, state.count[i], carry)
			carry = next
		}
		// more replies than the count
		refuse(carry, PublicBit(true))
		state.open = BitSelect(builder, ends, BitNot(builder, final), state.open)

		// the next position
		text := BitXor(builder, state.separator, state.text)
		text = BitXor(builder, text, toLf)
		state.digit1, state.digit2, state.separator, state.text, state.lf, state.digit0 =
			state.digit0, state.digit1, state.digit2, text, toLf, ends
		state.first2, state.code354, state.final = first2, code354, final
	}
	return &state
}

// Whether a record's application octets hold a whole CHUNKING line that is not its reply's first: CR LF,
// 250, a separator, the keyword without case, CR LF, inside the record.
func chunkingLine(builder Builder, content []Octet) Bit {
	const prefix = "\r\n250"
	const keyword = "chunking"
	window := len(prefix) + 1 + len(keyword) + 2
	decoders := DecodeOctets(builder, content)
	found := PublicBit(false)
	for i := 0; i+window <= len(content); i += 1 {
		bits := make([]Bit, 0, window)
		for j := range len(prefix) {
			bits = append(bits, decoders[i+j].Is(builder, prefix[j]))
		}
		separator := decoders[i+len(prefix)]
		bits = append(bits, BitXor(builder, separator.Is(builder, '-'), separator.Is(builder, ' ')))
		for j := range len(keyword) {
			bits = append(bits, decoders[i+len(prefix)+1+j].Matches(builder, keyword[j], true))
		}
		bits = append(bits, decoders[i+window-2].Is(builder, '\r'), decoders[i+window-1].Is(builder, '\n'))
		found = BitOr(builder, found, BitAndAll(builder, bits...))
	}
	return found
}

// A reply code's digits.
var replyDigits = NewOctetSet(func(value byte) bool {
	return '0' <= value && value <= '9'
})
