package f2

// Z5 over one header record, SPEC.md's H1 to H13 as DESIGN-DETAILS 3.2.4 states them and smtpproof's
// scanHeaderRecord computes them, octet for octet: the same state from the same octets, so a carry the
// reference commits to is the one this circuit opens, and a record the reference refuses has no witness
// here. The rules' literals and forms come from the statement's preamble as constants.

const (
	HeaderPosLine = 0
	HeaderPosCr   = 1
	HeaderPosLf   = 2
	HeaderPosDot  = 3
	// run's bits, and its value for a line longer than it counts or one that began in an earlier record.
	HeaderRunBits = 7
	HeaderRunMore = 1<<HeaderRunBits - 1
)

// A literal the scan finds at a field name's start (H5).
type HeaderLiteral struct {
	Octets string
	// Compared as a field name, octet|0x20 == the literal's octet; else exactly.
	Folded bool
	// One of the single fields of this message (H11 and the state's single bit).
	Single bool
	// Counts in this message: exactly one line of the header block's first record begins with it (H9) and
	// no later record holds it whole or carries it across a boundary (H12).
	Counts bool
	// The line's exact octets from the literal's first, which the one match is held to (H10); empty for
	// none. From's line has FromRule's form instead.
	Form string
}

// The rules a message's header block is scanned by.
type HeaderRules struct {
	// In the order of the state's prefix bits.
	Literals []HeaderLiteral
	// The literal whose line is From's, checked against FromPrefix and FromSuffix (Z5.4); -1 for none.
	From int
	// "From: ", exactly.
	FromPrefix string
	// "@" header_from_domain ">".
	FromSuffix string
	// RFC 5321's longest local part.
	LocalMaxBytes int
	// SPEC.md 4.2's local set.
	Local func(byte) bool
}

// The state a scan carries between records (DESIGN-DETAILS 3.2.4).
type HeaderState struct {
	// pos is Pos[0] + 2 Pos[1].
	Pos    [2]Bit
	Name   Bit
	Run    [HeaderRunBits]Bit
	Prefix []Bit
	Single Bit
}

// The state before a header block's first octet: pos LF and nothing else.
func HeaderStart(literalCount int) *HeaderState {
	state := &HeaderState{Pos: [2]Bit{PublicBit(false), PublicBit(true)}, Name: PublicBit(false), Single: PublicBit(false)}
	for i := range state.Run {
		state.Run[i] = PublicBit(false)
	}
	state.Prefix = make([]Bit, literalCount)
	for i := range state.Prefix {
		state.Prefix[i] = PublicBit(false)
	}
	return state
}

// The state's bits in the order smtpproof's scanState packs them: pos 0-1, name 2, run 3-9, prefix from
// 10, single after the prefix bits.
func (self *HeaderState) Bits() []Bit {
	bits := []Bit{self.Pos[0], self.Pos[1], self.Name}
	bits = append(bits, self.Run[:]...)
	bits = append(bits, self.Prefix...)
	return append(bits, self.Single)
}

// A state from bits in Bits' order.
func HeaderStateFromBits(bits []Bit, literalCount int) *HeaderState {
	state := &HeaderState{Pos: [2]Bit{bits[0], bits[1]}, Name: bits[2]}
	copy(state.Run[:], bits[3:3+HeaderRunBits])
	state.Prefix = append([]Bit{}, bits[3+HeaderRunBits:3+HeaderRunBits+literalCount]...)
	state.Single = bits[3+HeaderRunBits+literalCount]
	return state
}

// H1's printable octets, SP through ~.
var headerPrintable = NewOctetSet(func(value byte) bool {
	return ' ' <= value && value <= '~'
})

// Indicators of the octets the scan reads, made once per octet.
type headerOctet struct {
	decoder *OctetDecoder
	tab     Bit
	space   Bit
	cr      Bit
	lf      Bit
	colon   Bit
	dot     Bit
	wsp     Bit
}

func headerOctets(builder Builder, content []Octet) []*headerOctet {
	octets := make([]*headerOctet, len(content))
	for i, octet := range content {
		decoder := DecodeOctet(builder, octet)
		entry := &headerOctet{
			decoder: decoder,
			tab:     decoder.Is(builder, '\t'),
			space:   decoder.Is(builder, ' '),
			cr:      decoder.Is(builder, '\r'),
			lf:      decoder.Is(builder, '\n'),
			colon:   decoder.Is(builder, ':'),
			dot:     decoder.Is(builder, '.'),
		}
		entry.wsp = BitXor(builder, entry.tab, entry.space)
		octets[i] = entry
	}
	return octets
}

// Whether a name starts at start and holds literal's first count octets there: BitAndAll of the name start
// and each octet's match, every match made first as headerMatches makes them, the private ones gathered
// in scratch, which it returns for the next call.
func headerLiteralAt(builder Builder, scratch []Wire, nameStart Bit, octets []*headerOctet, start int, literal *HeaderLiteral, count int) (Bit, []Wire) {
	private := scratch[:0]
	zero := nameStart.isZero()
	if !zero && !nameStart.isOne() {
		private = append(private, nameStart.wire)
	}
	for j := range count {
		bit := octets[start+j].decoder.Matches(builder, literal.Octets[j], literal.Folded)
		switch {
		case bit.isZero():
			zero = true
		case bit.isOne():
		default:
			private = append(private, bit.wire)
		}
	}
	switch {
	case zero:
		return PublicBit(false), private
	case len(private) == 0:
		return PublicBit(true), private
	}
	return PrivateBit(AndAll(builder, private...)), private
}

// Whether content from start holds literal's first count octets, as the scan compares them.
func headerMatches(builder Builder, octets []*headerOctet, start int, literal *HeaderLiteral, count int) []Bit {
	bits := make([]Bit, count)
	for j := range count {
		bits[j] = octets[start+j].decoder.Matches(builder, literal.Octets[j], literal.Folded)
	}
	return bits
}

// pos == value for a state's two pos bits.
func headerPosIs(builder Builder, pos [2]Bit, value int) Bit {
	low := pos[0]
	if value&1 == 0 {
		low = BitNot(builder, low)
	}
	high := pos[1]
	if value&2 == 0 {
		high = BitNot(builder, high)
	}
	return BitAnd(builder, low, high)
}

// Scans one header record of a block from the state in, and returns the state it leaves; first is the
// block's first record and last its last, which the statement fixes. A record the reference refuses leaves
// the circuit unsatisfiable.
func ScanHeaderRecord(builder Builder, rules *HeaderRules, content []Octet, in *HeaderState, first bool, last bool) *HeaderState {
	n := len(content)
	literalCount := len(rules.Literals)
	if first {
		// the block's first record scans from the start state, whatever a caller passes
		in = HeaderStart(literalCount)
	}
	if n == 0 || last && n < 4 {
		// an empty header record, or a last one too short to end in CRLF CRLF
		AssertBitZero(builder, PublicBit(true))
		return HeaderStart(literalCount)
	}
	octets := headerOctets(builder, content)

	// H13: the block ends in CR LF CR LF, the last two outside Field
	if last {
		AssertOctetsEqual(builder, content[n-4:], []byte("\r\n\r\n"))
	}
	field := func(i int) bool {
		return !last || i < n-2
	}

	inCr := headerPosIs(builder, in.Pos, HeaderPosCr)
	inLf := headerPosIs(builder, in.Pos, HeaderPosLf)
	for i, octet := range octets {
		// H1: HTAB, SP through ~, CR or LF; printable is rows 2 to 7 less DEL
		printable := octet.decoder.InSet(builder, headerPrintable)
		AssertBitOne(builder, BitXorAll(builder, octet.tab, printable, octet.cr, octet.lf))
		// H2: LF exactly after CR, across the boundary by in's pos
		previousCr := inCr
		if 0 < i {
			previousCr = octets[i-1].cr
		}
		AssertBitsEqual(builder, octet.lf, previousCr)
	}
	// H6, and H8 in the first record: no continuation after a single field or at the block's start
	if first {
		AssertBitZero(builder, octets[0].wsp)
	} else {
		AssertBitsNand(builder, in.Single, octets[0].wsp)
	}

	// H3 and H4
	lineStart := make([]Bit, n)
	nameStart := make([]Bit, n)
	inName := in.Name
	if first {
		inName = PublicBit(false)
	}
	for i, octet := range octets {
		previousLf := inLf
		if first {
			previousLf = PublicBit(true)
		}
		if 0 < i {
			previousLf = octets[i-1].lf
		}
		if field(i) {
			lineStart[i] = previousLf
		} else {
			lineStart[i] = PublicBit(false)
		}
		AssertBitsNand(builder, lineStart[i], octet.cr)
		nameStart[i] = BitAnd(builder, lineStart[i], BitNot(builder, octet.wsp))
		// an MX reading DATA deletes a line's leading dot, so a name may start with neither a colon nor a dot
		AssertBitsNand(builder, nameStart[i], BitXor(builder, octet.colon, octet.dot))
		naming := BitOr(builder, inName, nameStart[i])
		AssertBitsNand(builder, naming, BitXor(builder, octet.wsp, octet.cr))
		inName = BitAnd(builder, naming, BitNot(builder, octet.colon))
	}

	// H5: each literal at each name start, whole inside the record or running off its end
	full := make([][]Bit, literalCount)
	partial := make([][]Bit, literalCount)
	var scratch []Wire
	for l := range rules.Literals {
		literal := &rules.Literals[l]
		full[l] = make([]Bit, n)
		partial[l] = make([]Bit, n)
		for i := range n {
			full[l][i] = PublicBit(false)
			partial[l][i] = PublicBit(false)
			if nameStart[i].isZero() {
				continue
			}
			count := len(literal.Octets)
			if n < i+count {
				count = n - i
				partial[l][i], scratch = headerLiteralAt(builder, scratch, nameStart[i], octets, i, literal, count)
			} else {
				full[l][i], scratch = headerLiteralAt(builder, scratch, nameStart[i], octets, i, literal, count)
			}
		}
	}

	single := PublicBit(false)
	if first {
		single = scanFirstHeaderRecord(builder, rules, content, octets, full)
	} else {
		scanLaterHeaderRecord(builder, rules, octets, full, in)
	}

	// H7: the state after the last octet
	out := &HeaderState{Name: inName, Single: single}
	out.Pos[0] = octets[n-1].cr
	out.Pos[1] = octets[n-1].lf
	// the last line start, if any, from the right: none after i
	noneAfter := make([]Bit, n)
	none := PublicBit(true)
	for i := n - 1; 0 <= i; i -= 1 {
		noneAfter[i] = none
		none = BitAnd(builder, none, BitNot(builder, lineStart[i]))
	}
	var run [HeaderRunBits]Bit
	for b := range run {
		run[b] = PublicBit(false)
	}
	for i := range n {
		// at most one i: the last line start, where it is a name start
		lastName := BitAnd(builder, nameStart[i], noneAfter[i])
		value := min(n-i, HeaderRunMore)
		for b := range run {
			if value>>b&1 == 1 {
				run[b] = BitXor(builder, run[b], lastName)
			}
		}
	}
	if !first {
		// a line that began in an earlier record and is no continuation
		inRun := PublicBit(false)
		for _, bit := range in.Run {
			inRun = BitOr(builder, inRun, bit)
		}
		more := BitAnd(builder, none, inRun)
		for b := range run {
			run[b] = BitXor(builder, run[b], more)
		}
	}
	notLf := BitNot(builder, octets[n-1].lf)
	for b := range run {
		out.Run[b] = BitAnd(builder, run[b], notLf)
	}
	out.Prefix = make([]Bit, literalCount)
	for l := range rules.Literals {
		prefix := PublicBit(false)
		for i := range n {
			prefix = BitOr(builder, prefix, partial[l][i])
		}
		out.Prefix[l] = prefix
	}
	return out
}

// H9 to H11 over the header block's first record. Returns whether a single field's line ends at the
// record's last octet.
func scanFirstHeaderRecord(builder Builder, rules *HeaderRules, content []Octet, octets []*headerOctet, full [][]Bit) Bit {
	n := len(octets)
	for l := range rules.Literals {
		literal := &rules.Literals[l]
		if !literal.Counts {
			continue
		}
		// H9: exactly one line begins with the literal
		seen := PublicBit(false)
		for i := range n {
			AssertBitsNand(builder, full[l][i], seen)
			seen = BitXor(builder, seen, full[l][i])
		}
		AssertBitOne(builder, seen)
		// H10: that line in its literal form, whole inside the record
		if literal.Form != "" {
			assertFormAt(builder, content, full[l], literal.Form)
		}
	}
	if rules.From != -1 {
		scanFromLine(builder, rules, content, octets, full[rules.From])
	}

	// H11: a single field's line is not continued inside the record; whether one ends at its end
	exclusive := singleLiteralsExclusive(rules)
	inField := PublicBit(false)
	single := PublicBit(false)
	for i, octet := range octets {
		starts := PublicBit(false)
		for l := range rules.Literals {
			if !rules.Literals[l].Single {
				continue
			}
			if exclusive {
				starts = BitXor(builder, starts, full[l][i])
			} else {
				starts = BitOr(builder, starts, full[l][i])
			}
		}
		field := BitOr(builder, inField, starts)
		ends := BitAnd(builder, field, octet.lf)
		if i+1 == n {
			single = ends
		} else {
			AssertBitsNand(builder, ends, octets[i+1].wsp)
		}
		inField = BitXor(builder, field, ends)
	}
	return single
}

// Whether no two single literals can both match at one octet, each pair differing at an octet both hold,
// so that whether any matches is the sum of their matches.
func singleLiteralsExclusive(rules *HeaderRules) bool {
	differ := func(a *HeaderLiteral, b *HeaderLiteral) bool {
		for j := 0; j < len(a.Octets) && j < len(b.Octets); j += 1 {
			x, y := a.Octets[j], b.Octets[j]
			if a.Folded || b.Folded {
				// a folded octet matches want and want with bit 5 clear; differing, the sets do not meet
				// unless an exact octet is in a folded set
				if a.Folded && b.Folded && x != y {
					return true
				}
				continue
			}
			if x != y {
				return true
			}
		}
		return false
	}
	for i := range rules.Literals {
		for j := i + 1; j < len(rules.Literals); j += 1 {
			if rules.Literals[i].Single && rules.Literals[j].Single && !differ(&rules.Literals[i], &rules.Literals[j]) {
				return false
			}
		}
	}
	return true
}

// Asserts that where match is 1, content from there is form: since match is 1 at one position at most,
// which H9 proves, the octet form puts at each position is a sum over the positions that could begin it,
// and so is whether any does. Eight constraints an octet and no witness bit. A match too near the end to
// hold the form is refused.
func assertFormAt(builder Builder, content []Octet, match []Bit, form string) {
	n := len(content)
	m := len(form)
	for i := range n {
		if n < i+m {
			AssertBitZero(builder, match[i])
		}
	}
	// each sum on a wire with its public part beside it, so the inner loop is plain XORs of wires
	type sum struct {
		wire    Wire
		private bool
		public  uint64
	}
	bitOf := func(s *sum) Bit {
		switch {
		case !s.private:
			return Bit{public: true, value: s.public}
		case s.public == 1:
			return PrivateBit(Not(builder, s.wire))
		}
		return PrivateBit(s.wire)
	}
	for k := range n {
		var active sum
		var expected [8]sum
		for i := max(0, k-m+1); i <= k; i += 1 {
			bit := match[i]
			if n < i+m || bit.isZero() {
				continue
			}
			octet := form[k-i]
			if bit.public {
				active.public ^= 1
				for b := range expected {
					expected[b].public ^= uint64(octet>>b) & 1
				}
				continue
			}
			active.wire = Xor(active.wire, bit.wire)
			active.private = true
			for b := range expected {
				if octet>>b&1 == 1 {
					expected[b].wire = Xor(expected[b].wire, bit.wire)
					expected[b].private = true
				}
			}
		}
		activeBit := bitOf(&active)
		if activeBit.isZero() {
			continue
		}
		bits := content[k].Bits(builder)
		for b := range bits {
			AssertBitsNand(builder, activeBit, BitXor(builder, bits[b], bitOf(&expected[b])))
		}
	}
}

// Z5.4's From form over the one line that begins with From's literal: "From: ", then [phrase SP], then
// "<" local "@" header_from_domain ">" and the line's CR LF, its local part 1 to LocalMaxBytes octets of
// the local set and its phrase SP and the local set.
func scanFromLine(builder Builder, rules *HeaderRules, content []Octet, octets []*headerOctet, match []Bit) {
	n := len(octets)
	prefix := len(rules.FromPrefix)
	assertFormAt(builder, content, match, rules.FromPrefix)
	// whether octet k is at or past the value's start, prefix octets after the match: a sum, there being one
	// match at most
	localSet := NewOctetSet(rules.Local)
	started := make([]Bit, n)
	sum := PublicBit(false)
	for k := range n {
		if 0 <= k-prefix {
			sum = BitXor(builder, sum, match[k-prefix])
		}
		started[k] = sum
	}
	crSeen := PublicBit(false)
	ltSeen := PublicBit(false)
	atSeen := PublicBit(false)
	firstLt := make([]Bit, n)
	firstAt := make([]Bit, n)
	previousPhraseNotSpace := PublicBit(false)
	suffix := rules.FromSuffix + "\r\n"
	for k, octet := range octets {
		// inside the value: started and no CR yet, crSeen implying started
		value := BitXor(builder, started[k], crSeen)
		firstCr := BitAnd(builder, value, octet.cr)
		// at the line's end, the address has begun
		AssertBitImplies(builder, firstCr, atSeen)
		crSeen = BitXor(builder, crSeen, firstCr)

		lt := octet.decoder.Is(builder, '<')
		at := octet.decoder.Is(builder, '@')
		local := octet.decoder.InSet(builder, localSet)
		// the phrase: before the first "<", of SP and the local set
		phrase := BitAnd(builder, value, BitNot(builder, ltSeen))
		AssertBitImplies(builder, phrase, BitXorAll(builder, octet.space, local, lt))
		firstLt[k] = BitAnd(builder, phrase, lt)
		// a "<" after a phrase follows SP
		AssertBitsNand(builder, firstLt[k], previousPhraseNotSpace)
		previousPhraseNotSpace = BitAnd(builder, phrase, BitNot(builder, octet.space))
		// the local part: after "<", before the first "@", atSeen implying ltSeen
		localPart := BitAnd(builder, value, BitXor(builder, ltSeen, atSeen))
		AssertBitImplies(builder, localPart, BitXor(builder, local, at))
		firstAt[k] = BitAnd(builder, localPart, at)
		// 1 to LocalMaxBytes octets between "<" and "@"
		window := PublicBit(false)
		for p := max(0, k-1-rules.LocalMaxBytes); p <= k-2; p += 1 {
			window = BitXor(builder, window, firstLt[p])
		}
		AssertBitImplies(builder, firstAt[k], window)

		ltSeen = BitXor(builder, ltSeen, firstLt[k])
		atSeen = BitXor(builder, atSeen, firstAt[k])
	}
	// from "@", the declared domain, ">" and the line's end
	assertFormAt(builder, content, firstAt, suffix)
	// the line ends inside the record
	AssertBitOne(builder, crSeen)
}

// H12 over a later record: no literal whole, and none crossing in from the record before.
func scanLaterHeaderRecord(builder Builder, rules *HeaderRules, octets []*headerOctet, full [][]Bit, in *HeaderState) {
	n := len(octets)
	var runIs [HeaderRunMore + 1]Bit
	runDecoded := false
	for l := range rules.Literals {
		literal := &rules.Literals[l]
		if !literal.Counts {
			continue
		}
		for i := range n {
			AssertBitZero(builder, full[l][i])
		}
		if in.Prefix[l].isZero() {
			continue
		}
		if !runDecoded {
			runIs = decodeRun(builder, in.Run)
			runDecoded = true
		}
		crossing := PublicBit(false)
		for run := 1; run < len(literal.Octets); run += 1 {
			rest := &HeaderLiteral{Octets: literal.Octets[run:], Folded: literal.Folded}
			if n < len(rest.Octets) {
				continue
			}
			matches := BitAndAll(builder, headerMatches(builder, octets, 0, rest, len(rest.Octets))...)
			// at most one run value holds
			crossing = BitXor(builder, crossing, BitAnd(builder, runIs[run], matches))
		}
		AssertBitsNand(builder, in.Prefix[l], crossing)
	}
}

// The one-hot indicators of run's value, from its seven bits' monomials.
func decodeRun(builder Builder, run [HeaderRunBits]Bit) [HeaderRunMore + 1]Bit {
	var monomials [HeaderRunMore + 1]Bit
	monomials[0] = PublicBit(true)
	for subset := 1; subset <= HeaderRunMore; subset += 1 {
		high := HeaderRunBits - 1
		for subset>>high&1 == 0 {
			high -= 1
		}
		monomials[subset] = BitAnd(builder, monomials[subset&^(1<<high)], run[high])
	}
	var indicators [HeaderRunMore + 1]Bit
	for value := range indicators {
		zeros := HeaderRunMore &^ value
		sum := PublicBit(false)
		for extra := 0; extra <= HeaderRunMore; extra += 1 {
			if extra&^zeros == 0 {
				sum = BitXor(builder, sum, monomials[value|extra])
			}
		}
		indicators[value] = sum
	}
	return indicators
}
