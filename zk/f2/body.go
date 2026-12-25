package f2

// Z6 over one DATA body record, DESIGN-DETAILS 3.2.4's B1 to B3 as smtpproof's scanBodyRecord computes
// them: no bare CR or LF across the boundaries, no line that is exactly ".", and on the body's last record
// a final LF so that the end mark starts a line. A body's state is its pos alone, as HeaderState's Pos;
// the caller asserts a carried state's other bits are zero.

// Scans one body record from pos in and returns the pos it leaves.
func ScanBodyRecord(builder Builder, content []Octet, in [2]Bit, last bool) [2]Bit {
	n := len(content)
	inCr := headerPosIs(builder, in, HeaderPosCr)
	inLf := headerPosIs(builder, in, HeaderPosLf)
	inDot := headerPosIs(builder, in, HeaderPosDot)
	if n == 0 {
		if last {
			// the body does not end in CRLF
			AssertBitZero(builder, PublicBit(true))
		}
		return in
	}
	type bodyOctet struct {
		cr  Bit
		lf  Bit
		dot Bit
	}
	octets := make([]bodyOctet, n)
	for i, octet := range content {
		decoder := DecodeOctet(builder, octet)
		octets[i] = bodyOctet{cr: decoder.Is(builder, '\r'), lf: decoder.Is(builder, '\n'), dot: decoder.Is(builder, '.')}
	}
	// B2 at the boundary: a "." that began the record before's last line is not followed by CR
	AssertBitsNand(builder, inDot, octets[0].cr)
	dotStart := PublicBit(false)
	for i, octet := range octets {
		// B1: LF exactly after CR
		previousCr := inCr
		lineStart := inLf
		if 0 < i {
			previousCr = octets[i-1].cr
			lineStart = octets[i-1].lf
		}
		AssertBitsEqual(builder, octet.lf, previousCr)
		// B2: a "." at a line's start is not followed by CR
		dotStart = BitAnd(builder, lineStart, octet.dot)
		if i+1 < n {
			AssertBitsNand(builder, dotStart, octets[i+1].cr)
		}
	}
	if last {
		AssertBitOne(builder, octets[n-1].lf)
	}
	// B3: CR, LF, a "." that starts a line, or inside a line; the three are exclusive
	last1 := octets[n-1]
	return [2]Bit{BitXor(builder, last1.cr, dotStart), BitXor(builder, last1.lf, dotStart)}
}
