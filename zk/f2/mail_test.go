package f2

import (
	"bytes"
	"strings"
	"testing"
)

// The grammar circuits over hand-made cases. Package smtpproof holds them to its reference relation over
// every case and cut it has; these catch a broken gadget in seconds.

const (
	testDomain    = "net.root.example"
	testMessageId = "abcdefghijklmnopqrstuvwxyz@net.root.example"
	testSelector  = "s1"
	testXUrRef    = "1.aeibceqtcqkrmfyydenbxifbukr2jjngu4"
	testFeedback  = "n:c:gaytemzugu3doobzhi5typj6h4:urnetwork"
	testDkim      = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; h=from:date:message-id:x-ur-ref:feedback-id; "
)

func testLocal(octet byte) bool {
	switch {
	case 'a' <= octet && octet <= 'z', 'A' <= octet && octet <= 'Z', '0' <= octet && octet <= '9':
		return true
	}
	return bytes.IndexByte([]byte("#$&'*+-/=?^_`{|}~."), octet) != -1
}

func testHeaderRules(bulk bool) *HeaderRules {
	return &HeaderRules{
		Literals: []HeaderLiteral{
			{Octets: "from:", Folded: true, Single: true, Counts: true},
			{Octets: "message-id:", Folded: true, Single: true, Counts: true, Form: "Message-ID: <" + testMessageId + ">\r\n"},
			{Octets: "x-ur-ref:", Folded: true, Single: true, Counts: true, Form: "X-UR-Ref: " + testXUrRef + "\r\n"},
			{Octets: "feedback-id:", Folded: true, Single: true, Counts: true, Form: "Feedback-ID: " + testFeedback + "\r\n"},
			{Octets: "list-unsubscribe-post:", Folded: true, Single: bulk, Counts: bulk, Form: map[bool]string{true: "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"}[bulk]},
			{Octets: testDkim, Counts: true, Form: testDkim + "d=" + testDomain + "; s=" + testSelector + "; "},
		},
		From:          0,
		FromPrefix:    "From: ",
		FromSuffix:    "@" + testDomain + ">",
		LocalMaxBytes: 64,
		Local:         testLocal,
	}
}

func testHeader() string {
	return "From: Alice Example <alice@" + testDomain + ">\r\n" +
		"To: <bob@example.net>\r\n" +
		"Subject: A synthetic message\r\n" +
		"Date: Fri, 06 Nov 2026 12:00:00 +0000\r\n" +
		"Message-ID: <" + testMessageId + ">\r\n" +
		"X-UR-Ref: " + testXUrRef + "\r\n" +
		"Feedback-ID: " + testFeedback + "\r\n" +
		testDkim + "d=" + testDomain + "; s=" + testSelector + "; t=1; x=2; bh=AAAA; b=BBBB\r\n" +
		"\r\n"
}

// Scans a block cut at the given lengths, each record from the state the one before left, and returns
// whether every record was accepted, with the counts.
func testScanHeader(rules *HeaderRules, block string, cuts []int) (bool, *Evaluator) {
	evaluator := NewEvaluator()
	state := HeaderStart(len(rules.Literals))
	start := 0
	for i := 0; i <= len(cuts); i += 1 {
		end := len(block)
		if i < len(cuts) {
			end = cuts[i]
		}
		content := InputOctets(evaluator, []byte(block[start:end]))
		// the carried state as the next part's witness, as it would open the carry
		if 0 < i {
			bits := state.Bits()
			for j := range bits {
				bits[j] = InputBit(evaluator, bits[j].Value())
			}
			state = HeaderStateFromBits(bits, len(rules.Literals))
		}
		state = ScanHeaderRecord(evaluator, rules, content, state, i == 0, i == len(cuts))
		start = end
	}
	return evaluator.Err() == nil, evaluator
}

func TestHeaderScanAcceptsAnHonestBlock(t *testing.T) {
	header := testHeader()
	fromLine := "From: Alice Example <alice@" + testDomain + ">\r\n"
	padding := strings.Repeat("X-Padding: a line of filler past the first record\r\n", 3)
	for _, block := range []string{
		header,
		strings.Replace(header, fromLine, "From: <alice@"+testDomain+">\r\n", 1),
		strings.Replace(header, fromLine, "From: =?utf-8?q?Al=C3=ADce?= <alice@"+testDomain+">\r\n", 1),
		strings.Replace(header, "Subject: A synthetic", "Subject: A\r\n synthetic", 1),
		"DKIM-Signature: v=1; d=" + testDomain + "; s=" + testSelector + "; h=from:to:subject; bh=A; b=B\r\n" + header,
		// a name compares without case; From's own line does not
		strings.Replace(header, "Subject:", "SUBJECT:", 1),
	} {
		accepted, evaluator := testScanHeader(testHeaderRules(false), block, nil)
		if !accepted {
			t.Fatalf("%q: %v", block, evaluator.Err())
		}
	}
	// cut into records after the first record holds every single field
	block := strings.TrimSuffix(header, "\r\n") + padding + "\r\n"
	first := len(header) - 2
	for _, cuts := range [][]int{{first}, {first + 5}, {first + 40}, {first, first + 60}, {first + 1, first + 2, first + 3}} {
		accepted, evaluator := testScanHeader(testHeaderRules(false), block, cuts)
		if !accepted {
			t.Fatalf("cuts %v: %v", cuts, evaluator.Err())
		}
	}
	accepted, evaluator := testScanHeader(testHeaderRules(false), block, nil)
	if !accepted {
		t.Fatal(evaluator.Err())
	}
	t.Logf("a %d-octet header block in one record: %d witness bits, %.0f an octet, %d constraints",
		len(block), evaluator.InputCount, float64(evaluator.InputCount)/float64(len(block)), evaluator.ConstraintCount())
}

func TestHeaderScanRefusesWhatZ5Refuses(t *testing.T) {
	header := testHeader()
	padding := "X-Padding: a line of filler past the first record\r\n"
	cases := []struct {
		name  string
		block string
		cuts  []int
	}{
		{"a bare LF", strings.Replace(header, "To: <bob@example.net>\r\n", "To: <bob@example.net>\n", 1), nil},
		{"a bare CR", strings.Replace(header, "Subject: A", "Subject:\rA", 1), nil},
		{"an octet outside the class", strings.Replace(header, "synthetic", "synth\x01tic", 1), nil},
		{"no end", strings.TrimSuffix(header, "\r\n"), nil},
		{"an empty line inside", strings.Replace(header, "To:", "\r\nTo:", 1), nil},
		{"a second Message-ID", header[:len(header)-2] + "message-id: <x@y>\r\n\r\n", nil},
		{"no Message-ID", strings.Replace(header, "Message-ID: <"+testMessageId+">\r\n", "", 1), nil},
		{"another Message-ID", strings.Replace(header, testMessageId, "zz"+testMessageId[2:], 1), nil},
		{"Message-ID continued", strings.Replace(header, testMessageId+">\r\n", testMessageId+">\r\n more\r\n", 1), nil},
		{"another X-UR-Ref", strings.Replace(header, testXUrRef, testXUrRef[:len(testXUrRef)-1]+"a", 1), nil},
		{"a second DKIM signature", header[:len(header)-2] + testDkim + "d=" + testDomain + "; s=" + testSelector + "; b=C\r\n\r\n", nil},
		{"the DKIM signature for another domain", strings.Replace(header, "; d="+testDomain, "; d=other.example", 1), nil},
		{"a continuation first", " " + header, nil},
		{"a name with a space", strings.Replace(header, "Subject:", "Sub ject:", 1), nil},
		{"a name starting with a dot", strings.Replace(header, "Subject:", ".Subject:", 1), nil},
		{"a name starting with a colon", strings.Replace(header, "Subject:", ":Subject:", 1), nil},
		{"From in another domain", strings.Replace(header, "<alice@"+testDomain+">", "<alice@other.example>", 1), nil},
		{"From with no SP before the angle", strings.Replace(header, "Example <alice", "Example<alice", 1), nil},
		{"From with an empty local part", strings.Replace(header, "<alice@", "<@", 1), nil},
		{"From with a long local part", strings.Replace(header, "<alice@", "<"+strings.Repeat("a", 65)+"@", 1), nil},
		{"From with a refused phrase octet", strings.Replace(header, "Alice Example", "Alice \"Example\"", 1), nil},
		{"From lower case", strings.Replace(header, "From: ", "from: ", 1), nil},
		{"From with text after the address", strings.Replace(header, testDomain+">\r\nTo", testDomain+"> x\r\nTo", 1), nil},
		{"a Message-ID in a later record", header[:len(header)-2] + padding + "Message-ID: <" + testMessageId + ">\r\n\r\n", []int{len(header) - 2}},
		{"a Message-ID across the boundary", header[:len(header)-2] + "Message-I" + "D: <evil@victim.example>\r\n\r\n", []int{len(header) - 2 + 9}},
		{"a single field continued across the boundary", testSingleLast() + " continued\r\n\r\n", []int{len(testSingleLast())}},
		{"a single field continued inside the record", testSingleLast() + " continued\r\n\r\n", nil},
		{"CRLF CRLF cut", header, []int{len(header) - 1}},
	}
	for _, c := range cases {
		accepted, _ := testScanHeader(testHeaderRules(false), c.block, c.cuts)
		if accepted {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// a continuation of a field that is not single, across the boundary, is accepted
	if accepted, evaluator := testScanHeader(testHeaderRules(false), header[:len(header)-2]+" continued\r\n\r\n", []int{len(header) - 2}); !accepted {
		t.Errorf("the DKIM signature continued across the boundary: %v", evaluator.Err())
	}
	// a long local part of exactly 64 is accepted
	block := strings.Replace(header, "<alice@", "<"+strings.Repeat("a", 64)+"@", 1)
	if accepted, evaluator := testScanHeader(testHeaderRules(false), block, nil); !accepted {
		t.Errorf("a 64-octet local part: %v", evaluator.Err())
	}
	// the one-click field counts on a BULK message alone
	bulkBlock := header[:len(header)-2] + "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n"
	if accepted, evaluator := testScanHeader(testHeaderRules(true), bulkBlock, nil); !accepted {
		t.Errorf("a BULK message: %v", evaluator.Err())
	}
	if accepted, _ := testScanHeader(testHeaderRules(true), header, nil); accepted {
		t.Error("a BULK message with no one-click field was accepted")
	}
	twice := header[:len(header)-2] + "List-Unsubscribe-Post: x\r\nList-Unsubscribe-Post: y\r\n\r\n"
	if accepted, evaluator := testScanHeader(testHeaderRules(false), twice, nil); !accepted {
		t.Errorf("one-click fields on a message that is not BULK: %v", evaluator.Err())
	}
}

// The header's lines with the DKIM signature first, so that the last line, Feedback-ID's, is a single
// field's, and no final empty line.
func testSingleLast() string {
	header := testHeader()
	dkimStart := strings.Index(header, testDkim)
	return header[dkimStart:len(header)-2] + header[:dkimStart]
}

// The state a record leaves, against values worked out by hand.
func TestHeaderScanLeavesTheStateItShould(t *testing.T) {
	header := testHeader()
	block := header[:len(header)-2] + "Subject-2: more\r\n\r\n"
	rules := testHeaderRules(false)
	cut := len(header) - 2 + 9
	evaluator := NewEvaluator()
	out := ScanHeaderRecord(evaluator, rules, InputOctets(evaluator, []byte(block[:cut])), HeaderStart(len(rules.Literals)), true, false)
	if err := evaluator.Err(); err != nil {
		t.Fatal(err)
	}
	run := 0
	for b, bit := range out.Run {
		if bit.Value() {
			run |= 1 << b
		}
	}
	pos := 0
	for b, bit := range out.Pos {
		if bit.Value() {
			pos |= 1 << b
		}
	}
	if pos != HeaderPosLine || run != 9 || !out.Name.Value() || out.Single.Value() {
		t.Fatalf("pos %d, run %d, name %v, single %v; want 0, 9, true, false", pos, run, out.Name.Value(), out.Single.Value())
	}
	for l, bit := range out.Prefix {
		if bit.Value() {
			t.Errorf("prefix %d set after \"Subject-2\"", l)
		}
	}
	// a record ending at a single field's LF leaves single set, and pos LF
	dkimStart := strings.Index(header, testDkim)
	reordered := testSingleLast()
	evaluator = NewEvaluator()
	out = ScanHeaderRecord(evaluator, rules, InputOctets(evaluator, []byte(reordered)), HeaderStart(len(rules.Literals)), true, false)
	if err := evaluator.Err(); err != nil {
		t.Fatal(err)
	}
	if !out.Single.Value() || !out.Pos[1].Value() || out.Pos[0].Value() {
		t.Fatalf("single %v, pos bits %v %v; want true, LF", out.Single.Value(), out.Pos[0].Value(), out.Pos[1].Value())
	}
	// and a first record without the DKIM signature is refused
	evaluator = NewEvaluator()
	ScanHeaderRecord(evaluator, rules, InputOctets(evaluator, []byte(header[:dkimStart])), HeaderStart(len(rules.Literals)), true, false)
	if evaluator.Err() == nil {
		t.Fatal("a first record without the DKIM signature was accepted")
	}
}

func testScanBody(body string, cuts []int, in int) bool {
	evaluator := NewEvaluator()
	pos := [2]Bit{PublicBit(in&1 == 1), PublicBit(in&2 == 2)}
	start := 0
	for i := 0; i <= len(cuts); i += 1 {
		end := len(body)
		if i < len(cuts) {
			end = cuts[i]
		}
		if 0 < i {
			pos = [2]Bit{InputBit(evaluator, pos[0].Value()), InputBit(evaluator, pos[1].Value())}
		}
		pos = ScanBodyRecord(evaluator, InputOctets(evaluator, []byte(body[start:end])), pos, i == len(cuts))
		start = end
	}
	return evaluator.Err() == nil
}

func TestBodyScan(t *testing.T) {
	cases := []struct {
		body   string
		cuts   []int
		accept bool
	}{
		{"one line\r\n", nil, true},
		{"one line\r\n.. a dot\r\n", nil, true},
		{".x\r\n", nil, true},
		{"a\r\n.\r\n", nil, false},
		{"a\r\n.", nil, false},
		{"a\r\n.\r\nb\r\n", []int{4}, false},
		{"a\r\n.\r\nb\r\n", []int{3}, false},
		{"a\r\n.\r\nb\r\n", []int{5}, false},
		{"a\r\n.x\r\n", []int{4}, true},
		{"a\nb\r\n", nil, false},
		{"a\rb\r\n", nil, false},
		{"a\r\nb\r\n", []int{2}, true},
		{"a\r\nb\r\n", []int{1}, true},
		{"no end", nil, false},
		{"end in CR\r", nil, false},
	}
	for _, c := range cases {
		if got := testScanBody(c.body, c.cuts, HeaderPosLf); got != c.accept {
			t.Errorf("%q cut at %v: accepted %v, want %v", c.body, c.cuts, got, c.accept)
		}
	}
}

func testCheckReplies(rules *ReplyRules, records []string) (bool, *Evaluator) {
	evaluator := NewEvaluator()
	octets := make([][]Octet, len(records))
	for i, record := range records {
		octets[i] = InputOctets(evaluator, []byte(record))
	}
	CheckReplies(evaluator, rules, octets)
	return evaluator.Err() == nil, evaluator
}

func TestRepliesAsZ8ReadsThem(t *testing.T) {
	ehlo := "250-mx.example\r\n250-PIPELINING\r\n250-CHUNKING\r\n250 SMTPUTF8\r\n"
	cases := []struct {
		name    string
		rules   ReplyRules
		records []string
		accept  bool
	}{
		{"one reply", ReplyRules{ReplyCount: 1}, []string{"250 Ok\r\n"}, true},
		{"three digits alone", ReplyRules{ReplyCount: 1}, []string{"250\r\n"}, true},
		{"split across records", ReplyRules{ReplyCount: 2}, []string{"250 O", "k\r\n25", "0 Ok\r\n"}, true},
		{"one short", ReplyRules{ReplyCount: 2}, []string{"250 Ok\r\n"}, false},
		{"one more", ReplyRules{ReplyCount: 1}, []string{"250 Ok\r\n250 Ok\r\n"}, false},
		{"a partial line", ReplyRules{ReplyCount: 1}, []string{"250 Ok\r\n250"}, false},
		{"open at the end", ReplyRules{ReplyCount: 1}, []string{"250 Ok\r\n250-more\r\n"}, false},
		{"a 4xx", ReplyRules{ReplyCount: 1}, []string{"451 later\r\n"}, false},
		{"a 5xx final after 2xx lines", ReplyRules{ReplyCount: 1}, []string{"250-a\r\n550 no\r\n"}, false},
		{"a 2xx final after 5xx lines", ReplyRules{ReplyCount: 1}, []string{"550-a\r\n250 ok\r\n"}, true},
		{"a bad separator", ReplyRules{ReplyCount: 1}, []string{"250+Ok\r\n"}, false},
		{"two digits", ReplyRules{ReplyCount: 1}, []string{"25\r\n"}, false},
		{"a bare LF", ReplyRules{ReplyCount: 1}, []string{"250 Ok\n"}, false},
		{"a bare CR", ReplyRules{ReplyCount: 1}, []string{"250 O\rk\r\n"}, false},
		{"EHLO all 250", ReplyRules{ReplyCount: 1, Every250: true}, []string{ehlo}, true},
		{"EHLO a 251 line", ReplyRules{ReplyCount: 1, Every250: true}, []string{strings.Replace(ehlo, "250-PIPE", "251-PIPE", 1)}, false},
		{"354 last", ReplyRules{ReplyCount: 3, Last354: true}, []string{"250 a\r\n250 b\r\n354 go\r\n"}, true},
		{"354 not last", ReplyRules{ReplyCount: 3, Last354: true}, []string{"250 a\r\n354 go\r\n250 b\r\n"}, false},
		{"250 where 354 is due", ReplyRules{ReplyCount: 2, Last354: true}, []string{"250 a\r\n250 b\r\n"}, false},
		{"355 where 354 is due", ReplyRules{ReplyCount: 1, Last354: true}, []string{"355 go\r\n"}, false},
		{"CHUNKING offered", ReplyRules{ReplyCount: 1, Every250: true, RequireChunking: true}, []string{ehlo}, true},
		{"CHUNKING in another case", ReplyRules{ReplyCount: 1, Every250: true, RequireChunking: true}, []string{strings.Replace(ehlo, "CHUNKING", "ChunKing", 1)}, true},
		{"no CHUNKING", ReplyRules{ReplyCount: 1, Every250: true, RequireChunking: true}, []string{strings.Replace(ehlo, "CHUNKING", "CHUNKINX", 1)}, false},
		{"CHUNKING across records", ReplyRules{ReplyCount: 1, Every250: true, RequireChunking: true}, []string{ehlo[:40], ehlo[40:]}, false},
		{"CHUNKING as the first line", ReplyRules{ReplyCount: 1, Every250: true, RequireChunking: true}, []string{"250-CHUNKING\r\n250 x\r\n"}, false},
		{"no reply", ReplyRules{ReplyCount: 0}, nil, true},
		{"none where one is due", ReplyRules{ReplyCount: 0}, []string{"250 Ok\r\n"}, false},
		{"nine", ReplyRules{ReplyCount: 9}, []string{strings.Repeat("250 Ok\r\n", 9)}, true},
		{"seventeen for nine", ReplyRules{ReplyCount: 9}, []string{strings.Repeat("250 Ok\r\n", 17)}, false},
		{"a 1.3 ticket skipped", ReplyRules{Tls13: true, ReplyCount: 1}, []string{"\x04ticket\x16", "250 Ok\r\n\x17"}, true},
		{"a 1.3 ticket inside a reply", ReplyRules{Tls13: true, ReplyCount: 1}, []string{"250 O\x17", "\x04\x00\x16", "k\r\n\x17"}, true},
		{"a 1.3 handshake record not a ticket", ReplyRules{Tls13: true, ReplyCount: 1}, []string{"\x05x\x16", "250 Ok\r\n\x17"}, false},
		{"a 1.3 alert", ReplyRules{Tls13: true, ReplyCount: 1}, []string{"\x01\x00\x15", "250 Ok\r\n\x17"}, false},
		{"a 1.3 record padded", ReplyRules{Tls13: true, ReplyCount: 1}, []string{"250 Ok\r\n\x17\x00"}, false},
	}
	for _, c := range cases {
		rules := c.rules
		accepted, evaluator := testCheckReplies(&rules, c.records)
		if accepted != c.accept {
			t.Errorf("%s: accepted %v, want %v (%v)", c.name, accepted, c.accept, evaluator.Err())
		}
	}
}

// Lies in the header scan are refused, the carried state's included.
func TestHeaderScanRefusesLies(t *testing.T) {
	header := testHeader()
	block := strings.TrimSuffix(header, "\r\n") + "X-Padding: filler\r\n\r\n"
	cut := len(header) - 2 + 5
	rules := testHeaderRules(false)
	// the octets are bound to public values after the scan, as a record's are to its ciphertext and key
	testLiesRefused(t, func(builder Builder) {
		firstContent := InputOctets(builder, []byte(block[:cut]))
		laterContent := InputOctets(builder, []byte(block[cut:]))
		first := ScanHeaderRecord(builder, rules, firstContent, HeaderStart(len(rules.Literals)), true, false)
		// the carry as public values the next record must start from, as the commitment fixes it
		bits := first.Bits()
		carried := make([]Bit, len(bits))
		for j := range bits {
			carried[j] = InputBit(builder, bits[j].Value())
			AssertBitsEqual(builder, carried[j], bits[j])
		}
		ScanHeaderRecord(builder, rules, laterContent, HeaderStateFromBits(carried, len(rules.Literals)), false, true)
		AssertOctetsEqual(builder, firstContent, []byte(block[:cut]))
		AssertOctetsEqual(builder, laterContent, []byte(block[cut:]))
	}, 300)
}
