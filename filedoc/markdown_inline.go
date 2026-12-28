package filedoc

// markdown_inline.go -- the text of one Markdown row: what is shown, the marks on it, and which bytes of the file each
// shown letter comes from. It follows CommonMark with GitHub's struck text and bare addresses.

import (
	"html"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Shown bytes and the bytes they come from. isExact says that they are the same bytes.
type markdownPiece struct {
	shownStart, shownEnd   int
	sourceStart, sourceEnd int
	isExact                bool
}

type markdownInline struct {
	styled
	pieces []markdownPiece
	// how much is shown before each byte of the source, one more than it has
	shownAt []int
	// the source of each picture, by its address, and the words that stand for it
	pictures map[string]string
	words    map[string]string
}

type markdownDelimiter struct {
	at       int
	count    int
	whole    int
	letter   byte
	canOpen  bool
	canClose bool
	isActive bool
}

type markdownBracket struct {
	at        int
	isPicture bool
	isActive  bool
	// the delimiters that stood before it
	delimiterCount int
}

type markdownInlineParser struct {
	source      string
	definitions map[string]string
	hidden      []bool
	// from a byte: how many bytes are shown as other text
	replacedCount []int
	replacedText  map[int]string
	marks         []Mark
	delimiters    []*markdownDelimiter
	brackets      []*markdownBracket
	pictures      map[string]string
	words         map[string]string
	// how many ` in a row are nowhere further on, so that they aren't looked for again and again
	missing map[int]bool
}

// The longest tag, address and name of an address, and the longest text that is read as one row. What is longer is shown
// as it is written, since reading it could take for ever.
const (
	markdownTagByteCount  = 2048
	markdownNameByteCount = 999
	markdownRowByteCount  = 32 * 1024
)

var (
	markdownAutolink = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^<([a-zA-Z][a-zA-Z0-9+.-]{1,31}:[^\s<>]*|[a-zA-Z0-9.!#$%&'*+/=?^_{|}~-]+@[a-zA-Z0-9.-]+)>`)
	})
	markdownHtml = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:<!--[\s\S]*?-->|</?[a-zA-Z][a-zA-Z0-9-]*(?:\s+[a-zA-Z_:][a-zA-Z0-9_.:-]*(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>` + "`" + `]+))?)*\s*/?>)`)
	})
	markdownBreak  = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^<[bB][rR]\s*/?>`) })
	markdownEntity = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^&(?:[a-zA-Z][a-zA-Z0-9]{1,31}|#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6});`)
	})
	markdownBareUrl = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(?:https?://|www\.)[^\s<]+`) })
)

func isMarkdownPunctuation(c byte) bool {
	return '!' <= c && c <= '/' || ':' <= c && c <= '@' || '[' <= c && c <= '`' || '{' <= c && c <= '~'
}

// definitions are the addresses that the file names apart, by their name.
func readMarkdownInline(source string, definitions map[string]string) *markdownInline {
	parser := &markdownInlineParser{source: source, definitions: definitions, hidden: make([]bool, len(source)), replacedCount: make([]int, len(source)), replacedText: map[int]string{}, pictures: map[string]string{}, words: map[string]string{}, missing: map[int]bool{}}
	parser.scan()
	parser.emphasis(0)
	return parser.result()
}

func (self *markdownInlineParser) hide(start int, end int) {
	for i := start; i < end; i += 1 {
		self.hidden[i] = true
	}
}

func (self *markdownInlineParser) replace(start int, end int, text string) {
	self.replacedCount[start] = end - start
	self.replacedText[start] = text
}

func (self *markdownInlineParser) scan() {
	source := self.source
	for i := 0; i < len(source); {
		rest := source[i:min(len(source), i+markdownTagByteCount)]
		switch c := source[i]; c {
		case '\\':
			if i+1 < len(source) && source[i+1] == '\n' {
				self.replace(i, i+2, "\n")
				i += 2
			} else if i+1 < len(source) && isMarkdownPunctuation(source[i+1]) {
				self.hidden[i] = true
				i += 2
			} else {
				i += 1
			}
		case '`':
			i = self.code(i)
		case '<':
			if match := markdownAutolink().FindStringSubmatch(rest); match != nil {
				target := match[1]
				if !strings.Contains(target, ":") {
					target = "mailto:" + target
				}
				end := i + len(match[0])
				self.hidden[i], self.hidden[end-1] = true, true
				self.marks = append(self.marks, Mark{Kind: MarkLink, Start: i + 1, End: end - 1, Target: target})
				i = end
			} else if match := markdownBreak().FindString(rest); match != "" {
				self.replace(i, i+len(match), "\n")
				i += len(match)
			} else if match := markdownHtml().FindString(rest); match != "" {
				self.marks = append(self.marks, Mark{Kind: MarkKept, Start: i, End: i + len(match)})
				i += len(match)
			} else {
				i += 1
			}
		case '&':
			match := markdownEntity().FindString(rest)
			if plain := html.UnescapeString(match); match != "" && plain != match && utf8.ValidString(plain) {
				self.replace(i, i+len(match), plain)
				i += len(match)
			} else {
				i += 1
			}
		case '\n':
			spaceStart := i
			for spaceStart > 0 && source[spaceStart-1] == ' ' && !self.hidden[spaceStart-1] {
				spaceStart -= 1
			}
			self.hide(spaceStart, i)
			if i-spaceStart >= 2 {
				self.replace(i, i+1, "\n")
			} else {
				self.replace(i, i+1, " ")
			}
			i += 1
		case '!':
			if i+1 < len(source) && source[i+1] == '[' {
				self.brackets = append(self.brackets, &markdownBracket{at: i, isPicture: true, isActive: true, delimiterCount: len(self.delimiters)})
				i += 2
			} else {
				i += 1
			}
		case '[':
			self.brackets = append(self.brackets, &markdownBracket{at: i, isActive: true, delimiterCount: len(self.delimiters)})
			i += 1
		case ']':
			i = self.link(i)
		case '*', '_', '~':
			end := i
			for end < len(source) && source[end] == c {
				end += 1
			}
			self.delimiter(i, end, c)
			i = end
		case 'h', 'w':
			match := markdownBareUrl().FindString(rest)
			before, _ := utf8.DecodeLastRuneInString(source[:i])
			if match == "" || i > 0 && (unicode.IsLetter(before) || unicode.IsDigit(before)) || len(self.brackets) > 0 {
				i += 1
				continue
			}
			match = trimBareUrl(match)
			target := match
			if c == 'w' {
				target = "http://" + match
			}
			if !strings.Contains(match, ".") && !strings.Contains(match, "localhost") {
				i += 1
				continue
			}
			self.marks = append(self.marks, Mark{Kind: MarkLink, Start: i, End: i + len(match), Target: target})
			i += len(match)
		default:
			i += 1
		}
	}
}

// What ends a sentence isn't of the address, nor a bracket that it doesn't open.
func trimBareUrl(url string) string {
	for url != "" {
		last := url[len(url)-1]
		if strings.IndexByte("?!.,:*_~'\";", last) >= 0 || last == ')' && strings.Count(url, "(") < strings.Count(url, ")") {
			url = url[:len(url)-1]
			continue
		}
		break
	}
	return url
}

func (self *markdownInlineParser) code(start int) int {
	source := self.source
	open := start
	for open < len(source) && source[open] == '`' {
		open += 1
	}
	count := open - start
	if self.missing[count] {
		return open
	}
	for i := open; i < len(source); {
		if source[i] != '`' {
			i += 1
			continue
		}
		end := i
		for end < len(source) && source[end] == '`' {
			end += 1
		}
		if end-i != count {
			i = end
			continue
		}
		contentStart, contentEnd := open, i
		content := source[contentStart:contentEnd]
		if len(content) > 2 && (content[0] == ' ' || content[0] == '\n') && (content[len(content)-1] == ' ' || content[len(content)-1] == '\n') && strings.Trim(content, " \n") != "" {
			contentStart += 1
			contentEnd -= 1
		}
		self.hide(start, contentStart)
		self.hide(contentEnd, end)
		for at := contentStart; at < contentEnd; at += 1 {
			if source[at] == '\n' {
				self.replace(at, at+1, " ")
			}
		}
		self.marks = append(self.marks, Mark{Kind: MarkCode, Start: contentStart, End: contentEnd})
		return end
	}
	self.missing[count] = true
	return open
}

func (self *markdownInlineParser) delimiter(start int, end int, letter byte) {
	if letter == '~' && end-start != 2 {
		return
	}
	before, _ := utf8.DecodeLastRuneInString(self.source[:start])
	after, _ := utf8.DecodeRuneInString(self.source[end:])
	if start == 0 {
		before = ' '
	}
	if end == len(self.source) {
		after = ' '
	}
	mark := func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) }
	leftFlanking := !unicode.IsSpace(after) && (!mark(after) || unicode.IsSpace(before) || mark(before))
	rightFlanking := !unicode.IsSpace(before) && (!mark(before) || unicode.IsSpace(after) || mark(after))
	one := &markdownDelimiter{at: start, count: end - start, whole: end - start, letter: letter, canOpen: leftFlanking, canClose: rightFlanking, isActive: true}
	if letter == '_' {
		one.canOpen = leftFlanking && (!rightFlanking || mark(before))
		one.canClose = rightFlanking && (!leftFlanking || mark(after))
	}
	self.delimiters = append(self.delimiters, one)
}

// Pairs the delimiters from bottom on, as CommonMark's "process emphasis" does.
func (self *markdownInlineParser) emphasis(bottom int) {
	held := self.delimiters[bottom:]
	// from where on an opener is looked for, for each sort of closer
	type sort struct {
		letter  byte
		canOpen bool
		size    int
	}
	bottoms := map[sort]int{}
	for closeAt := 0; closeAt < len(held); closeAt += 1 {
		closer := held[closeAt]
		for closer.isActive && closer.canClose && closer.count > 0 {
			openAt := closeAt - 1
			one := sort{letter: closer.letter, canOpen: closer.canOpen, size: closer.whole % 3}
			lowest := bottoms[one]
			for ; openAt >= lowest; openAt -= 1 {
				opener := held[openAt]
				if !opener.isActive || !opener.canOpen || opener.count == 0 || opener.letter != closer.letter {
					continue
				}
				if (opener.canClose || closer.canOpen) && (opener.whole+closer.whole)%3 == 0 && (opener.whole%3 != 0 || closer.whole%3 != 0) && closer.letter != '~' {
					continue
				}
				break
			}
			if openAt < lowest {
				bottoms[one] = closeAt
				break
			}
			opener := held[openAt]
			kind, use := MarkItalic, 1
			if closer.letter == '~' {
				kind, use = MarkStrike, 2
			} else if opener.count >= 2 && closer.count >= 2 {
				kind, use = MarkBold, 2
			}
			for _, between := range held[openAt+1 : closeAt] {
				between.isActive = false
			}
			end := opener.at + opener.count
			self.marks = append(self.marks, Mark{Kind: kind, Start: end, End: closer.at})
			self.hide(end-use, end)
			self.hide(closer.at, closer.at+use)
			opener.count -= use
			closer.at += use
			closer.count -= use
		}
	}
	self.delimiters = self.delimiters[:bottom]
}

// A closing bracket: a link or a picture where an address follows, and otherwise a letter.
func (self *markdownInlineParser) link(at int) int {
	count := len(self.brackets)
	if count == 0 {
		return at + 1
	}
	open := self.brackets[count-1]
	self.brackets = self.brackets[:count-1]
	if !open.isActive {
		return at + 1
	}
	contentStart := open.at + 1
	if open.isPicture {
		contentStart += 1
	}
	target, end, ok := self.linkTarget(self.source[contentStart:at], at+1)
	if !ok {
		return at + 1
	}
	if open.isPicture {
		self.clear(open.at, end)
		self.replace(open.at, end, Object)
		self.marks = append(self.marks, Mark{Kind: MarkPicture, Start: open.at, End: end, Target: target})
		if self.pictures[target] == "" {
			self.pictures[target], self.words[target] = self.source[open.at:end], self.source[contentStart:at]
		}
		self.delimiters = self.delimiters[:open.delimiterCount]
		return end
	}
	self.emphasis(open.delimiterCount)
	self.hide(open.at, contentStart)
	self.hide(at, end)
	self.marks = append(self.marks, Mark{Kind: MarkLink, Start: contentStart, End: at, Target: target})
	for _, before := range slices.Backward(self.brackets) {
		if before.isPicture {
			continue
		}
		if !before.isActive {
			break
		}
		// a link has no link in it
		before.isActive = false
	}
	return end
}

// Forgets what was read from start up to end.
func (self *markdownInlineParser) clear(start int, end int) {
	for i := start; i < end; i += 1 {
		self.hidden[i], self.replacedCount[i] = false, 0
	}
	kept := self.marks[:0]
	for _, one := range self.marks {
		if one.End <= start || end <= one.Start {
			kept = append(kept, one)
		}
	}
	self.marks = kept
}

// The address after the words of a link, from at on, and where it ends.
func (self *markdownInlineParser) linkTarget(words string, at int) (string, int, bool) {
	source := self.source[:min(len(self.source), at+markdownTagByteCount)]
	if at < len(source) && source[at] == '(' {
		if target, end, ok := markdownTarget(source, at+1); ok {
			return target, end, true
		}
	}
	if at < len(source) && source[at] == '[' {
		if end := strings.IndexByte(source[at:], ']'); end > 0 {
			name := source[at+1 : at+end]
			if name == "" {
				name = words
			}
			if target, ok := self.definitions[markdownName(name)]; ok {
				return target, at + end + 1, true
			}
			return "", 0, false
		}
	}
	target, ok := self.definitions[markdownName(words)]
	return target, at, ok
}

func markdownName(name string) string {
	if len(name) > markdownNameByteCount {
		return ""
	}
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}

// (address "title"), from after its bracket.
func markdownTarget(source string, at int) (string, int, bool) {
	skip := func() {
		for at < len(source) && xmlSpace(source[at]) {
			at += 1
		}
	}
	skip()
	target := ""
	if at < len(source) && source[at] == '<' {
		end := strings.IndexAny(source[at+1:], ">\n")
		if end < 0 || source[at+1+end] != '>' {
			return "", 0, false
		}
		target = source[at+1 : at+1+end]
		at += end + 2
	} else {
		start, depth := at, 0
		for at < len(source) && !xmlSpace(source[at]) {
			if source[at] == '\\' && at+1 < len(source) && isMarkdownPunctuation(source[at+1]) {
				at += 2
				continue
			}
			if source[at] == '(' {
				depth += 1
			} else if source[at] == ')' {
				if depth == 0 {
					break
				}
				depth -= 1
			}
			at += 1
		}
		target = source[start:at]
	}
	skip()
	if at < len(source) && strings.IndexByte(`"'(`, source[at]) >= 0 {
		closing := source[at]
		if closing == '(' {
			closing = ')'
		}
		at += 1
		for at < len(source) && source[at] != closing {
			if source[at] == '\\' {
				at += 1
			}
			at += 1
		}
		if at >= len(source) {
			return "", 0, false
		}
		at += 1
		skip()
	}
	if at >= len(source) || source[at] != ')' {
		return "", 0, false
	}
	return html.UnescapeString(unescapeMarkdown(target)), at + 1, true
}

func unescapeMarkdown(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	plain := strings.Builder{}
	for i := 0; i < len(text); i += 1 {
		if text[i] == '\\' && i+1 < len(text) && isMarkdownPunctuation(text[i+1]) {
			i += 1
		}
		plain.WriteByte(text[i])
	}
	return plain.String()
}

func (self *markdownInlineParser) result() *markdownInline {
	shown := strings.Builder{}
	out := &markdownInline{shownAt: make([]int, len(self.source)+1), pictures: self.pictures, words: self.words}
	add := func(start int, end int, text string, isExact bool) {
		at := shown.Len()
		shown.WriteString(text)
		if last := len(out.pieces) - 1; isExact && last >= 0 && out.pieces[last].isExact && out.pieces[last].sourceEnd == start {
			out.pieces[last].sourceEnd, out.pieces[last].shownEnd = end, shown.Len()
			return
		}
		out.pieces = append(out.pieces, markdownPiece{shownStart: at, shownEnd: shown.Len(), sourceStart: start, sourceEnd: end, isExact: isExact})
	}
	for i := 0; i < len(self.source); {
		out.shownAt[i] = shown.Len()
		switch {
		case self.replacedCount[i] > 0:
			end := i + self.replacedCount[i]
			for inside := i + 1; inside < end; inside += 1 {
				out.shownAt[inside] = shown.Len()
			}
			add(i, end, self.replacedText[i], false)
			i = end
		case self.hidden[i]:
			i += 1
		default:
			add(i, i+1, self.source[i:i+1], true)
			i += 1
		}
	}
	out.shownAt[len(self.source)] = shown.Len()
	out.text = shown.String()
	for _, one := range self.marks {
		one.Start, one.End = out.shownAt[one.Start], out.shownAt[one.End]
		out.marks = append(out.marks, one)
	}
	out.marks = normalMarks(out.marks)
	return out
}

// The same reading for two texts that differ in what nobody sees: a style on the space at its edge, and an address that
// is a link by itself.
func (self styled) loose() styled {
	marks := []Mark{}
	for _, one := range self.marks {
		if one.Kind == MarkLink && (one.Target == self.text[one.Start:one.End] || one.Target == "http://"+self.text[one.Start:one.End]) {
			continue
		}
		if isStyle(one.Kind) && one.Kind != MarkCode {
			inside := self.text[one.Start:one.End]
			one.Start += len(inside) - len(strings.TrimLeft(inside, " \n"))
			one.End -= len(inside) - len(strings.TrimRight(inside, " \n"))
		}
		if one.Start < one.End {
			marks = append(marks, one)
		}
	}
	marks = normalMarks(marks)
	// a style that goes on after a space is one
	joined := []Mark{}
	for _, one := range marks {
		isJoined := false
		if isStyle(one.Kind) && one.Kind != MarkCode {
			for i := range joined {
				if joined[i].Kind == one.Kind && joined[i].End <= one.Start && strings.Trim(self.text[joined[i].End:one.Start], " \n") == "" {
					joined[i].End, isJoined = one.End, true
					break
				}
			}
		}
		if !isJoined {
			joined = append(joined, one)
		}
	}
	return styled{text: self.text, marks: normalMarks(joined)}
}

func (self styled) looseEqual(other styled) bool {
	return self.loose().equal(other.loose())
}

// text so that it reads as itself: the letters that could mean something get a backslash.
func escapeMarkdown(text string, isStart bool) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i += 1 {
		c := text[i]
		if strings.IndexByte("\\`*_[]<>#~|&", c) >= 0 || isStart && i == 0 && strings.IndexByte("+-=", c) >= 0 {
			out.WriteByte('\\')
		} else if isStart && (c == '.' || c == ')') && i > 0 && strings.Trim(text[:i], "0123456789") == "" {
			out.WriteByte('\\')
		} else if c == ':' && (strings.HasSuffix(text[:i], "http") || strings.HasSuffix(text[:i], "https")) {
			out.WriteByte('\\')
		}
		out.WriteByte(c)
	}
	return out.String()
}

// The text and its marks written as Markdown in one line. lineBreak is what a line break inside the row is written as.
func (self styled) markdown(pictures map[string]string, lineBreak string) string {
	loose := self.loose()
	order := map[string]int{MarkLink: 0, MarkBold: 1, MarkItalic: 2, MarkStrike: 3, MarkUnderline: 4, MarkCode: 5}
	links := []Mark{}
	for _, one := range self.marks {
		if one.Kind == MarkLink {
			links = append(links, one)
		}
	}
	marks := []Mark{}
	for _, one := range loose.marks {
		if one.Kind != MarkLink {
			marks = append(marks, one)
		}
	}
	marks = append(marks, links...)
	opening := func(one Mark) string {
		switch one.Kind {
		case MarkBold:
			return "**"
		case MarkItalic:
			return "*"
		case MarkStrike:
			return "~~"
		case MarkUnderline:
			return "<u>"
		case MarkLink:
			return "["
		}
		return ""
	}
	closing := func(one Mark) string {
		if one.Kind == MarkLink {
			return "](" + markdownAddress(one.Target) + ")"
		}
		if one.Kind == MarkUnderline {
			return "</u>"
		}
		return opening(one)
	}
	out := strings.Builder{}
	open := []Mark{}
	covers := func(at int) []Mark {
		held := []Mark{}
		for _, one := range marks {
			if _, isWritten := order[one.Kind]; isWritten && one.Kind != MarkCode && one.Start <= at && at < one.End {
				held = append(held, one)
			}
		}
		// what goes on longest is outside, a link before all
		for i := 1; i < len(held); i += 1 {
			for j := i; j > 0; j -= 1 {
				a, b := held[j-1], held[j]
				if (a.Kind == MarkLink) == (b.Kind == MarkLink) && (a.End > b.End || a.End == b.End && order[a.Kind] <= order[b.Kind]) || a.Kind == MarkLink && b.Kind != MarkLink {
					break
				}
				held[j-1], held[j] = b, a
			}
		}
		return held
	}
	settle := func(want []Mark) {
		same := 0
		for same < len(open) && same < len(want) && open[same] == want[same] {
			same += 1
		}
		for i := len(open) - 1; i >= same; i -= 1 {
			out.WriteString(closing(open[i]))
		}
		for _, one := range want[same:] {
			out.WriteString(opening(one))
		}
		open = append(open[:same], want[same:]...)
	}
	bounds := map[int]bool{len(self.text): true}
	whole := map[int]Mark{}
	for _, one := range marks {
		bounds[one.Start], bounds[one.End] = true, true
		if one.Kind == MarkCode || one.Kind == MarkKept || one.Kind == MarkPicture {
			whole[one.Start] = one
		}
	}
	for at := 0; at < len(self.text); {
		settle(covers(at))
		if one, ok := whole[at]; ok {
			inside := self.text[one.Start:one.End]
			switch one.Kind {
			case MarkCode:
				out.WriteString(markdownCode(inside))
			case MarkKept:
				out.WriteString(inside)
			case MarkPicture:
				out.WriteString(pictures[one.Target])
			}
			at = one.End
			continue
		}
		end := at + 1
		for end < len(self.text) && !bounds[end] {
			end += 1
		}
		text := escapeMarkdown(self.text[at:end], at == 0)
		out.WriteString(strings.ReplaceAll(text, "\n", lineBreak))
		at = end
	}
	settle(nil)
	return out.String()
}

// Code between as many backquotes as it needs.
func markdownCode(text string) string {
	longest, run := 0, 0
	for i := 0; i < len(text); i += 1 {
		if text[i] == '`' {
			run += 1
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	text = strings.ReplaceAll(text, "\n", " ")
	if strings.HasPrefix(text, "`") || strings.HasSuffix(text, "`") || strings.HasPrefix(text, " ") && strings.HasSuffix(text, " ") && strings.TrimSpace(text) != "" {
		text = " " + text + " "
	}
	return fence + text + fence
}

func markdownAddress(target string) string {
	if strings.ContainsAny(target, " ()\\") {
		return "<" + target + ">"
	}
	return target
}
