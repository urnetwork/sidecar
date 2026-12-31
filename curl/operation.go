package curl

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What kind of request the options ask for.
type requestKind int

const (
	requestNone requestKind = iota
	requestGet
	requestHead
	requestForm
	requestPost
	requestPut
)

var requestKindTexts = map[requestKind]string{
	requestGet:  "GET (-G, --get)",
	requestHead: "HEAD (-I, --head)",
	requestForm: "multipart formpost (-F, --form)",
	requestPost: "POST (-d, --data)",
	requestPut:  "PUT (-T, --upload-file)",
}

type timeCondition int

const (
	timeAlways timeCondition = iota
	timeModified
	timeUnmodified
	timeLast
)

type clobberKind int

const (
	clobberUsual clobberKind = iota
	clobberAlways
	clobberNever
)

// One address with where its answer goes and what is uploaded to it. Each of -o, -O and -T fills the first that has none.
type target struct {
	number    int
	address   string
	hasUrl    bool
	output    string
	hasOutput bool
	// Under its own name.
	isRemote  bool
	upload    string
	hasUpload bool
	// Its braces and brackets are its own.
	isPlain bool
}

// The options of the addresses up to a --next.
type operation struct {
	targets  []*target
	urlCount int

	headers   []string
	userAgent *string
	referer   string
	// Each redirect names the address before it.
	refersSelf bool
	// name:password as it was given.
	user      string
	hasUser   bool
	bearer    string
	hasBearer bool

	cookies       []string
	cookieFiles   []string
	cookieJar     string
	dropsSessions bool

	kind          requestKind
	method        string
	requestTarget string
	data          []byte
	hasData       bool
	isJson        bool
	usesGet       bool
	query         string
	hasQuery      bool
	form          *formPart
	formPlace     *formPart
	escapesForm   bool

	isHttp10       bool
	tlsVersion     uint16
	tlsMostVersion uint16
	isInsecure     bool

	range_        string
	resumesAt     int64
	resumes       bool
	resumesByFile bool
	condition     timeCondition
	conditionTime time.Time

	follows           bool
	trusts            bool
	redirectCount     int
	keepsPost         map[int]bool
	keepsDots         bool
	refusesUser       bool
	protocols         []string
	redirectProtocols []string
	usualProtocol     string

	timeout        time.Duration
	connectTimeout time.Duration
	sizeLimit      int64

	retries        int
	retryWait      time.Duration
	retryTime      time.Duration
	retriesAll     bool
	retriesRefused bool
	fails          bool
	failsWithBody  bool
	decodes        bool
	isRaw          bool
	ignoresLength  bool
	showsHeaders   bool
	isHead         bool
	headerFile     string
	usesHeaderName bool
	allRemote      bool
	outputDir      string
	createsDirs    bool
	setsTime       bool
	clobbers       clobberKind
	skipsExisting  bool
	removesPartial bool
	globs          bool
	etagSave       string
	etagCompare    string
	writeOut       string
	hasWriteOut    bool
}

func newOperation(settings *Settings) *operation {
	return &operation{
		globs: true, redirectCount: settings.RedirectCount, keepsPost: map[int]bool{},
		protocols: []string{"http", "https"}, redirectProtocols: []string{"http", "https"},
	}
}

// The first target that fits, or a new one.
func (self *operation) place(isFull func(*target) bool) *target {
	for _, target := range self.targets {
		if !isFull(target) {
			return target
		}
	}
	made := &target{number: len(self.targets), isRemote: self.allRemote}
	self.targets = append(self.targets, made)
	return made
}

func (self *operation) hasUrl() bool { return len(self.targets) != 0 && self.targets[0].hasUrl }

// Takes one kind of request, false where the options ask for two.
func (self *run) choose(operation *operation, kind requestKind) bool {
	if operation.kind == requestNone || operation.kind == kind {
		operation.kind = kind
		return true
	}
	self.warn("You can only select one HTTP request method! You asked for both %s and %s.", requestKindTexts[kind], requestKindTexts[operation.kind])
	return false
}

// An option that can't be taken: the words after its name.
type usageError struct {
	text   string
	status Status
	// The option isn't here, which text says whole.
	isRefusal bool
}

func (self *usageError) Error() string { return self.text }

var (
	errUnknownOption = &usageError{text: "is unknown", status: StatusUsage}
	errNeedsValue    = &usageError{text: "requires parameter", status: StatusUsage}
	errBadUse        = &usageError{text: "is badly used here", status: StatusUsage}
	errBadNumber     = &usageError{text: "expected a proper numerical parameter", status: StatusUsage}
	errNegative      = &usageError{text: "expected a positive numerical parameter", status: StatusUsage}
	errTooLarge      = &usageError{text: "too large number", status: StatusUsage}
	errNoReverse     = &usageError{text: "the given option cannot be reversed with a --no- prefix", status: StatusUsage}
	errResumeName    = &usageError{text: "--continue-at and --remote-header-name cannot be combined", status: StatusUsage}
	errExtraValue    = &usageError{text: "had unsupported trailing garbage", status: StatusUsage}
	errBlank         = &usageError{text: "blank argument where content is expected", status: StatusUsage}
	errReading       = &usageError{text: "error encountered when reading a file", status: StatusRead}
	// Curl sends such a value as it is, by which a text that a script found could add headers or a request of its own.
	errLineBreak = &usageError{text: "a line break can't stand in a header. Give each header its own -H", status: StatusUsage, isRefusal: true}
	errProtocol  = &usageError{text: "a specified protocol is unsupported by libcurl", status: StatusUnsupportedProtocol}
)

// Takes an option that has no value.
func (self *run) applySwitch(operation *operation, made *option, on bool) error {
	switch made.name {
	case "http1.0":
		operation.isHttp10 = true
	case "tlsv1.2":
		operation.tlsVersion = tls.VersionTLS12
	case "tlsv1.3":
		operation.tlsVersion = tls.VersionTLS13
	case "basic":
	case "clobber":
		if operation.resumes && !on {
			return self.misuse("--continue-at is mutually exclusive with --no-clobber")
		}
		operation.clobbers = clobberNever
		if on {
			operation.clobbers = clobberAlways
		}
	case "compressed":
		operation.decodes = on
	case "create-dirs":
		operation.createsDirs = on
	case "disallow-username-in-url":
		operation.refusesUser = on
	case "fail":
		operation.fails = on
	case "fail-with-body":
		operation.failsWithBody = on
	case "fail-early":
		self.failsEarly = on
	case "form-escape":
		operation.escapesForm = on
	case "get":
		operation.usesGet = on
	case "globoff":
		operation.globs = !on
	case "head":
		operation.isHead, operation.showsHeaders = on, on
		kind := requestGet
		if on {
			kind = requestHead
		}
		if !self.choose(operation, kind) {
			return errBadUse
		}
	case "ignore-content-length":
		operation.ignoresLength = on
	case "insecure":
		operation.isInsecure = on
	case "include", "show-headers":
		operation.showsHeaders = on
	case "junk-session-cookies":
		operation.dropsSessions = on
	case "location":
		operation.follows = on
	case "location-trusted":
		operation.follows, operation.trusts = on, on
	case "manual":
		if on {
			return errShown(manualText())
		}
	case "version":
		if on {
			return errShown(versionText())
		}
	case "parallel":
		self.isParallel = on
	case "path-as-is":
		operation.keepsDots = on
	case "post301", "post302", "post303":
		code, _ := strconv.Atoi(made.name[len("post"):])
		operation.keepsPost[code] = on
	case "raw":
		operation.isRaw = on
	case "remote-header-name":
		operation.usesHeaderName = on
	case "remote-name":
		if !on && !operation.allRemote {
			break
		}
		target := operation.place(func(target *target) bool { return target.hasOutput })
		target.output, target.isRemote, target.hasOutput = "", on, true
	case "remote-name-all":
		operation.allRemote = on
	case "remote-time":
		operation.setsTime = on
	case "remove-on-error":
		if operation.resumes && on {
			return self.misuse("--continue-at is mutually exclusive with --remove-on-error")
		}
		operation.removesPartial = on
	case "retry-all-errors":
		operation.retriesAll = on
	case "retry-connrefused":
		operation.retriesRefused = on
	case "show-error":
		self.showsErrors = on
	case "silent":
		self.isSilent = on
	case "skip-existing":
		operation.skipsExisting = on
	case "verbose":
		self.isVerbose = on
	}
	if operation.fails && operation.failsWithBody {
		return self.misuse("You must select either --fail or --fail-with-body, not both.")
	}
	return nil
}

func (self *run) misuse(text string) error {
	self.fail("%s", text)
	return errBadUse
}

// Takes an option with its value.
func (self *run) applyValue(ctx context.Context, operation *operation, made *option, value string) error {
	switch made.name {
	case "user-agent", "write-out", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json", "form", "form-string", "url-query", "referer", "user", "cookie", "header", "upload-file",
		"connect-timeout", "max-time", "continue-at", "max-filesize", "max-redirs", "parallel-max", "rate", "retry", "retry-delay", "retry-max-time", "tls-max", "time-cond", "stderr", "config", "proto", "proto-redir":
	default:
		if value == "" {
			return errBlank
		}
	}
	switch made.name {
	case "user-agent", "referer", "cookie", "header", "oauth2-bearer", "request", "request-target":
		if strings.ContainsAny(value, "\r\n\x00") {
			return errLineBreak
		}
	}
	err := error(nil)
	switch made.name {
	case "config":
		return self.readConfig(ctx, value)
	case "connect-timeout":
		operation.connectTimeout, err = parseSeconds(value)
	case "max-time":
		operation.timeout, err = parseSeconds(value)
	case "continue-at":
		return self.parseResume(operation, value)
	case "cookie":
		if strings.Contains(value, "=") {
			operation.cookies = append(operation.cookies, value)
		} else {
			operation.cookieFiles = append(operation.cookieFiles, value)
		}
	case "cookie-jar":
		operation.cookieJar = value
	case "data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json":
		return self.addData(ctx, operation, made.name, value)
	case "url-query":
		return self.addQuery(ctx, operation, value)
	case "form", "form-string":
		if err := self.addForm(ctx, operation, value, made.name == "form-string"); err != nil {
			return err
		}
		if !self.choose(operation, requestForm) {
			return errBadUse
		}
	case "header":
		return self.addHeader(ctx, operation, value)
	case "dump-header":
		operation.headerFile = value
	case "etag-save", "etag-compare":
		if 1 < operation.urlCount {
			return self.misuse("The etag options only work on a single URL")
		}
		if made.name == "etag-save" {
			operation.etagSave = value
		} else {
			operation.etagCompare = value
		}
	case "max-filesize":
		operation.sizeLimit, err = self.parseSize(value, made.name)
	case "max-redirs":
		if operation.redirectCount, err = parseNumber(value); err == nil && operation.redirectCount < -1 {
			err = errBadNumber
		}
	case "oauth2-bearer":
		operation.bearer, operation.hasBearer = value, true
	case "output":
		target := operation.place(func(target *target) bool { return target.hasOutput })
		target.output, target.isRemote, target.hasOutput = value, false, true
	case "output-dir":
		operation.outputDir = value
	case "parallel-max":
		count, err := parseCount(value)
		if err != nil {
			return err
		}
		self.parallelCount = count
	case "proto":
		operation.protocols = self.parseProtocols(operation.protocols, value)
	case "proto-redir":
		operation.redirectProtocols = self.parseProtocols(operation.redirectProtocols, value)
	case "proto-default":
		if value = strings.ToLower(value); !slices.Contains(knownProtocols, value) {
			return errProtocol
		}
		operation.usualProtocol = value
	case "range":
		return self.parseRange(operation, value)
	case "rate":
		return self.parseRate(value)
	case "referer":
		text, isAuto := strings.CutSuffix(value, ";auto")
		operation.referer, operation.refersSelf = text, isAuto
	case "request":
		operation.method = value
	case "request-target":
		operation.requestTarget = value
	case "retry":
		operation.retries, err = parseCount(value)
	case "retry-delay":
		return parseWait(value, &operation.retryWait)
	case "retry-max-time":
		return parseWait(value, &operation.retryTime)
	case "stderr":
		return self.redirectErrors(ctx, value)
	case "time-cond":
		self.parseCondition(ctx, operation, value)
	case "tls-max":
		versions := map[string]uint16{"default": 0, "1.0": tls.VersionTLS10, "1.1": tls.VersionTLS11, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}
		version, ok := versions[value]
		if !ok {
			return errBadUse
		}
		operation.tlsMostVersion = version
	case "upload-file":
		target := operation.place(func(target *target) bool { return target.hasUpload })
		target.upload, target.hasUpload = value, true
	case "url":
		return self.addUrl(ctx, operation, value)
	case "user":
		operation.user, operation.hasUser = value, true
	case "user-agent":
		operation.userAgent = &value
	case "write-out":
		return self.setWriteOut(ctx, operation, value)
	}
	return err
}

func (self *run) addUrl(ctx context.Context, operation *operation, value string) error {
	add := func(text string, isRemote bool) error {
		if text == "" {
			return errBlank
		}
		target := operation.place(func(target *target) bool { return target.hasUrl })
		target.address, target.hasUrl = text, true
		if isRemote {
			target.isRemote, target.isPlain = true, true
		}
		if operation.urlCount++; 1 < operation.urlCount && (operation.etagSave != "" || operation.etagCompare != "") {
			return self.misuse("The etag options only work on a single URL")
		}
		return nil
	}
	name, isFile := strings.CutPrefix(value, "@")
	if !isFile {
		return add(value, false)
	}
	lines, err := self.readLines(ctx, name)
	if err != nil {
		return errReading
	}
	for _, line := range lines {
		if add(line, true) != nil {
			return errReading
		}
	}
	return nil
}

func (self *run) addHeader(ctx context.Context, operation *operation, value string) error {
	name, isFile := strings.CutPrefix(value, "@")
	if !isFile {
		operation.headers = append(operation.headers, value)
		return nil
	}
	lines, err := self.readLines(ctx, name)
	if err != nil {
		self.fail("Failed to open %s%s", name, addedReason(err))
		return errReading
	}
	for _, line := range lines {
		if line = strings.TrimRight(line, "\r"); strings.ContainsAny(line, "\r\x00") {
			return errLineBreak
		}
		operation.headers = append(operation.headers, line)
	}
	return nil
}

func (self *run) setWriteOut(ctx context.Context, operation *operation, value string) error {
	name, isFile := strings.CutPrefix(value, "@")
	if !isFile {
		operation.writeOut, operation.hasWriteOut = value, true
		return nil
	}
	data, err := self.readFile(ctx, name)
	if err != nil {
		self.fail("Failed to open %s%s", name, addedReason(err))
		return errReading
	}
	text := string(withoutLineEnds(data))
	if text == "" {
		if name == "-" {
			name = "<stdin>"
		}
		self.warn("Failed to read %s", name)
	}
	operation.writeOut, operation.hasWriteOut = text, text != ""
	return nil
}

// Sends what is said to a file, or with - to the standard output.
func (self *run) redirectErrors(ctx context.Context, name string) error {
	if name == "-" {
		self.stderr = self.args.Stdout
		return nil
	}
	file, err := self.args.Files.Open(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		self.warn("Failed to open %s%s", name, addedReason(err))
		return nil
	}
	if self.errorFile != nil {
		self.errorFile.Close()
	}
	self.errorFile, self.stderr = file, &sharedWriter{writer: file}
	return nil
}

func (self *run) parseResume(operation *operation, value string) error {
	switch {
	case operation.range_ != "":
		return self.misuse("--continue-at is mutually exclusive with --range")
	case operation.removesPartial:
		return self.misuse("--continue-at is mutually exclusive with --remove-on-error")
	case operation.clobbers == clobberNever:
		return self.misuse("--continue-at is mutually exclusive with --no-clobber")
	}
	operation.resumes, operation.resumesByFile, operation.resumesAt = true, value == "-", 0
	if value == "-" {
		return nil
	}
	offset, err := strconv.ParseInt(value, 10, 64)
	if err != nil || offset < 0 || value[0] == '+' {
		return errBadNumber
	}
	operation.resumesAt = offset
	return nil
}

func (self *run) parseRange(operation *operation, value string) error {
	if operation.resumes {
		return self.misuse("--continue-at is mutually exclusive with --range")
	}
	if strings.Trim(value, "0123456789") == "" {
		self.warn("A specified range MUST include at least one dash (-). Appending one for you")
		value += "-"
	} else if strings.Trim(value, "0123456789-,") != "" {
		self.warn("Invalid character is found in given range. A specified range MUST have only digits in 'start'-'stop'. The server's response to this request is uncertain.")
	}
	operation.range_ = value
	return nil
}

func (self *run) parseCondition(ctx context.Context, operation *operation, value string) {
	operation.condition = timeModified
	if value != "" {
		switch value[0] {
		case '+':
			value = value[1:]
		case '-':
			operation.condition, value = timeUnmodified, value[1:]
		case '=':
			operation.condition, value = timeLast, value[1:]
		}
	}
	if at, ok := parseDate(value); ok {
		operation.conditionTime = at
		return
	}
	info, err := self.args.Files.Stat(ctx, value)
	if value == "" || err != nil {
		operation.condition = timeAlways
		if err != nil {
			self.warn("Failed to get filetime: %s", reasonText(err))
		}
		self.warn("Illegal date format for -z, --time-cond (and not a filename). Disabling time condition. See curl_getdate(3) for valid date syntax.")
		return
	}
	operation.conditionTime = info.ModTime()
}

// Protocols by curl's names. One that is taken nowhere here can still be named with --proto.
var knownProtocols = strings.Fields("dict file ftp ftps gopher gophers http https imap imaps ipfs ipns ldap ldaps mqtt pop3 pop3s rtmp rtmpe rtmps rtmpt rtmpte rtmpts rtsp scp sftp smb smbs smtp smtps telnet tftp ws wss")

// --proto's words: =, + and - before a protocol, or all.
func (self *run) parseProtocols(protocols []string, value string) []string {
	protocols = slices.Clone(protocols)
	for word := range strings.SplitSeq(value, ",") {
		if word == "" {
			continue
		}
		action := byte('+')
		if strings.IndexByte("=+-", word[0]) != -1 {
			action, word = word[0], word[1:]
		}
		named := []string{strings.ToLower(word)}
		if named[0] == "all" {
			named = []string{"http", "https"}
		} else if !slices.Contains(knownProtocols, named[0]) {
			if action == '=' {
				protocols = nil
			}
			self.warn("unrecognized protocol '%s'", word)
			continue
		}
		if action != '+' {
			protocols = slices.DeleteFunc(protocols, func(name string) bool { return action == '=' || slices.Contains(named, name) })
		}
		if action != '-' {
			protocols = append(protocols, named...)
		}
	}
	return protocols
}

// --rate: so many transfers in a time, an hour where none is said.
func (self *run) parseRate(value string) error {
	number, unit, hasUnit := strings.Cut(value, "/")
	count, err := parseCount(number)
	if err != nil {
		return err
	}
	if count < 1 {
		return errBadUse
	}
	period := time.Hour
	if hasUnit {
		digits := len(unit) - len(strings.TrimLeft(unit, "0123456789"))
		units := 1
		if 0 < digits {
			if units, err = parseCount(unit[:digits]); err != nil {
				return errTooLarge
			}
		}
		lengths := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}
		length, ok := lengths[unit[digits:min(len(unit), digits+1)]]
		if !ok {
			return self.misuse("unsupported --rate unit")
		}
		if int(1000*time.Hour/length) < units {
			self.fail("too large --rate unit")
			return errTooLarge
		}
		period = time.Duration(units) * length
	}
	if period.Milliseconds() < int64(count) {
		return errTooLarge
	}
	self.interval = (period / time.Duration(count)).Truncate(time.Millisecond)
	return nil
}

func parseNumber(value string) (int, error) {
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || strings.HasPrefix(value, "+") {
		return 0, errBadNumber
	}
	return int(number), nil
}

// A number from 0 on.
func parseCount(value string) (int, error) {
	number, err := parseNumber(value)
	if err == nil && number < 0 {
		return 0, errNegative
	}
	return number, err
}

func parseWait(value string, wait *time.Duration) error {
	count, err := parseCount(value)
	if err != nil {
		return err
	}
	if int(1<<62/time.Second) < count {
		return errTooLarge
	}
	*wait = time.Duration(count) * time.Second
	return nil
}

// Seconds, with a point and a part of one where they have it. What follows the number says nothing, as in curl: 5s is 5.
func parseSeconds(value string) (time.Duration, error) {
	digits := func(text string) string { return text[:len(text)-len(strings.TrimLeft(text, "0123456789"))] }
	whole := digits(value)
	seconds, err := strconv.ParseUint(whole, 10, 63)
	if err != nil || uint64(1<<62/time.Second) < seconds {
		return 0, errBadNumber
	}
	wait := time.Duration(seconds) * time.Second
	if rest, hasPart := strings.CutPrefix(value[len(whole):], "."); hasPart {
		part := digits(rest)
		if part == "" {
			return 0, errTooLarge
		}
		milliseconds, _ := strconv.Atoi((part + "000")[:3])
		wait += time.Duration(milliseconds) * time.Millisecond
	}
	return wait, nil
}

// A size in bytes, or with K, M or G.
func (self *run) parseSize(value string, name string) (int64, error) {
	digits := len(value) - len(strings.TrimLeft(value, "0123456789"))
	number, err := strconv.ParseInt(value[:digits], 10, 64)
	if err != nil {
		self.warn("invalid number specified for %s", name)
		return 0, errBadUse
	}
	units := map[string]int64{"": 1, "b": 1, "k": 1024, "m": 1024 * 1024, "g": 1024 * 1024 * 1024}
	unit, ok := units[strings.ToLower(value[digits:])]
	if !ok {
		self.warn("unsupported %s unit. Use G, M, K or B", name)
		return 0, errBadUse
	}
	if (1<<63-1)/unit < number {
		return 0, errTooLarge
	}
	return number * unit, nil
}

// Asked for with an option: a text is shown, and nothing else is done.
type shown struct{ text string }

func (self *shown) Error() string { return self.text }

func errShown(text string) error { return &shown{text: text} }

// The whole of a file that an option names, or with - of the standard input.
func (self *run) readFile(ctx context.Context, name string) ([]byte, error) {
	reader := io.Reader(self.args.Stdin)
	if name != "-" {
		file, err := self.args.Files.Open(ctx, name, os.O_RDONLY)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		reader = file
	}
	limit := self.args.Settings.DataByteCount
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err == nil && limit < int64(len(data)) {
		return nil, fmt.Errorf("it is larger than the %s that curl holds here", shownSize(limit))
	}
	return data, err
}

// A file's lines, but for the empty ones and those that begin with #.
func (self *run) readLines(ctx context.Context, name string) ([]string, error) {
	data, err := self.readFile(ctx, name)
	if err != nil {
		return nil, err
	}
	lines := []string{}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSuffix(line, "\n")
		bare := strings.TrimLeft(line, " \t")
		if bare == "" || bare == "\r" || bare[0] == '#' {
			continue
		}
		if self.args.Settings.LineByteCount < len(line) {
			return nil, fmt.Errorf("a line is too long")
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func shownSize(count int64) string {
	switch {
	case 1024*1024 <= count:
		return strconv.FormatInt(count/(1024*1024), 10) + " MB"
	case 1024 <= count:
		return strconv.FormatInt(count/1024, 10) + " KB"
	}
	return strconv.FormatInt(count, 10) + " bytes"
}
