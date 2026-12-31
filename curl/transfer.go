package curl

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Why a transfer's context is over: --max-time.
var errMaxTime = errors.New("the time of --max-time is up")

// Why a connection's is: --connect-timeout.
var errConnectTime = errors.New("the time of --connect-timeout is up")

// One address with its answer, redirects and tries included.
type transfer struct {
	run       *run
	operation *operation
	target    *target
	// What the address's braces and brackets stand for here.
	matched *matched
	address string
	// The file to send, "" for none, - for the standard input.
	upload    string
	isSkipped bool
	// It doesn't count as one of the call's.
	isDropped bool

	output     *output
	headerFile File
	// Where -C goes on.
	resumesAt int64
	// Beside the call's own: that of --etag-compare.
	headers []string

	retries int
	report  report
}

// Makes a transfer ready as curl does before it connects: its address, its file and those of its headers.
func (self *transfer) prepare(ctx context.Context) error {
	run, operation := self.run, self.operation
	if operation.etagCompare != "" {
		data, err := run.readFile(ctx, operation.etagCompare)
		if err != nil {
			run.warn("Failed to open %s: %s", operation.etagCompare, reasonText(err))
		}
		self.headers = append(self.headers, "If-None-Match: "+cmp.Or(string(withoutLineEnds(data)), `""`))
	}
	if operation.etagSave != "" && operation.etagSave != "-" {
		if operation.createsDirs {
			if err := run.makeFolders(ctx, operation.etagSave); err != nil {
				return err
			}
		}
		file, err := run.args.Files.Open(ctx, operation.etagSave, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
		if err != nil {
			run.warn("Failed creating file for saving etags: \"%s\"%s. Skip this transfer", operation.etagSave, addedReason(err))
			self.isDropped = true
			return nil
		}
		file.Close()
	}
	self.output = &output{run: run, operation: operation, ctx: ctx}
	if err := self.openHeaderFile(ctx); err != nil {
		return err
	}
	if err := self.nameOutput(ctx); err != nil {
		return err
	}
	self.output.awaitsName = operation.usesHeaderName && self.target.isRemote
	if self.upload != "" && self.upload != "-" && self.upload != "." {
		if parsed, err := parseAddress(self.address, addressRules{scheme: operation.usualProtocol, keepsDots: true}); err == nil && !parsed.hasQuery && strings.HasSuffix(parsed.path, "/") {
			parsed.path += encodeAll(self.upload[strings.LastIndexAny(self.upload, "/\\")+1:])
			self.address = parsed.String()
		}
	}
	query, hasQuery := operation.query, operation.hasQuery
	if operation.usesGet && operation.hasData {
		query, hasQuery = string(operation.data), 0 < len(operation.data)
	}
	if hasQuery {
		parsed, err := parseAddress(self.address, addressRules{scheme: operation.usualProtocol, keepsDots: true})
		if err != nil {
			run.fail("(%d) Could not parse the URL, failed to set query", StatusBadAddress)
			return &Failure{Status: StatusBadAddress, isSaid: true}
		}
		if parsed.query != "" && !strings.HasSuffix(parsed.query, "&") {
			query = "&" + query
		}
		parsed.query, parsed.hasQuery = parsed.query+query, true
		self.address = parsed.String()
	}
	return nil
}

func (self *transfer) openHeaderFile(ctx context.Context) error {
	name := self.operation.headerFile
	if name == "" || name == "-" || name == "%" {
		return nil
	}
	if self.operation.createsDirs {
		if err := self.run.makeFolders(ctx, name); err != nil {
			return err
		}
	}
	// the first transfer begins the file, and the others go on with it
	flag := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if !self.run.startedHeaders[name] {
		flag = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	self.run.startedHeaders[name] = true
	file, err := self.run.args.Files.Open(ctx, name, flag)
	if err != nil {
		self.run.fail("Failed to open %s%s", name, addedReason(err))
		return &Failure{Status: StatusWrite}
	}
	self.headerFile = file
	return nil
}

func (self *transfer) nameOutput(ctx context.Context) error {
	run, operation := self.run, self.operation
	name := self.target.output
	if name == "-" || name == "" && !self.target.isRemote {
		self.output.isTerminal = name == "" && run.args.IsTerminal
		self.resumesAt = operation.resumesAt
		return nil
	}
	if name == "" {
		parsed, err := parseAddress(self.address, addressRules{scheme: operation.usualProtocol})
		if err != nil {
			run.fail("Failed to extract a filename from the URL to use for storage")
			return &Failure{Status: StatusBadAddress, isSaid: true}
		}
		if name = parsed.fileName(); name == "" {
			name = "curl_response"
			run.warn("No remote file name, uses \"%s\"", name)
		}
	} else if name = self.matched.fill(name); name == "" {
		run.warn("output glob produces empty string")
		return &Failure{Status: StatusWrite, isSaid: true}
	}
	if operation.outputDir != "" {
		name = operation.outputDir + "/" + name
	}
	if operation.createsDirs {
		if err := run.makeFolders(ctx, name); err != nil {
			return err
		}
	}
	self.output.name = name
	info, err := run.args.Files.Stat(ctx, name)
	if operation.skipsExisting && err == nil {
		run.note("skips transfer, \"%s\" exists locally", name)
		self.isSkipped = true
		return nil
	}
	self.resumesAt = operation.resumesAt
	if operation.resumesByFile && self.upload == "" {
		if self.resumesAt = 0; err == nil {
			self.resumesAt = info.Size()
		}
	}
	if 0 < self.resumesAt {
		file, err := run.args.Files.Open(ctx, name, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
		if err != nil {
			run.fail("cannot open '%s'%s", name, addedReason(err))
			return &Failure{Status: StatusWrite}
		}
		self.output.file, self.output.start = file, self.resumesAt
	}
	return nil
}

// Runs the transfer with its tries, writes what comes of it, and answers its status.
func (self *transfer) perform(ctx context.Context) Status {
	run, operation := self.run, self.operation
	if self.isSkipped {
		return StatusOk
	}
	start := run.args.Clock.Now()
	left := operation.retries
	usualWait := cmp.Or(operation.retryWait, run.args.Settings.RetryWait)
	failure := (*Failure)(nil)
	for {
		failure = self.attempt(ctx)
		if ctx.Err() != nil {
			// the script ended, and nobody waits for a word
			self.output.close()
			self.closeHeaderFile()
			return cmp.Or(asFailure(ctx.Err(), StatusTimeout).Status, StatusTimeout)
		}
		if failure != nil {
			run.sayFailure(failure)
		} else if operation.failsWithBody && 400 <= self.report.code {
			failure = failed(StatusHttpError, "The requested URL returned error: %d", self.report.code)
			run.sayFailure(failure)
		}
		if failure == nil && self.output.name != "" && self.output.file == nil && !self.report.isUnmet {
			// an empty answer makes an empty file
			if err := self.output.open(); err != nil {
				failure = &Failure{Status: StatusWrite, isSaid: true}
			}
		}
		if left == 0 || operation.retryTime != 0 && operation.retryTime <= run.args.Clock.Now().Sub(start) {
			break
		}
		wait, isAgain := self.retryWait(failure, usualWait, run.args.Clock.Now().Sub(start), left)
		if !isAgain {
			break
		}
		left--
		self.retries++
		if operation.retryWait == 0 {
			usualWait = min(2*usualWait, run.args.Settings.RetryMostWait)
		}
		if err := self.output.restart(); err != nil {
			run.fail("Failed to truncate file")
			failure = &Failure{Status: StatusWrite, isSaid: true}
			break
		}
		run.args.Clock.Sleep(ctx, wait)
	}
	self.end(ctx, failure)
	status := StatusOk
	if failure = self.report.failure; failure != nil {
		status = failure.Status
	}
	if operation.hasWriteOut {
		run.writeOut(ctx, operation.writeOut, &self.report)
	}
	if operation.cookieJar != "" {
		run.saveCookies(ctx, operation.cookieJar)
	}
	return status
}

func (self *transfer) closeHeaderFile() {
	if self.headerFile != nil {
		self.headerFile.Close()
		self.headerFile = nil
	}
}

// Closes the transfer's files, and gives what it wrote its time.
func (self *transfer) end(ctx context.Context, failure *Failure) {
	run, operation := self.run, self.operation
	wasOpen := self.output.file != nil
	if err := self.output.close(); err != nil && failure == nil {
		failure = failed(StatusWrite, "Failed writing body: %s", reasonText(err))
		run.sayFailure(failure)
	}
	if failure != nil && operation.removesPartial && wasOpen {
		if err := run.args.Files.Remove(ctx, self.output.name); err != nil {
			run.warn("Failed removing: %s", self.output.name)
		} else {
			run.note("Removed output file: %s", self.output.name)
		}
	}
	if failure == nil && operation.setsTime && self.output.name != "" && !self.report.changed.IsZero() {
		if err := run.args.Files.SetTime(ctx, self.output.name, self.report.changed); err != nil {
			run.warn("Failed to set filetime %d on outfile: %s", self.report.changed.Unix(), reasonText(err))
		}
	}
	self.closeHeaderFile()
	self.report.failure = failure
	self.report.retries = self.retries
	self.report.fileName = self.output.name
	self.report.number = self.target.number
}

// How long to wait before one more try, and whether there is one: after a timeout, a name that isn't found, and an answer that
// says to come again.
func (self *transfer) retryWait(failure *Failure, wait time.Duration, took time.Duration, left int) (time.Duration, bool) {
	operation := self.operation
	reason := ""
	switch {
	case failure != nil && (failure.Status == StatusTimeout || failure.Status == StatusNoHost):
		reason = ": timeout"
	case failure != nil && operation.retriesRefused && failure.IsRefused:
		reason = ": connection refused"
	case failure == nil || failure.Status == StatusHttpError:
		if !slices.Contains([]int{408, 429, 500, 502, 503, 504}, self.report.code) {
			break
		}
		reason = ": HTTP error"
		if self.report.retryAfter != 0 {
			wait = max(wait, self.report.retryAfter)
			if operation.retryTime != 0 && operation.retryTime < took.Truncate(time.Second)+self.report.retryAfter {
				self.run.warn("The Retry-After: time would make this command line exceed the maximum allowed time for retries.")
				return 0, false
			}
		}
	}
	if reason == "" {
		if failure == nil || !operation.retriesAll {
			return 0, false
		}
		reason = "(retrying all errors)"
	}
	seconds, ending := int64(wait/time.Second), "s"
	if seconds == 1 {
		ending = ""
	}
	tries := "ies"
	if left == 1 {
		tries = "y"
	}
	self.run.warn("Problem %s. Will retry in %d second%s. %d retr%s left.", reason, seconds, ending, left, tries)
	return wait, true
}

// What of a request goes on from one address to the next.
type hop struct {
	first *address
	to    *address
	kind  requestKind
	// The address was a site's to name, and which one's.
	isRedirect   bool
	redirectHost string
	count        int
	referer      string
	sent         *body
}

// Sends the request and those that its redirects ask for, and writes the answer.
func (self *transfer) attempt(ctx context.Context) *Failure {
	run, operation := self.run, self.operation
	self.report = report{input: self.address, effective: self.address, start: run.args.Clock.Now(), clock: run.args.Clock}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if 0 < operation.timeout {
		defer run.args.Clock.AfterFunc(operation.timeout, func() { cancel(errMaxTime) })()
	}
	to, err := parseAddress(self.address, addressRules{scheme: operation.usualProtocol, keepsDots: operation.keepsDots})
	if err != nil {
		return failed(StatusBadAddress, "URL rejected: %s", err)
	}
	if to.hasUser && operation.refusesUser {
		return failed(StatusLogin, "URL rejected: Credentials was passed in the URL when prohibited")
	}
	next := &hop{first: to, to: to, kind: cmp.Or(operation.kind, requestGet), referer: operation.referer}
	if self.upload != "" {
		if !run.choose(operation, requestPut) {
			return &Failure{Status: StatusUsage, isSaid: true}
		}
		next.kind = requestPut
	}
	if next.sent, err = self.openSent(ctx, next.kind); err != nil {
		return asFailure(err, StatusRead)
	}
	for {
		location, failure := self.exchange(ctx, next)
		if failure != nil {
			if cause := context.Cause(ctx); cause == errMaxTime {
				return self.timeoutFailure()
			}
			return failure
		}
		if location == nil {
			return nil
		}
		if failure := self.follow(next, location); failure != nil {
			return failure
		}
	}
}

func (self *transfer) timeoutFailure() *Failure {
	took := self.run.args.Clock.Now().Sub(self.report.start).Milliseconds()
	switch {
	case self.report.connected.IsZero():
		return failed(StatusTimeout, "Connection timed out after %d milliseconds", took)
	case 0 <= self.report.bodyLength && self.report.hasLength:
		return failed(StatusTimeout, "Operation timed out after %d milliseconds with %d out of %d bytes received", took, self.report.bodyCount, self.report.bodyLength)
	}
	return failed(StatusTimeout, "Operation timed out after %d milliseconds with %d bytes received", took, self.report.bodyCount)
}

// What the request sends, nil for nothing.
func (self *transfer) openSent(ctx context.Context, kind requestKind) (*body, error) {
	operation := self.operation
	switch kind {
	case requestPost:
		if operation.resumes && (operation.resumesByFile || operation.resumesAt != 0) {
			self.run.fail("cannot mix --continue-at with --data")
			return nil, &Failure{Status: StatusUsage, isSaid: true}
		}
		sent := &body{}
		sent.addText(string(operation.data))
		return sent, nil
	case requestForm:
		if operation.resumes && (operation.resumesByFile || operation.resumesAt != 0) {
			self.run.fail("cannot mix --continue-at with --form")
			return nil, &Failure{Status: StatusUsage, isSaid: true}
		}
		return self.run.formBody(ctx, operation)
	case requestPut:
		if self.upload == "-" || self.upload == "." {
			return &body{isInput: true, byteCount: -1}, nil
		}
		info, err := self.run.args.Files.Stat(ctx, self.upload)
		if err == nil && info.IsDir() {
			err = errors.New("Is a directory")
		}
		if err != nil {
			self.run.print("curl: cannot open '" + self.upload + "'" + addedReason(err) + "\ncurl: try 'curl --help' or 'curl --manual' for more information\n")
			return nil, &Failure{Status: StatusRead}
		}
		sent := &body{}
		sent.addFile(self.upload, info.Size())
		return sent, nil
	}
	return nil, nil
}

// Turns to where an answer sent the call.
func (self *transfer) follow(next *hop, location *address) *Failure {
	operation := self.operation
	if next.count == operation.redirectCount || next.count == self.run.args.Settings.RedirectMostCount {
		return failed(StatusRedirects, "Maximum (%d) redirects followed", next.count)
	}
	if operation.refersSelf {
		next.referer = next.to.plain()
	}
	next.count++
	next.isRedirect, next.redirectHost = true, strings.ToLower(next.to.host)
	next.to = location
	self.report.redirects = next.count
	isPost := next.kind == requestPost || next.kind == requestForm
	switch code := self.report.code; {
	case (code == 301 || code == 302) && isPost && !operation.keepsPost[code], code == 303 && next.kind != requestGet && next.kind != requestHead && !(isPost && operation.keepsPost[code]):
		next.kind, next.sent = requestGet, nil
	case next.sent != nil && next.sent.isInput:
		return failed(StatusRewind, "seek callback returned error 2")
	}
	return nil
}

// Whether credentials go to an address: to the call's own, and to others only with --location-trusted.
func (self *transfer) isTrusted(next *hop) bool {
	return !next.isRedirect || self.operation.trusts ||
		strings.EqualFold(next.first.host, next.to.host) && next.first.portNumber() == next.to.portNumber() && next.first.scheme == next.to.scheme
}

// Sends one request and reads its answer. location is where a redirect leads that is to be followed.
func (self *transfer) exchange(ctx context.Context, next *hop) (location *address, failure *Failure) {
	run, operation := self.run, self.operation
	protocols, ending := operation.protocols, ""
	if next.isRedirect {
		protocols, ending = operation.redirectProtocols, " (in redirect)"
	}
	self.report.beginRequest(run.args.Clock.Now())
	self.report.effective = next.to.String()
	self.report.scheme = next.to.scheme
	if scheme := next.to.scheme; scheme != "http" && scheme != "https" {
		text := fmt.Sprintf("Protocol \"%s\" not supported%s. Only http:// and https:// are here", scheme, ending)
		if scheme == "file" {
			text += ", and cat reads a file"
		}
		return nil, failed(StatusUnsupportedProtocol, "%s", text)
	} else if !slices.Contains(protocols, scheme) {
		return nil, failed(StatusUnsupportedProtocol, "Protocol \"%s\" disabled%s", scheme, ending)
	}
	request, err := self.request(next)
	if err != nil {
		return nil, asFailure(err, StatusSend)
	}
	reader := (*bodyReader)(nil)
	if next.sent != nil && next.sent.byteCount != 0 {
		reader = run.openBody(ctx, next.sent)
		defer reader.Close()
		if skipped := self.uploadStart(next); 0 < skipped {
			if _, err := io.CopyN(io.Discard, reader, skipped); err != nil {
				return nil, failed(StatusRead, "Unable to resume from offset %d", skipped)
			}
			reader.byteCount.Store(0)
		}
		request.Body = reader
	}
	reply, failure := self.connect(ctx, request)
	if failure != nil {
		return nil, failure
	}
	defer func() {
		reply.Stream.Close()
		if reader != nil {
			self.report.sentCount = reader.byteCount.Load()
			self.report.requestCount += self.report.sentCount
		}
	}()
	self.report.takeReply(reply, run.args.Clock.Now())
	self.report.method = request.Method
	self.report.referer = next.referer
	if value, ok := findHeader(operation.headers, "Referer"); ok {
		self.report.referer = value
	}
	for _, note := range reply.Notes {
		run.trace("*", note+"\n")
	}
	head := request.Head()
	self.report.requestCount += int64(len(head))
	for line := range strings.Lines(string(head)) {
		run.trace(">", line)
	}

	answers := &answerReader{reader: bufio.NewReaderSize(reply.Stream, run.args.Settings.CopyByteCount), settings: run.args.Settings}
	for {
		self.report.clearHeaders()
		answer, err := answers.head(func(answer *answerHead, line string) error { return self.takeHeader(ctx, next, answer, line) })
		if err != nil {
			return nil, asFailure(err, StatusReceive)
		}
		if 200 <= answer.code || answer.code == 101 {
			return self.takeAnswer(ctx, next, answers, answer)
		}
	}
}

// Connects, within the time that --connect-timeout gives.
func (self *transfer) connect(ctx context.Context, request *Request) (*Reply, *Failure) {
	run := self.run
	start := run.args.Clock.Now()
	connecting, cancel := context.WithCancelCause(ctx)
	isConnected := make(chan struct{})
	if 0 < self.operation.connectTimeout {
		defer run.args.Clock.AfterFunc(self.operation.connectTimeout, func() {
			select {
			case <-isConnected:
			default:
				cancel(errConnectTime)
			}
		})()
	}
	reply, err := run.args.Sender.Send(connecting, request)
	close(isConnected)
	if err != nil {
		defer cancel(nil)
		if context.Cause(connecting) == errConnectTime {
			return nil, failed(StatusTimeout, "Connection timed out after %d milliseconds", run.args.Clock.Now().Sub(start).Milliseconds())
		}
		return nil, asFailure(err, StatusNoConnection)
	}
	// the answer is read under the same context, which ends with the transfer's
	context.AfterFunc(ctx, func() { cancel(nil) })
	return reply, nil
}

// How much of a file -C leaves out of what is sent.
func (self *transfer) uploadStart(next *hop) int64 {
	if next.kind != requestPut || self.operation.resumesByFile {
		return 0
	}
	return self.operation.resumesAt
}

// Writes the request's lines in the order that curl has them.
func (self *transfer) request(next *hop) (*Request, error) {
	operation := self.operation
	names := map[requestKind]string{requestGet: "GET", requestHead: "HEAD", requestPost: "POST", requestForm: "POST", requestPut: "PUT"}
	request := &Request{
		Method: cmp.Or(operation.method, names[next.kind]), Url: next.to.plain(), IsSecure: next.to.isSecure(), Host: strings.ToLower(next.to.host), Port: next.to.portNumber(),
		Target: cmp.Or(operation.requestTarget, next.to.target()), Version: "1.1", IsRedirect: next.isRedirect, RedirectHost: next.redirectHost,
		TlsVersion: operation.tlsVersion, TlsMostVersion: operation.tlsMostVersion, IsInsecure: operation.isInsecure,
	}
	if operation.isHead && operation.method == "" {
		request.Method = "HEAD"
	}
	if operation.isHttp10 {
		request.Version = "1.0"
	}
	given := append(slices.Clone(operation.headers), self.headers...)
	if operation.isJson {
		for _, header := range []string{"Content-Type: application/json", "Accept: application/json"} {
			name, _, _ := strings.Cut(header, ":")
			if !hasHeader(given, name) {
				given = append(given, header)
			}
		}
	}
	add := func(name string, value string) { request.Headers = append(request.Headers, name+": "+value) }
	isTrusted := self.isTrusted(next)

	if host, ok := rawHeader(given, "Host"); ok && isTrusted {
		if strings.TrimSpace(host) != "" {
			request.Headers = append(request.Headers, "Host:"+host)
		}
	} else {
		add("Host", next.to.hostHeader())
	}
	if isTrusted && !hasHeader(given, "Authorization") {
		if operation.hasBearer {
			add("Authorization", "Bearer "+operation.bearer)
		} else if user, password, ok := self.credentials(next); ok {
			add("Authorization", basicCredentials(user, password))
		}
	}
	self.addRange(next, given, add)
	if !hasHeader(given, "User-Agent") {
		if operation.userAgent == nil {
			add("User-Agent", self.run.args.UserAgent)
		} else if *operation.userAgent != "" {
			add("User-Agent", *operation.userAgent)
		}
	}
	if !hasHeader(given, "Accept") {
		add("Accept", "*/*")
	}
	if operation.decodes && !hasHeader(given, "Accept-Encoding") {
		add("Accept-Encoding", "deflate, gzip, br, zstd")
	}
	if next.referer != "" && !hasHeader(given, "Referer") {
		add("Referer", next.referer)
	}
	request.BodyByteCount = 0
	if next.sent != nil {
		if request.BodyByteCount = next.sent.byteCount; 0 < request.BodyByteCount {
			request.BodyByteCount = max(0, request.BodyByteCount-self.uploadStart(next))
		}
		if encoding, ok := findHeader(given, "Transfer-Encoding"); ok {
			if strings.Contains(strings.ToLower(encoding), "chunked") {
				request.BodyByteCount = -1
			}
		} else if request.BodyByteCount < 0 {
			if operation.isHttp10 {
				return nil, failed(StatusUpload, "Chunky upload is not supported by HTTP 1.0")
			}
			add("Transfer-Encoding", "chunked")
		}
	}
	if cookies := self.cookies(next, given, isTrusted); cookies != "" {
		add("Cookie", cookies)
	}
	if operation.condition != timeAlways {
		name := map[timeCondition]string{timeModified: "If-Modified-Since", timeUnmodified: "If-Unmodified-Since", timeLast: "Last-Modified"}[operation.condition]
		if !hasHeader(given, name) {
			add(name, operation.conditionTime.UTC().Format(http.TimeFormat))
		}
	}
	for _, line := range given {
		if line, ok := sentHeader(line, next.kind == requestForm, isTrusted); ok {
			request.Headers = append(request.Headers, line)
		}
	}
	if next.sent != nil && (next.kind == requestPost || next.kind == requestForm || next.kind == requestPut) {
		if 0 <= request.BodyByteCount && !hasHeader(given, "Content-Length") {
			add("Content-Length", strconv.FormatInt(request.BodyByteCount, 10))
		}
		if next.kind == requestForm {
			contentType, _ := findHeader(given, "Content-Type")
			add("Content-Type", cmp.Or(contentType, "multipart/form-data")+"; boundary="+operation.form.boundary)
		} else if next.kind == requestPost && !hasHeader(given, "Content-Type") {
			add("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	return request, nil
}

// What stands after a header's colon, as it was given.
func rawHeader(headers []string, name string) (string, bool) {
	for _, header := range headers {
		if len(name) < len(header) && header[len(name)] == ':' && strings.EqualFold(header[:len(name)], name) {
			return header[len(name)+1:], true
		}
	}
	return "", false
}

// A header of -H as it is sent: "Name;" is one without a value, "Name:" takes curl's own away.
func sentHeader(line string, isForm bool, isTrusted bool) (string, bool) {
	name, value, hasColon := strings.Cut(line, ":")
	if bare, ok := strings.CutSuffix(line, ";"); ok && !strings.ContainsAny(bare, ":;") {
		name, line = bare, bare+":"
	} else if !hasColon || strings.TrimSpace(value) == "" {
		return "", false
	}
	switch strings.ToLower(name) {
	case "host":
		return "", false
	case "content-type":
		return line, !isForm
	case "authorization", "cookie":
		return line, isTrusted
	}
	return line, true
}

// -u's name and password, or those of the address.
func (self *transfer) credentials(next *hop) (user string, password string, ok bool) {
	if self.operation.hasUser {
		user, password, _ := strings.Cut(self.operation.user, ":")
		return user, password, true
	}
	if next.to.hasUser {
		user, isUser := decodePercent(next.to.user)
		password, isPassword := decodePercent(next.to.password)
		return user, password, isUser && isPassword
	}
	if next.first.hasUser {
		return self.credentials(&hop{to: next.first, first: next.first})
	}
	return "", "", false
}

func (self *transfer) addRange(next *hop, given []string, add func(name string, value string)) {
	operation := self.operation
	switch {
	case next.kind == requestGet || next.kind == requestHead:
		text := operation.range_
		if 0 < self.resumesAt {
			text = strconv.FormatInt(self.resumesAt, 10) + "-"
		}
		if text != "" && !hasHeader(given, "Range") {
			add("Range", "bytes="+text)
		}
	case next.sent == nil || hasHeader(given, "Content-Range"):
	case operation.resumesByFile && next.kind == requestPut:
		add("Content-Range", fmt.Sprintf("bytes 0-%d/%d", next.sent.byteCount-1, next.sent.byteCount))
	case operation.resumesAt != 0 && next.kind == requestPut:
		add("Content-Range", fmt.Sprintf("bytes %d-%d/%d", operation.resumesAt, next.sent.byteCount-1, next.sent.byteCount))
	case operation.range_ != "":
		add("Content-Range", fmt.Sprintf("bytes %s/%d", operation.range_, next.sent.byteCount))
	}
}

// The Cookie header: the jar's, then -b's own words, which stay with the host that they were given for.
func (self *transfer) cookies(next *hop, given []string, isTrusted bool) string {
	words := []string{}
	if held := self.run.jar.header(next.to); held != "" {
		words = append(words, held)
	}
	if len(self.operation.cookies) != 0 && isTrusted && !hasHeader(given, "Cookie") {
		words = append(words, strings.Join(self.operation.cookies, ";"))
	}
	return strings.Join(words, "; ")
}

// Takes a line of an answer's head: writes it where an option asks for it, and reads what the transfer has to know of it.
func (self *transfer) takeHeader(ctx context.Context, next *hop, answer *answerHead, line string) error {
	run, operation, report := self.run, self.operation, &self.report
	run.trace("<", line)
	if len(answer.lines) == 1 {
		report.version, report.code = answer.version, answer.code
		if !report.isAnswered {
			report.isAnswered = true
			report.answerTook += run.args.Clock.Now().Sub(report.hopStart)
		}
	}
	report.headCount += int64(len(line))
	if name, value, ok := strings.Cut(line, ":"); ok && 1 < len(answer.lines) {
		if strings.EqualFold(name, "Set-Cookie") {
			run.jar.set(strings.Trim(value, " \t\r\n"), next.to, false)
		}
		report.names, report.values = answer.names, answer.values
	}
	switch operation.headerFile {
	case "":
	case "-":
		if _, err := io.WriteString(run.args.Stdout, line); err != nil {
			return writeFailure("", len(line), 0, err)
		}
	case "%":
		run.print(line)
	default:
		if _, err := io.WriteString(self.headerFile, line); err != nil {
			return writeFailure(operation.headerFile, len(line), 0, err)
		}
	}
	isGood := answer.code/100 == 2 || answer.code/100 == 3
	if value, ok := cutHeader(line, "Etag"); ok && isGood && operation.etagSave != "" && 1 < len(answer.lines) {
		if err := self.saveEtag(ctx, value); err != nil {
			return writeFailure(operation.etagSave, len(value), 0, err)
		}
	}
	if self.output.awaitsName && isGood && 1 < len(answer.lines) {
		if value, ok := cutHeader(line, "Content-Disposition"); ok {
			if name := dispositionName(value); name != "" {
				if operation.outputDir != "" {
					name = operation.outputDir + "/" + name
				}
				self.output.name, self.output.isHeaderNamed, self.output.awaitsName = name, true, false
				if err := self.output.open(); err != nil {
					return failed(StatusWrite, "%s", statusTexts[StatusWrite])
				}
			}
		}
	}
	if !operation.showsHeaders {
		return nil
	}
	if self.output.awaitsName {
		self.output.waiting = append(self.output.waiting, line)
		return nil
	}
	byteCount := self.output.byteCount
	err := self.output.write([]byte(line))
	self.output.byteCount = byteCount
	return err
}

func (self *transfer) saveEtag(ctx context.Context, value string) error {
	if self.operation.etagSave == "-" {
		_, err := io.WriteString(self.run.args.Stdout, value+"\n")
		return err
	}
	file, err := self.run.args.Files.Open(ctx, self.operation.etagSave, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, value+"\n")
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Decides what an answer is by its head, and writes its body.
func (self *transfer) takeAnswer(ctx context.Context, next *hop, answers *answerReader, answer *answerHead) (*address, *Failure) {
	run, operation, report := self.run, self.operation, &self.report
	now := run.args.Clock.Now()
	report.take(answer, now)
	isGet := next.kind == requestGet
	if operation.fails && 400 <= answer.code && !(self.resumesAt != 0 && isGet && answer.code == 416) {
		return nil, failed(StatusHttpError, "The requested URL returned error: %d", answer.code)
	}
	if text, ok := answer.get("Location"); ok && text != "" && answer.code/100 == 3 {
		location, err := next.to.follow(text, operation.keepsDots)
		if err == nil {
			report.redirectUrl = location.String()
		} else if report.redirectUrl = text; operation.follows {
			return nil, failed(StatusBadAddress, "The redirect target URL could not be parsed: %s", err)
		}
		if operation.follows {
			return location, nil
		}
	}
	length := int64(-1)
	encoding := strings.ToLower(answer.last("Transfer-Encoding"))
	if text, ok := answer.get("Content-Length"); ok && !operation.ignoresLength && encoding == "" {
		first, _, _ := strings.Cut(text, ",")
		read, err := strconv.ParseInt(strings.TrimSpace(first), 10, 64)
		if err != nil || read < 0 {
			return nil, failed(StatusWeirdReply, "Invalid Content-Length: value")
		}
		length = read
	}
	hasNoBody := operation.isHead || operation.method == "HEAD" || answer.code == 204 || answer.code == 304 || answer.code == 101
	isIgnored := self.resumesAt != 0 && isGet && answer.code == 416
	if self.resumesAt != 0 && isGet && !isIgnored && !hasNoBody && !startsAt(answer.last("Content-Range"), self.resumesAt) {
		if length == self.resumesAt {
			run.trace("*", "The entire document is already downloaded\n")
			return nil, nil
		}
		return nil, failed(StatusRange, "HTTP server does not seem to support byte ranges. Cannot resume.")
	}
	if operation.condition != timeAlways && operation.range_ == "" && self.resumesAt == 0 && !report.changed.IsZero() {
		if operation.condition == timeUnmodified && !report.changed.Before(operation.conditionTime) || operation.condition != timeUnmodified && !report.changed.After(operation.conditionTime) {
			run.trace("*", "Simulate an HTTP 304 response\n")
			report.code, report.isUnmet = 304, true
			return nil, nil
		}
	}
	report.isUnmet = answer.code == 304
	if hasNoBody || isIgnored {
		return nil, nil
	}
	if 0 < operation.sizeLimit && operation.sizeLimit < length {
		return nil, failed(StatusFileSize, "Maximum file size exceeded")
	}
	body := &answerBody{reader: answers.reader, length: length, left: max(0, length), isChunked: strings.Contains(encoding, "chunked"), isRaw: operation.isRaw}
	if body.isChunked {
		body.left = 0
	}
	report.bodyLength, report.hasLength = length, 0 <= length
	return nil, self.copyBody(ctx, answer, body)
}

// Whether a Content-Range header says that the bytes begin where they were asked for.
func startsAt(value string, offset int64) bool {
	digits := strings.IndexAny(value, "0123456789*")
	if digits < 0 {
		return false
	}
	start, _, _ := strings.Cut(value[digits:], "-")
	return start == strconv.FormatInt(offset, 10)
}

func (self *transfer) copyBody(ctx context.Context, answer *answerHead, body *answerBody) *Failure {
	run, operation, report := self.run, self.operation, &self.report
	plain := io.Reader(body)
	if operation.decodes && !operation.isRaw {
		encodings := []string{}
		for i, name := range answer.names {
			if strings.EqualFold(name, "Content-Encoding") {
				encodings = append(encodings, answer.values[i])
			}
		}
		unpacked, err := unpackBody(body, encodings, run.args.Settings)
		if err != nil {
			return asFailure(err, StatusEncoding)
		}
		plain = unpacked
	}
	most := run.args.Settings.BodyByteCount
	written := int64(0)
	buffer := make([]byte, run.args.Settings.CopyByteCount)
	for {
		count, err := plain.Read(buffer)
		report.bodyCount = body.byteCount
		if 0 < operation.sizeLimit && operation.sizeLimit < body.byteCount {
			// what is still allowed is written, as curl does
			count = max(0, count-int(min(body.byteCount-operation.sizeLimit, int64(count))))
			err = failed(StatusFileSize, "Exceeded the maximum allowed file size (%d) with %d bytes", operation.sizeLimit, operation.sizeLimit)
		}
		if most < written+int64(count) {
			count = int(most - written)
			err = failed(StatusFileSize, "Maximum file size exceeded: one answer takes up to %s here, and what was written ends there. -r %d- gets what follows", shownSize(most), most)
		}
		if 0 < count {
			if err := self.output.write(buffer[:count]); err != nil {
				return asFailure(err, StatusWrite)
			}
			written += int64(count)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return asFailure(err, StatusReceive)
		}
	}
}
