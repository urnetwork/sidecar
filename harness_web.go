//go:build !ios_extension && !sidecar_http

// curl in an agent's scripts (DESIGN-COMPUTE §22.14, §61.4; CO-291). Each request that curl sends, one after a redirect too,
// is a call of its own of the tool here, which no model is offered: the script is what asks for it.
//
//	who has it  an agent that has web_fetch, whose policy, listed addresses, counts and way out it uses
//	reads       a GET, a HEAD or an OPTIONS that brings nothing goes as a fetch does: robots.txt is asked, the run is tainted
//	            before the script has a byte, and what the script prints stands between the marks. A redirect is the site's
//	            choice and is followed
//	asks        the person, before a byte leaves: for anything that sends (WebRequest.Sends), and for what fetch asks for. In a
//	            run that has read what others wrote, a header or a cookie of the agent's own counts as a composed address
//	            does. An address alone is asked about by kind 23, everything else by kind 38 (approval_web_send.go)
//	once        the tool holds the request's bytes from the question on, and the person's yes sends those, one time. The same
//	            request later is another question
//	waits       a script ends where it asks, as at any command that waits (harness_shell.go). Its request is then sent by
//	            itself, and its answer goes to the model and into no file
//	refused     what a card couldn't say truly: a Host header of another site, a target that is no path, a marker or a
//	            stand-in in the place of a value, one of the daemon's own credentials

package sidecar

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const HarnessToolCurl = "curl"

// How often one request is asked about anew where its yes was used up meanwhile, by the same request of another command.
const harnessWebAskCount = 16

// The User-Agent of an agent's curl: curl's own, and who asks, where a site reads how it can refuse that.
func HarnessCurlUserAgent() string {
	return "curl/8.14.1 " + FetchUserAgent(Version)
}

// A fetcher that sends a request as it stands. life ends the answer's stream.
type webFetchExchanger interface {
	Exchange(ctx context.Context, request *WebRequest, route *ComputeRoutePolicy, robots bool, life context.Context) (*WebAnswer, error)
}

// See webFetchExchanger.
func (self *webFetchSidecarFetcher) Exchange(ctx context.Context, request *WebRequest, route *ComputeRoutePolicy, robots bool, life context.Context) (*WebAnswer, error) {
	supportLog := SupportLogOrNone(self.sidecar.settings.SupportLog)
	client, err := self.sidecar.FetchClient()
	if err != nil {
		supportLog.Event(SupportLogCodeFetchUnavailable)
		return nil, fetchRefusal(FetchCodeUnreachable, err, "no fetcher on this device")
	}
	answer, err := client.Exchange(ctx, request, &WebExchangeArgs{Open: self.sidecar.fetchSessionOpener(route), Robots: robots, Life: life})
	if err != nil {
		self.logFailure(err)
		return nil, err
	}
	supportLog.Event(SupportLogCodeFetchCompleted)
	return answer, nil
}

// Gives script a curl for outer's agent, whose requests it hands to sent once they are answered. None where the agent has
// no web_fetch.
func (self *harnessAgent) scriptWeb(ctx context.Context, outer *HarnessCall, script *HarnessScript, sent func(answer *WebAnswer, err error)) {
	tool, _, ok := self.commandTool(ctx, harnessUrCommand{tool: WebFetchToolName})
	if !ok {
		return
	}
	web, isWeb := tool.(*WebFetchTool)
	if !isWeb {
		return
	}
	exchanger, ok := web.fetcher.(webFetchExchanger)
	if !ok {
		return
	}
	script.WebAgent, script.WebRedirectCount, script.WebSendByteCount = HarnessCurlUserAgent(), web.settings.FetchRedirectMaxCount, web.settings.WebSendMaxByteCount
	script.Web = func(ctx context.Context, request *WebRequest) (*WebAnswer, error) {
		answer, err := self.shellWeb(ctx, outer, web, exchanger, request)
		sent(answer, err)
		return answer, err
	}
}

// Sends one request of a script's curl, as a call of its own, for as long as ctx lives.
func (self *harnessAgent) shellWeb(ctx context.Context, outer *HarnessCall, web *WebFetchTool, exchanger webFetchExchanger, request *WebRequest) (*WebAnswer, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	tool := &harnessWebTool{harness: self.harness, web: web, exchanger: exchanger, memory: self.runMemory(outer.run.runId), request: *request, life: ctx}
	if err := tool.hold(request.Body); err != nil {
		return nil, err
	}
	args, err := json.Marshal(tool.said(outer.run))
	if err != nil {
		return nil, err
	}
	spec := &HarnessToolSpec{Name: HarnessToolCurl, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true}
	toolCall := &HarnessPiToolCall{Id: outer.toolCallId, Name: spec.Name, Arguments: args}
	call := self.newLoopCall(outer.run, toolCall)
	call.timer, call.approvalWait = outer.timer, outer.approvalWait
	if _, reviewed := ctx.Value(harnessReviewBatchKey{}).(harnessReviewBatch); reviewed {
		call.reviewRequired = true
	}
	_, err = harnessRunToolCall(ctx, call, spec, tool, args, func(*HarnessToolUpdate) {})
	if parked := (*harnessParkedError)(nil); errors.As(err, &parked) {
		tool.isAlone = true
		return nil, &harnessShellParked{parked: parked, call: call, spec: spec, tool: tool, toolCall: toolCall}
	}
	self.harness.parked.release(call)
	answer := tool.answer
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		if answer != nil {
			answer.Stream.Close()
		}
		return nil, harnessWebRefusal(err)
	}
	if tool.request.Sends() {
		outer.changedUnnamed()
	}
	return answer, nil
}

// err in words for the agent that say what works instead, where it isn't a fetch's own.
func harnessWebRefusal(err error) error {
	refuse := func(text string) error { return fetchRefusal(FetchCodeDenied, err, "%s", text) }
	refusal := (*FetchError)(nil)
	switch {
	case errors.Is(err, ErrWebFetchAskAgain):
		return refuse("this address needs your person's yes by now. Run the command again to ask for it")
	case errors.As(err, &refusal), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrHarnessApprovalRefused), errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalCancelled):
		return refuse("your person didn't allow this request, so it wasn't sent. Don't send it in another way. Go on without it, and say what it was for")
	case errors.Is(err, ErrHarnessApprovalUnavailable), errors.Is(err, ErrSidecarGateDenied):
		return refuse("nobody is here to allow this request, so it wasn't sent. Say in your answer what you would have sent, and to whom")
	}
	return refuse(err.Error())
}

// One request of a script's curl. One command's, and later its parked call's, so not safe for concurrent use.
type harnessWebTool struct {
	harness   *Harness
	web       *WebFetchTool
	exchanger webFetchExchanger
	memory    *harnessRunMemory
	// The request without its body, and that, nil for none.
	request WebRequest
	body    []byte
	// Ends the answer of a request that nobody was asked about.
	life context.Context

	// It was asked about, and is again where the call is made again.
	isAsked bool
	// The script ended while the call waited, so that the answer is for the model.
	isAlone bool
	answer  *WebAnswer
}

var _ HarnessTool = (*harnessWebTool)(nil)
var _ HarnessRunTier = (*harnessWebTool)(nil)
var _ harnessFetchingTool = (*harnessWebTool)(nil)

func (*harnessWebTool) Name() string { return HarnessToolCurl }
func (*harnessWebTool) Description() string {
	return "One request of curl in a script. No model is offered this tool."
}
func (*harnessWebTool) Schema() []byte { return []byte(`{"type":"object"}`) }
func (*harnessWebTool) Mode() string   { return HarnessToolParallel }
func (*harnessWebTool) Tier() string   { return HarnessToolTierWrite }

// See harnessFetchingTool.
func (self *harnessWebTool) fetches([]byte) bool { return !self.request.Sends() }

// R for a request that goes at once, W for one that its person is asked about.
func (self *harnessWebTool) RunTier(call *HarnessCall, _ []byte) string {
	if self.isAsked || self.asks(call) {
		return HarnessToolTierWrite
	}
	return HarnessToolTierRead
}

// Whether the person is asked first (see the file header).
func (self *harnessWebTool) asks(call *HarnessCall) bool {
	view := self.web.view(call)
	if view == nil {
		// Execute refuses it
		return self.request.Sends()
	}
	if tells := self.tells(call, view); tells || self.request.IsRedirect {
		return tells
	}
	listing, _ := self.web.listing(call, view, self.request.Address(), false)
	return listing == FetchListingOutward
}

// Whether the person has to see what the request carries beside its address.
func (self *harnessWebTool) tells(call *HarnessCall, view FetchRunView) bool {
	return self.request.Sends() || self.carries() && (view.Tainted() || call.run.scheduleRestricted)
}

// The headers of curl's own that say nothing of the agent, by their names in small letters.
var harnessWebPlainHeaders = map[string]string{
	"accept": "*/*", "accept-encoding": "deflate, gzip, br, zstd",
}

// Whether the request holds more than its address and what curl says by itself.
func (self *harnessWebTool) carries() bool {
	for _, line := range self.request.Headers {
		name, value := webHeader(line)
		if plain, ok := harnessWebPlainHeaders[name]; name == "host" || name == "user-agent" && value == HarnessCurlUserAgent() || ok && value == plain {
			continue
		}
		return true
	}
	return false
}

// Takes the request's body whole.
func (self *harnessWebTool) hold(body io.Reader) error {
	self.request.Body = nil
	most := self.web.settings.WebSendMaxByteCount
	if body != nil {
		content, err := io.ReadAll(io.LimitReader(body, most+1))
		if err != nil {
			return err
		}
		self.body = content
	}
	switch count := int64(len(self.body)); {
	case most < count:
		return fetchRefusal(FetchCodeDenied, nil, "more than %d MB, which is the most that you can send in one request. Send a part of it", most/(1024*1024))
	case count != self.request.BodyByteCount:
		return fetchRefusal(FetchCodeUrlRefused, nil, "a body of another size than the request says")
	}
	return nil
}

// The request as it is sent.
func (self *harnessWebTool) sent() *WebRequest {
	request := self.request
	if self.body != nil {
		request.Body = bytes.NewReader(self.body)
	}
	return &request
}

// Why the request isn't sent whoever allows it, nil where it may be.
func (self *harnessWebTool) refusal() error {
	request := &self.request
	if err := request.check(self.web.settings); err != nil {
		return err
	}
	refuse := func(format string, args ...any) error { return fetchRefusal(FetchCodeDenied, nil, format, args...) }
	hostCount := 0
	for _, line := range request.Headers {
		if name, value := webHeader(line); name == "host" {
			hostCount += 1
			own := &WebRequest{IsSecure: request.IsSecure, Host: request.Host, Port: request.Port}
			_, address, _ := strings.Cut(own.Address(), "://")
			host := request.Host
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			if !strings.EqualFold(value, address) && !strings.EqualFold(value, host+":"+strconv.Itoa(int(request.Port))) {
				return refuse("a Host header that names another site than the address isn't sent. Use the address of the site that you mean")
			}
		}
	}
	if 1 < hostCount {
		return refuse("more than one Host header isn't sent. Leave yours out")
	}
	if !strings.HasPrefix(request.Target, "/") {
		return refuse("--request-target takes a path here, which begins with /. Or put the path into the address")
	}
	head := request.Head()
	target := request.Target
	if plain, err := url.PathUnescape(target); err == nil {
		target = plain
	}
	for _, text := range [][]byte{head, []byte(target), self.body} {
		if bytes.Contains(text, []byte("[REDACTED:")) {
			return refuse("a [REDACTED:...] marker is in it, which stands for a value that your person keeps back, and curl doesn't put that value in. " +
				"Leave it out, or ask your person to send this themselves")
		}
		if fields, err := humanStandIns(string(text)); utf8.Valid(text) && (err != nil || len(fields) != 0) {
			return refuse("a stand-in for something that only your person may type is in it, and curl doesn't ask for that. Ask your person to send this themselves")
		}
	}
	matcher, err := self.harness.network.CredentialMatcher()
	if err != nil {
		return refuse("this device can't tell now whether one of its own keys is in it, so it isn't sent. Try again in a minute")
	}
	if matcher(head) || matcher([]byte(target)) || matcher(self.body) {
		return refuse("one of this device's own keys is in it, which no request may carry. Leave it out")
	}
	return nil
}

// Sends the request, by its person's yes where they are asked.
func (self *harnessWebTool) Execute(ctx context.Context, _ string, _ []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errWebFetchNoRun
	}
	view := self.web.view(call)
	if view == nil {
		return nil, errWebFetchNoRun
	}
	if err := self.refusal(); err != nil {
		return nil, err
	}
	route, err := self.web.policy.FetchRoute()
	if err != nil {
		return nil, err
	}
	if err := self.count(call, view, nil); err != nil {
		return nil, err
	}
	if call.tier == HarnessToolTierRead {
		err = self.read(ctx, call, view, route)
	} else {
		self.isAsked = true
		err = self.ask(ctx, call, view)
	}
	if err != nil {
		return nil, err
	}
	said := self.said(call.run)
	text := said.Method + " " + said.Address
	if self.isAlone {
		text = self.aloneText(call)
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolUntrusted}, nil
}

// Counts the request among its run's and its agent's fetches, and gives device what takes that back. Without a device it
// only says whether there is room. A redirect belongs to the request before it.
func (self *harnessWebTool) count(call *HarnessCall, view FetchRunView, device *DeviceCall) error {
	if self.request.IsRedirect {
		return nil
	}
	uncount, err := self.web.countFetch(webFetchCallerOf(call, view), device != nil)
	if refusal := (*FetchError)(nil); errors.As(err, &refusal) && refusal.RetryAfter == 0 {
		return fetchRefusal(FetchCodeRateLimited, err, "this run has made as many requests as one may, fetch's and curl's together. Go on with what you have")
	}
	if err == nil && device != nil {
		device.took(uncount)
	}
	return err
}

// The device's count of the request, for its call.
func (self *harnessWebTool) deviceCall(call *HarnessCall) *DeviceCall {
	settings := self.web.settings
	return newDeviceCall(&DeviceCallArgs{AgentId: call.AgentId(), RunId: call.run.Id(), Timeout: settings.FetchTimeout, Settings: settings.DeviceLimit, Clock: self.web.clock})
}

// Sends a request that nobody is asked about. Its answer comes as the site sends it.
func (self *harnessWebTool) read(ctx context.Context, call *HarnessCall, view FetchRunView, route *ComputeRoutePolicy) error {
	device := self.deviceCall(call)
	defer device.end()
	ctx = device.context(ctx)
	address := self.request.Address()
	if !self.request.IsRedirect {
		if turns, ok := self.web.fetcher.(webFetchTurns); ok {
			if err := turns.Turn(ctx, address); err != nil {
				return err
			}
		}
		// as the run stands once the turn has come
		listing, giveBack := self.web.listing(call, view, address, true)
		device.took(giveBack)
		if listing == FetchListingOutward || self.tells(call, view) || !call.scheduledFetchAllowed(ctx, address) {
			device.giveBack()
			return ErrWebFetchAskAgain
		}
		if err := self.count(call, view, device); err != nil {
			device.giveBack()
			return err
		}
	}
	answer, err := waitForWork(ctx, self.web.clock, self.wait(self.web.settings.FetchTimeout), func(ctx context.Context) (*WebAnswer, error) {
		return self.exchanger.Exchange(ctx, self.sent(), route, true, self.life)
	})
	self.answer = answer
	return self.lateRefusal(err)
}

// The wait for the site, which ends after timeout.
func (self *harnessWebTool) wait(timeout time.Duration) *HarnessWait {
	return &HarnessWait{Row: "K-68", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "an answer of " + self.request.Host,
		Deadline: self.web.clock.Now().Add(timeout)}
}

// err as a time that ran out where that is what it is.
func (self *harnessWebTool) lateRefusal(err error) error {
	if errors.Is(err, ErrHarnessWaitDeadline) {
		return fetchRefusal(FetchCodeTimeout, err, "%s didn't answer in time", self.request.Host)
	}
	return err
}

// Asks the person and sends the request by their yes alone. An address and nothing else is a fetch's question, once: its
// card has no room to say that it is asked about again.
func (self *harnessWebTool) ask(ctx context.Context, call *HarnessCall, view FetchRunView) error {
	digest := self.digest()
	if !self.tells(call, view) {
		action, err := self.fetchAction(call, view)
		if err != nil {
			return err
		}
		if isAnswered, err := self.askOnce(ctx, call, action, SidecarRiskNormal); isAnswered {
			return err
		}
	}
	for range harnessWebAskCount {
		asked := self.memory.webSend(digest)
		send, err := self.card(call.run, asked)
		if err != nil {
			return err
		}
		action, err := NewWebSendAction(send)
		if err != nil {
			return fetchRefusal(FetchCodeDenied, err, "this request can't be shown to your person as it is, so it isn't sent. Write its address and headers in plain letters")
		}
		isAnswered, err := self.askOnce(ctx, call, action, SidecarRiskHigh)
		if isAnswered {
			return err
		}
		self.memory.webSendUsed(digest, asked)
	}
	return fetchRefusal(FetchCodeDenied, nil, "this same request was asked for too often. Go on without it")
}

// Puts one question, and sends the request by its yes. False where that yes was used up by an earlier request.
func (self *harnessWebTool) askOnce(ctx context.Context, call *HarnessCall, action *StoredCanonicalAction, risk SidecarRisk) (bool, error) {
	effect := &harnessWebEffect{entries: self.web.entries, send: func(ctx context.Context) (*WebAnswer, int, error) { return self.send(ctx, call) }}
	outcome, err := call.run.Authorize(ctx, &HarnessAuthorizeRequest{Kind: SidecarActionKind(action.Action.GetKind()), Action: action,
		PolicyRisk: risk, AgentAskedRisk: risk, Uses: 1, Effect: effect})
	if effect.ran {
		if self.answer = effect.answer; self.answer != nil {
			digest := self.digest()
			self.memory.webSendUsed(digest, self.memory.webSend(digest))
		}
		return true, effect.err
	}
	return err != nil || outcome == nil, err
}

// Kind 23's action for the request's address.
func (self *harnessWebTool) fetchAction(call *HarnessCall, view FetchRunView) (*StoredCanonicalAction, error) {
	secrets, err := self.web.secrets()
	if err != nil {
		// the secret rule holds while the credentials cannot be read
		secrets = nil
	}
	reasons := view.TaintReasons()
	if call.run.scheduleRestricted && !view.Tainted() && len(reasons) == 0 {
		reasons = call.run.scheduledRequestReasons()
	}
	action, err := FetchUnlistedUrlAction(&FetchUnlistedUrlActionArgs{Url: self.request.Address(), TaintReasons: reasons, Secrets: secrets, Safety: self.web.safety})
	if err != nil {
		return nil, fetchRefusal(FetchCodeUrlRefused, err, "the name of this site can't be shown to your person, so it isn't opened. Use another address")
	}
	return action, nil
}

// Sends the request that its person allowed and reads its answer whole, whose size it says too. An error is one from
// before a byte of the request left.
func (self *harnessWebTool) send(ctx context.Context, call *HarnessCall) (*WebAnswer, int, error) {
	view := self.web.view(call)
	if view == nil {
		return nil, 0, errWebFetchNoRun
	}
	route, err := self.web.policy.FetchRoute()
	if err != nil {
		return nil, 0, err
	}
	device := self.deviceCall(call)
	defer device.end()
	if err := self.count(call, view, device); err != nil {
		return nil, 0, err
	}
	settings, byteCount := self.web.settings, 0
	answer, err := waitForWork(device.context(ctx), self.web.clock, self.wait(settings.WebSendTimeout), func(ctx context.Context) (*WebAnswer, error) {
		answer, err := self.exchanger.Exchange(ctx, self.sent(), route, !self.request.Sends(), nil)
		if err != nil {
			return nil, err
		}
		defer answer.Stream.Close()
		content, err := readWebAnswer(answer.Stream, self.request.Method, settings.WebAnswerMaxByteCount)
		if ctx.Err() != nil {
			err = fetchRefusal(FetchCodeTimeout, ctx.Err(), "%s didn't answer in time", self.request.Host)
		}
		held := *answer
		held.Stream, byteCount = &heldWebStream{content: bytes.NewReader(content), err: err}, len(content)
		return &held, nil
	})
	return answer, byteCount, self.lateRefusal(err)
}

// An answer that was read whole, or as far as it came, and what ended it then, nil for its own end.
type heldWebStream struct {
	content *bytes.Reader
	err     error
}

func (self *heldWebStream) Read(buffer []byte) (int, error) {
	if self.content.Len() == 0 && self.err != nil {
		return 0, self.err
	}
	return self.content.Read(buffer)
}

func (self *heldWebStream) Close() error { return nil }

// Reads one answer and the interim ones before it, as they come, at most mostByteCount bytes of them. A site may keep the
// connection open after it.
func readWebAnswer(stream io.Reader, method string, mostByteCount int64) ([]byte, error) {
	content, limited := &bytes.Buffer{}, &io.LimitedReader{R: stream, N: mostByteCount + 1}
	reader := bufio.NewReader(io.TeeReader(limited, content))
	err := func() error {
		for {
			response, err := http.ReadResponse(reader, &http.Request{Method: method})
			if err != nil {
				// no HTTP that we read, or no more of it: whatever the site still sends
				_, copyErr := io.Copy(io.Discard, reader)
				return copyErr
			}
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				return err
			}
			if 200 <= response.StatusCode || response.StatusCode == http.StatusSwitchingProtocols {
				return nil
			}
		}
	}()
	if mostByteCount < int64(content.Len()) {
		return content.Bytes()[:mostByteCount], fetchRefusal(FetchCodeTooLarge, nil, "the answer is more than %d MB, and its end isn't here", mostByteCount/(1024*1024))
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		// the site's own end, which shows in what came
		err = nil
	}
	return content.Bytes(), err
}

// The one request that an approval releases.
type harnessWebEffect struct {
	entries FetchEffectEntries
	send    func(ctx context.Context) (*WebAnswer, int, error)

	// Whether it was sent now, or tried, rather than by an earlier use of the same yes.
	ran    bool
	answer *WebAnswer
	err    error
}

// See SidecarEffect. A request that left and whose answer never began may have done its work: that is for the record to
// say, as uncertain, and is never sent again.
func (self *harnessWebEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if self.entries != nil {
		if ref, isFound, err := self.entries.Find(effectKey); err != nil || isFound {
			return ref, err
		}
	}
	self.ran = true
	answer, byteCount, err := self.send(ctx)
	self.answer, self.err = answer, err
	if err != nil {
		return nil, errors.Join(ErrSidecarEffectNotDone, err)
	}
	if byteCount == 0 {
		return nil, errors.New("the request was sent, and no answer came")
	}
	ref := []byte(fmt.Sprintf(`{"bytes":%d}`, byteCount))
	if self.entries != nil {
		if err := self.entries.Record(effectKey, ref); err != nil {
			return nil, err
		}
	}
	return ref, nil
}

// A request that the run's person was asked about, by what is in it.
type harnessWebSend struct {
	id Id
	// Whether the run sent the same before.
	isRepeat bool
}

const harnessWebSendCount = 1000

// What the request of digest is asked about as: the same until it was sent, so that a no to it stands.
func (self *harnessRunMemory) webSend(digest [sha256.Size]byte) harnessWebSend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if send, ok := self.webSends[digest]; ok {
		return send
	}
	if self.webSends == nil || harnessWebSendCount <= len(self.webSends) {
		self.webSends = map[[sha256.Size]byte]harnessWebSend{}
	}
	send := harnessWebSend{id: NewId()}
	self.webSends[digest] = send
	return send
}

// The yes to send was used, or it was sent without one of its own: the same request is a new question.
func (self *harnessRunMemory) webSendUsed(digest [sha256.Size]byte, used harnessWebSend) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.webSends[digest].id == used.id && self.webSends != nil {
		self.webSends[digest] = harnessWebSend{id: NewId(), isRepeat: true}
	}
}

// What tells the request from every other, each part by its length. It stays in memory.
func (self *harnessWebTool) digest() [sha256.Size]byte {
	hash := sha256.New()
	request := &self.request
	for _, part := range [][]byte{[]byte(request.Address()), request.Head(), self.body, {byte(request.TlsVersion >> 8), byte(request.TlsVersion), byte(request.TlsMostVersion >> 8), byte(request.TlsMostVersion)}} {
		hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(part))))
		hash.Write(part)
	}
	return [sha256.Size]byte(hash.Sum(nil))
}

// The answer as the model reads it, where the script that would have taken it has ended.
func (self *harnessWebTool) aloneText(call *HarnessCall) string {
	content, readErr := io.ReadAll(self.answer.Stream)
	rest := content
	head, isWhole := []byte(nil), false
	for {
		if head, rest, isWhole = bytes.Cut(rest, []byte("\r\n\r\n")); !isWhole {
			break
		}
		if _, code, _ := bytes.Cut(head, []byte(" ")); !bytes.HasPrefix(code, []byte("1")) || bytes.HasPrefix(code, []byte("101")) {
			break
		}
	}
	notes := []string{"The script ended where it asked your person. They said yes, and the request was sent once. This is its answer: it went into no file, and what comes after it in the script didn't run."}
	text := string(head)
	if !isWhole {
		text = strings.ToValidUTF8(string(content), "�")
		notes = append(notes, "It isn't a whole answer. The site may have done what was asked all the same, so look before you send it again.")
	} else {
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(append(append(append([]byte{}, head...), "\r\n\r\n"...), rest...))), &http.Request{Method: self.request.Method})
		if err == nil {
			said, note := self.bodyText(call.run, response)
			text += "\n\n" + said
			if note != "" {
				notes = append(notes, note)
			}
			if location := response.Header.Get("Location"); location != "" && 300 <= response.StatusCode && response.StatusCode < 400 {
				notes = append(notes, "It is a redirect, which wasn't followed. Its address is in the Location header.")
			}
		}
	}
	if readErr != nil {
		said := readErr.Error()
		if refusal := (*FetchError)(nil); errors.As(readErr, &refusal) {
			said = refusal.Message
		}
		notes = append(notes, "Its end is missing: "+said+".")
	}
	text = call.run.checkedText(strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n"))
	return harnessOwnLines(strings.Join(notes, "\n")) + "\n" + HarnessUntrustedBegin + "\n" + harnessUntrustedBreakMarkers(text) + "\n" + HarnessUntrustedEnd
}

// An answer's body as text, unpacked where it came packed in a way that is read here, and what has to be said of it.
func (self *harnessWebTool) bodyText(run *HarnessRun, response *http.Response) (text string, note string) {
	var body io.Reader = response.Body
	switch encoding := strings.ToLower(response.Header.Get("Content-Encoding")); encoding {
	case "gzip":
		if unpacked, err := gzip.NewReader(body); err == nil {
			body = unpacked
		}
	case "deflate":
		if unpacked, err := zlib.NewReader(body); err == nil {
			body = unpacked
		}
	}
	content, _ := io.ReadAll(io.LimitReader(body, self.web.settings.WebAnswerMaxByteCount))
	if !utf8.Valid(content) || bytes.IndexByte(content, 0) != -1 {
		return "", fmt.Sprintf("Its body is %d bytes that aren't text, so they aren't shown.", len(content))
	}
	most := self.web.settings.MaxCharsDefault
	if text = string(content); utf8.RuneCountInString(text) <= most {
		return text, ""
	}
	return run.checkedStart(string([]rune(text)[:most])), fmt.Sprintf("Its body has %d characters, and this is its beginning.", utf8.RuneCountInString(text))
}
