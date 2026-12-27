//go:build !ios_extension && !sidecar_http

// A repository on a git host, its branches read and one of them moved through the person's own connection
// (DESIGN-COMPUTE §25.8, §41.12, §43.12, QD-2096): git's smart HTTP protocol over the connection's egress, spoken by the
// daemon itself. No git process runs, no credential helper is asked, and no agent calls it.
//
//	allowed   the service's signed rules must list the push, POST /<owner>/<name>.git/git-receive-pack, as a send of a
//	          feature the connection has on. A definition that does not, or a person's own, gives no repository here, so
//	          a branch stays in EVS until a policy update lists it (§25.4)
//	host      the first of the connection's API hosts that answers git's own advertisement for the repository
//	token     the connection's, as Basic's password, the form git hosts take for git: in one request's header, never in
//	          an address, a config or a log. A 401 to the advertisement refreshes it once; a push is sent with a token
//	          the advertisement just took
//	move      one ref by compare-and-swap: from the head the caller read, or from nothing, to the new one. The host
//	          compares again as it takes the push. Nothing here forces or deletes: the caller proves that the new head
//	          descends from the old
//	once      a push is sent once. One whose answer does not say what became of it is ErrServiceGitUncertain: only a read
//	          of the host's branches tells
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"
)

// Git's smart HTTP protocol (gitprotocol-http) and the user name git hosts take a token under: identifiers.
const (
	serviceGitPushService       = "git-receive-pack"
	serviceGitAdvertisementType = "application/x-git-receive-pack-advertisement"
	serviceGitRequestType       = "application/x-git-receive-pack-request"
	serviceGitResultType        = "application/x-git-receive-pack-result"
	serviceGitTokenUser         = "x-access-token"
	// What a push must be answered with, so that its outcome is read and never guessed.
	serviceGitReportStatus = "report-status"
	// The object format every EVS repository has.
	serviceGitObjectFormat = "sha1"
	// The place an advertisement holds capabilities in for a repository with no ref.
	serviceGitNoRefs = "capabilities^{}"
)

var (
	// The branch is not where the caller read it: nothing was moved.
	ErrServiceGitMoved = errors.New("service git: the branch at the host is not the one that was read")
	// The host took nothing.
	ErrServiceGitRefused = errors.New("service git: the host did not take the branch")
	// A push that may have been taken: read the branch before anything else.
	ErrServiceGitUncertain = errors.New("service git: the push was sent and its outcome is not known")
)

// One repository at a git host, through one connection.
type serviceGitRemote struct {
	component *ServiceComponent
	// the connection it is reached with
	label string
	// its address, https://<host>/<owner>/<name>.git
	address string
}

// What a host advertises before a push.
type serviceGitRefs struct {
	heads        map[string]EvsGitOid
	capabilities []string
}

// One ref's move.
type serviceGitUpdate struct {
	// The full ref, refs/heads/<branch>.
	ref string
	// Its head as the caller read it, nil for a ref that must not exist, and the new head.
	old  *EvsGitOid
	next EvsGitOid
	// Every object the new head needs that the repository does not hold, a version 2 pack of whole objects, and its
	// length: EvsGitPackWriter, or bytes.NewReader over a finished one.
	pack          io.WriterTo
	packByteCount int64
}

// One request of the protocol.
type serviceGitRequest struct {
	arguments   *serviceCallArguments
	contentType string
	accept      string
	// The protocol's version it asks for, "" for the first.
	version   string
	body      io.Reader
	byteCount int64
	// Where the body of a 200 goes as it arrives, at most into's bytes, nil to have it in the answer.
	into         io.Writer
	intoMaxBytes int64
}

// The arguments of the push itself, as the rules judge it.
func (self *serviceGitRemote) pushArguments() *serviceCallArguments {
	return &serviceCallArguments{connection: self.label, method: http.MethodPost, path: self.address + "/" + serviceGitPushService}
}

// The push as the policy, the connection's switches and the service's signed rules judge it now.
func (self *serviceGitRemote) judgePush(ctx context.Context) (*serviceJudgment, error) {
	judgment, err := self.component.judge(ctx, self.pushArguments())
	if err != nil {
		return nil, err
	}
	if call := judgment.call; call.Class != ServiceRuleSend || !call.Ruled || call.Feature == "" || call.OwnDefinition {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the service's signed rules do not list its git endpoints with write access")
	}
	return judgment, nil
}

// repository, owner/name, at the git host of the connection labeled label, with what the host advertises of it. The
// connection's API hosts are asked in turn, the default, an API's own host at most services, last.
func (self *ServiceComponent) gitRemote(ctx context.Context, label string, definition *ServiceDefinition, connection *Connection, repository string) (*serviceGitRemote, *serviceGitRefs, error) {
	narrowed := definition.Narrow(connection.ApiHosts, connection.FeatureNames())
	hosts := slices.DeleteFunc(slices.Clone(narrowed.ApiHosts), func(host string) bool { return host == narrowed.DefaultApiHost })
	if narrowed.DefaultApiHost != "" {
		hosts = append(hosts, narrowed.DefaultApiHost)
	}
	var refused error
	for _, host := range hosts {
		remote := &serviceGitRemote{component: self, label: label, address: serviceCallScheme + host + "/" + repository + ".git"}
		if _, err := remote.judgePush(ctx); err != nil {
			refused = err
			continue
		}
		refs, err := remote.refs(ctx)
		if err == nil {
			return remote, refs, nil
		}
		if !threadHostRefused(err) {
			return nil, nil, err
		}
		refused = err
	}
	if refused == nil {
		refused = serviceRefusal(ServiceCodeRefused, nil, "the connection reaches no git host")
	}
	return nil, nil, refused
}

// The host's branches and what it can take of a push.
func (self *serviceGitRemote) refs(ctx context.Context) (*serviceGitRefs, error) {
	arguments := &serviceCallArguments{connection: self.label, method: http.MethodGet, path: self.address + "/info/refs", query: "service=" + serviceGitPushService}
	judgment, err := self.component.judge(ctx, arguments)
	if err != nil {
		return nil, err
	}
	if judgment.call.Class != ServiceRuleRead {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the service's rules do not read its git endpoint")
	}
	if err := self.component.disclosed(ctx, judgment.definition, nil); err != nil {
		return nil, err
	}
	access, err := self.component.token(ctx, judgment, arguments, nil)
	if err != nil {
		return nil, err
	}
	defer access.Clear()
	request := &serviceGitRequest{arguments: arguments, accept: "*/*"}
	answer, _, err := self.send(ctx, judgment, access, request)
	if err == nil && answer.status == http.StatusUnauthorized {
		client, clientErr := self.component.client()
		if clientErr != nil {
			return nil, clientErr
		}
		again, refreshErr := client.Unauthorized(ctx, access)
		if refreshErr != nil {
			return nil, refreshErr
		}
		defer again.Clear()
		if err := self.component.sameCall(ctx, judgment, again, arguments); err != nil {
			return nil, err
		}
		answer, _, err = self.send(ctx, judgment, again, request)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case answer.bodyErr != nil:
		return nil, answer.bodyErr
	case answer.tooLarge:
		return nil, serviceRefusal(ServiceCodeTooLarge, nil, "a repository of more branches than this device reads")
	case answer.status != http.StatusOK:
		return nil, &threadHostStatusError{Status: answer.status}
	case answer.header.Get("Content-Type") != serviceGitAdvertisementType:
		// a page of the host's, not its git endpoint
		return nil, &threadHostStatusError{Status: http.StatusUnsupportedMediaType}
	}
	return parseServiceGitRefs(answer.body)
}

// An advertisement: the service's line, a flush, then each ref, the first with the capabilities after a zero byte.
func parseServiceGitRefs(body []byte) (*serviceGitRefs, error) {
	malformed := &threadHostStatusError{Status: http.StatusUnsupportedMediaType}
	reader := NewEvsPktLineReader(bytes.NewReader(body))
	line, err := reader.Next()
	if err != nil || line.Kind != EvsPktLineData || string(line.Text()) != "# service="+serviceGitPushService {
		return nil, malformed
	}
	if line, err = reader.Next(); err != nil || line.Kind != EvsPktLineFlush {
		return nil, malformed
	}
	refs := &serviceGitRefs{heads: map[string]EvsGitOid{}}
	for first := true; ; first = false {
		line, err := reader.Next()
		if err != nil {
			return nil, malformed
		}
		if line.Kind == EvsPktLineFlush {
			return refs, nil
		}
		if line.Kind != EvsPktLineData {
			return nil, malformed
		}
		text, capabilities, found := strings.Cut(string(line.Text()), "\x00")
		if found != first {
			return nil, malformed
		}
		if first {
			refs.capabilities = strings.Fields(capabilities)
		}
		name, ref, found := strings.Cut(text, " ")
		if !found {
			return nil, malformed
		}
		if ref == serviceGitNoRefs || ref == ".have" {
			continue
		}
		oid, err := evsGitOidDecodeHex([]byte(name))
		if err != nil {
			return nil, malformed
		}
		if strings.HasPrefix(ref, GitBranchPrefix) {
			refs.heads[ref] = oid
		}
	}
}

// Whether the host can take a push whose outcome this device can read.
func (self *serviceGitRefs) takesPush() bool {
	if !slices.Contains(self.capabilities, serviceGitReportStatus) {
		return false
	}
	for _, capability := range self.capabilities {
		if format, found := strings.CutPrefix(capability, "object-format="); found && format != serviceGitObjectFormat {
			return false
		}
	}
	return true
}

// Moves one ref: see the file header. The caller has the person's approval of exactly this move.
func (self *serviceGitRemote) update(ctx context.Context, update *serviceGitUpdate) error {
	if update == nil || update.pack == nil || update.packByteCount <= 0 || update.next == (EvsGitOid{}) || !strings.HasPrefix(update.ref, GitBranchPrefix) || GitCheckRefName(update.ref) != nil {
		return ErrServiceGitRefused
	}
	settings := self.component.settings
	refs, err := self.refs(ctx)
	if err != nil {
		return err
	}
	head, exists := refs.heads[update.ref]
	if exists != (update.old != nil) || exists && head != *update.old {
		return ErrServiceGitMoved
	}
	if !refs.takesPush() {
		return fmt.Errorf("%w: it cannot say what becomes of a push", ErrServiceGitRefused)
	}
	old := EvsGitOid{}
	if update.old != nil {
		old = *update.old
	}
	command, err := EvsPktLine{Kind: EvsPktLineData, Payload: fmt.Appendf(nil, "%s %s %s\x00 %s agent=%s\n",
		old, update.next, update.ref, serviceGitReportStatus, connectUserAgent())}.Encode()
	if err != nil {
		return err
	}
	flush, err := EvsPktLine{Kind: EvsPktLineFlush}.Encode()
	if err != nil {
		return err
	}
	byteCount := int64(len(command)+len(flush)) + update.packByteCount
	if settings.GitPushMaxByteCount < byteCount {
		return serviceRefusal(ServiceCodeTooLarge, nil, "a branch of more than %d bytes", settings.GitPushMaxByteCount)
	}
	judgment, err := self.judgePush(ctx)
	if err != nil {
		return err
	}
	if err := self.component.disclosed(ctx, judgment.definition, nil); err != nil {
		return err
	}
	arguments := self.pushArguments()
	access, err := self.component.token(ctx, judgment, arguments, nil)
	if err != nil {
		return err
	}
	defer access.Clear()

	// the pack streams from its spool into the request, and its writer ends with the request
	reader, writer := io.Pipe()
	packed := make(chan struct{})
	go func() {
		defer close(packed)
		_, err := update.pack.WriteTo(writer)
		writer.CloseWithError(err)
	}()
	defer func() {
		reader.Close()
		<-packed
	}()
	answer, sent, err := self.send(ctx, judgment, access, &serviceGitRequest{
		arguments: arguments, contentType: serviceGitRequestType, accept: serviceGitResultType,
		body: io.MultiReader(bytes.NewReader(command), bytes.NewReader(flush), reader), byteCount: byteCount,
	})
	switch {
	case err != nil && !sent:
		return err
	case err != nil:
		return fmt.Errorf("%w: %w", ErrServiceGitUncertain, err)
	case answer.status == http.StatusUnauthorized:
		// a 401 applied nothing (RFC 9110 section 15.5.2)
		return self.component.unauthorized(ctx, access)
	case answer.redirected(), http.StatusBadRequest <= answer.status && answer.status < http.StatusInternalServerError:
		return fmt.Errorf("%w: it answered %d", ErrServiceGitRefused, answer.status)
	case answer.status != http.StatusOK || answer.bodyErr != nil || answer.tooLarge:
		return ErrServiceGitUncertain
	}
	return parseServiceGitReport(answer.body, update.ref)
}

// A report-status answer to a push of ref alone. The host's own words are left out of the error: they are its.
func parseServiceGitReport(body []byte, ref string) error {
	reader := NewEvsPktLineReader(bytes.NewReader(body))
	unpacked, err := reader.Next()
	if err != nil || unpacked.Kind != EvsPktLineData {
		return ErrServiceGitUncertain
	}
	outcome, found := strings.CutPrefix(string(unpacked.Text()), "unpack ")
	if !found {
		return ErrServiceGitUncertain
	}
	whole := outcome == "ok"
	status, err := reader.Next()
	if err != nil || status.Kind != EvsPktLineData {
		return ErrServiceGitUncertain
	}
	text := string(status.Text())
	if strings.HasPrefix(text, "ng "+ref+" ") {
		return ErrServiceGitRefused
	}
	if end, err := reader.Next(); err != nil || end.Kind != EvsPktLineFlush || !whole || text != "ok "+ref {
		return ErrServiceGitUncertain
	}
	return nil
}

// Sends one request of the protocol with access's token through a session of the connection's egress, which lists the
// call's host alone, and reads its answer; whether any byte of it may have left, whatever the error.
func (self *serviceGitRemote) send(ctx context.Context, judgment *serviceJudgment, access *ConnectionAccess, args *serviceGitRequest) (*serviceAnswer, bool, error) {
	component := self.component
	call := judgment.call
	client, err := component.client()
	if err != nil {
		return nil, false, err
	}
	session, err := client.Session(judgment.store, &ConnectionEntry{RepoId: access.RepoId, Connection: access.Connection}, access.Definition, []string{call.Host})
	if err != nil {
		return nil, false, err
	}
	defer session.Close()
	target, err := call.Url()
	if err != nil {
		return nil, false, err
	}
	callCtx, timedOut, end := serviceCallContext(ctx, component.settings.GitTimeout, component.clock)
	defer end()
	var sent atomic.Bool
	callCtx = httptrace.WithClientTrace(callCtx, &httptrace.ClientTrace{
		// from here a byte of the request may be on the wire
		GotConn: func(info httptrace.GotConnInfo) { sent.Store(true) },
	})
	request, err := http.NewRequestWithContext(callCtx, call.Method, target.String(), args.body)
	if err != nil {
		return nil, false, serviceRefusal(ServiceCodeInvalidPath, nil, "a path no request line carries")
	}
	request.URL = target
	if args.body != nil {
		request.ContentLength = args.byteCount
		request.Header.Set("Content-Type", args.contentType)
	}
	request.SetBasicAuth(serviceGitTokenUser, string(access.AccessToken()))
	request.Header.Set("User-Agent", connectUserAgent())
	request.Header.Set("Accept", args.accept)
	if args.version != "" {
		request.Header.Set("Git-Protocol", "version="+args.version)
	}
	failed := func(err error) error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case timedOut():
			return serviceRefusal(ServiceCodeTimeout, err, "no answer within %s", component.settings.GitTimeout)
		}
		return err
	}
	response, err := session.Do(request)
	if err != nil {
		return nil, sent.Load(), failed(err)
	}
	defer response.Body.Close()
	answer := &serviceAnswer{status: response.StatusCode, header: response.Header}
	if answer.redirected() {
		return answer, true, nil
	}
	if args.into != nil && answer.status == http.StatusOK {
		count, err := io.Copy(args.into, io.LimitReader(response.Body, args.intoMaxBytes+1))
		if bound := failed(nil); bound != nil {
			return nil, true, bound
		}
		if err != nil {
			answer.bodyErr = serviceRefusal(ServiceCodeUnreachable, err, "the answer did not arrive whole")
		}
		answer.tooLarge = args.intoMaxBytes < count
		return answer, true, nil
	}
	answer.body, err = io.ReadAll(io.LimitReader(response.Body, int64(component.settings.GitAnswerMaxByteCount)+1))
	if bound := failed(nil); bound != nil {
		return nil, true, bound
	}
	if err != nil {
		answer.bodyErr = serviceRefusal(ServiceCodeUnreachable, err, "the answer did not arrive whole")
	}
	if component.settings.GitAnswerMaxByteCount < len(answer.body) {
		answer.body, answer.tooLarge = nil, true
	}
	return answer, true, nil
}
