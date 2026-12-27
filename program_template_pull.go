//go:build !ios_extension && !sidecar_http && !js

// A template's branch and draft on the repository's git host (DESIGN-COMPUTE §41.12, §25.8, QD-2096), from the runner's
// daemon through the person's own connection:
//
//	repository  the connection must see it, and it must hold the commit the run was read at, so no other repository
//	            answers to its name
//	ask         one kind 26 request of the exact draft, its summary the tap's line and the whole branch proposal. Only
//	            the runner's own person answers it, on a device: no rule, standing approval or agent does
//	once        the push moves the branch from the head the program last delivered, or makes it, and never forces; the
//	            draft request is sent once under the approval's key. An answer that doesn't tell is read back, and
//	            what stays unknown is not sent again
//	ready       the draft's one further step, where the network's signed policy lists it as a send and the person's
//	            answered request says so, on the very head they approved, after CI passed there
//
// The pause limit bounds the wait. A request nobody answers is spent by nobody.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// GitHub's one way to mark a draft ready, which its REST API has no form of.
const (
	templateReadyPath  = "/graphql"
	templateReadyQuery = "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { number isDraft headRefOid } } }"
	// What a proposal is judged by before its pull request has an id.
	templateReadyNode = "PR"
)

// What the scheduler gives one run's host.
type templatePullHostArgs struct {
	member     *Sidecar
	owner      ProgramTemplateOwner
	program    Id
	run        Id
	connection Id
	repository string
	prefix     string
	base       string
	// How long the person has, the schedule's pause limit (K-86), on the schedule's clock.
	pauseLimit time.Duration
	clock      Clock
	settings   *ThreadSettings
	// Rechecks the run's own authority.
	current func(ctx context.Context) error
}

// One run's repository on its host. Used by one goroutine.
type templatePullHost struct {
	args      templatePullHostArgs
	component *ServiceComponent
	host      *threadHost
	remote    *serviceGitRemote
	target    string
}

var _ templatePublishHost = (*templatePullHost)(nil)

// The host of a run's repository, nil where the person has no connection for it or this device makes none.
func newTemplatePublishHost(args templatePullHostArgs) templatePublishHost {
	if args.member == nil || args.connection == (Id{}) || args.current == nil || args.pauseLimit <= 0 {
		return nil
	}
	return &templatePullHost{args: args}
}

// See templatePublishHost.
func (self *templatePullHost) State(ctx context.Context) (*templateHostState, error) {
	component, err := self.args.member.ServiceComponent()
	if err != nil {
		return nil, err
	}
	return self.open(ctx, component)
}

// State over the person's connected services.
func (self *templatePullHost) open(ctx context.Context, component *ServiceComponent) (*templateHostState, error) {
	store, err := component.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	base, err := evsGitOidDecodeHex([]byte(self.args.base))
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(entries, func(entry *ConnectionEntry) bool { return entry.RepoId == self.args.connection })
	if index < 0 || connectionUsable(entries[index].Connection) != nil {
		return nil, errTemplateNoHost
	}
	entry := entries[index]
	definition, err := store.Definition(entry.Connection)
	if err != nil {
		return nil, err
	}
	narrowed := definition.Narrow(entry.Connection.ApiHosts, entry.Connection.FeatureNames())
	hosts := newThreadHosts(self.args.member)
	for _, name := range narrowed.ApiHosts {
		if name == narrowed.DefaultApiHost && 1 < len(narrowed.ApiHosts) {
			// an API with a host of its own serves no repository's pages
			continue
		}
		host, view, err := hosts.connected(ctx, component, store, entry, &threadRemote{name: GitRemoteName, host: name, repository: self.args.repository, known: &base})
		if err != nil {
			return nil, err
		}
		if host == nil || !strings.EqualFold(host.Name, self.args.repository) || !templatePath(view.DefaultBranch) {
			continue
		}
		head, _, err := importHostBranch(ctx, host, view.DefaultBranch)
		if err != nil {
			return nil, err
		}
		if head == nil {
			return nil, errTemplateNoHost
		}
		self.component, self.host, self.target = component, host, view.DefaultBranch
		// a definition whose rules list no push leaves the branch in EVS
		self.remote, _, err = component.gitRemote(ctx, entry.Connection.Label, definition, entry.Connection, host.Name)
		if err != nil {
			self.remote = nil
		}
		state := &templateHostState{Target: view.DefaultBranch, TargetHead: head.String()}
		if account := entry.Connection.Account; account != nil {
			state.Account = account.Name
		}
		return state, ctx.Err()
	}
	return nil, errTemplateNoHost
}

// See templatePublishHost.
func (self *templatePullHost) Head(ctx context.Context, branch string) (string, error) {
	if self.host == nil {
		return "", errTemplateNoHost
	}
	head, _, err := importHostBranch(ctx, self.host, branch)
	if err != nil || head == nil {
		return "", err
	}
	return head.String(), nil
}

// The pull requests open from a branch of the repository itself. The host filters by the head's owner alone, so each is
// held to the branch and the repository again.
func (self *templatePullHost) pulls(ctx context.Context, branch string) ([]*templateHostPullPage, error) {
	owner, _, _ := strings.Cut(self.host.Name, "/")
	query := threadHostPage(1, self.args.settings.HostPageCount)
	query.Set("state", "open")
	query.Set("head", owner+":"+branch)
	pulls := []*templateHostPullPage{}
	if _, err := self.host.Get(ctx, "/pulls", query, &pulls); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(pulls, func(pull *templateHostPullPage) bool {
		return pull == nil || pull.State != "open" || pull.Head.Ref != branch || pull.Head.Repo == nil || !strings.EqualFold(pull.Head.Repo.FullName, self.host.Name)
	}), nil
}

// See templatePublishHost.
func (self *templatePullHost) Open(ctx context.Context, branch string) (string, error) {
	if self.host == nil {
		return "", errTemplateNoHost
	}
	pulls, err := self.pulls(ctx, branch)
	if err != nil || len(pulls) != 1 {
		return "", err
	}
	return strconv.Itoa(pulls[0].Number), nil
}

// A pull request as its own page gives it, with the id GraphQL knows it by.
type templateHostPullPage struct {
	threadHostPull
	Body   string `json:"body"`
	NodeId string `json:"node_id"`
}

// The pull request of number from a branch of the repository itself, open or not, nil for a fork's.
func (self *templatePullHost) read(ctx context.Context, number string) (*templateHostPullPage, error) {
	if self.host == nil {
		return nil, errTemplateNoHost
	}
	if value, err := strconv.Atoi(number); err != nil || value <= 0 || strconv.Itoa(value) != number {
		return nil, ErrProgramInvalid
	}
	page := &templateHostPullPage{}
	if _, err := self.host.Get(ctx, "/pulls/"+number, nil, page); err != nil {
		return nil, err
	}
	if page.Head.Repo == nil || !strings.EqualFold(page.Head.Repo.FullName, self.host.Name) {
		return nil, nil
	}
	return page, nil
}

// read for one that is still open, nil for any other.
func (self *templatePullHost) page(ctx context.Context, number string) (*templateHostPullPage, error) {
	page, err := self.read(ctx, number)
	if err != nil || page == nil || page.State != "open" || page.MergedAt != nil {
		return nil, err
	}
	return page, nil
}

// See templatePublishHost.
func (self *templatePullHost) Pull(ctx context.Context, number string) (*templateHostPull, error) {
	page, err := self.read(ctx, number)
	if err != nil || page == nil {
		return nil, err
	}
	return &templateHostPull{Branch: page.Head.Ref, Head: page.Head.Sha, Draft: page.Draft,
		Closed: page.State != "open" || page.MergedAt != nil, Merged: page.MergedAt != nil}, nil
}

// Whether a commit status is red, and whether it is still open. GitHub names it state, Forgejo status, and a host may
// send both. One in words this build doesn't know is open, so it never marks a draft ready.
func templateCiStatus(state string) (bool, bool) {
	switch state {
	case "success", "skipped":
		return false, false
	case "failure", "error":
		return true, false
	}
	return false, true
}

// See templatePublishHost. A list the connection may not read, and one with more pages than a run reads, count as still
// going: a red check could stand in what wasn't read.
func (self *templatePullHost) Checks(ctx context.Context, head string) (int, bool, bool, error) {
	if self.host == nil {
		return 0, false, false, errTemplateNoHost
	}
	failed, count, going := 0, 0, false
	unread, err := self.ciPages(func(page url.Values) (int, bool, error) {
		statuses := struct {
			Statuses []struct {
				State  string `json:"state"`
				Status string `json:"status"`
			} `json:"statuses"`
		}{}
		more, err := self.host.Get(ctx, "/commits/"+head+"/status", page, &statuses)
		for _, status := range statuses.Statuses {
			count++
			red, open := templateCiStatus(cmp.Or(status.State, status.Status))
			if red {
				failed++
			}
			going = going || open
		}
		return len(statuses.Statuses), more, err
	})
	if err != nil {
		return 0, false, false, err
	}
	going = going || unread
	if !self.host.checkRuns {
		return failed, going, count != 0, nil
	}
	unread, err = self.ciPages(func(page url.Values) (int, bool, error) {
		runs := struct {
			CheckRuns []struct {
				Status     string `json:"status"`
				Conclusion string `json:"conclusion"`
			} `json:"check_runs"`
		}{}
		more, err := self.host.Get(ctx, "/commits/"+head+"/check-runs", page, &runs)
		for _, run := range runs.CheckRuns {
			count++
			switch {
			case run.Status != "completed":
				going = true
			case !slices.Contains([]string{"success", "neutral", "skipped"}, run.Conclusion):
				failed++
			}
		}
		return len(runs.CheckRuns), more, err
	})
	if err != nil {
		return 0, false, false, err
	}
	return failed, going || unread, count != 0, nil
}

// Reads each page of one of a commit's lists, and says whether something of it stays unread.
func (self *templatePullHost) ciPages(read func(page url.Values) (int, bool, error)) (bool, error) {
	settings := self.args.settings
	for page := 1; page <= max(settings.HostHeadPageCount, 1); page++ {
		count, more, err := read(threadHostPage(page, settings.HostPageCount))
		switch {
		case threadHostRefused(err):
			return true, nil
		case err != nil:
			return false, err
		case !more || count == 0:
			return false, nil
		}
	}
	return true, nil
}

// A request as the policy, the connection's switches and the signed rules judge it now, refused unless they list it as a
// send of a feature the connection has on.
func (self *templatePullHost) send(ctx context.Context, method, path string, body map[string]any) (*serviceWriteEffect, error) {
	content, err := programCanonicalJson(body)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(serviceCallJson{Connection: self.host.label, Method: method, Path: path, Body: json.RawMessage(content)})
	if err != nil {
		return nil, err
	}
	arguments, err := serviceCallArgumentsOf(raw, self.component.settings)
	if err != nil {
		return nil, err
	}
	if arguments.human {
		return nil, errTemplateNoHost
	}
	judgment, err := self.component.judge(ctx, arguments)
	if err != nil {
		return nil, err
	}
	if call := judgment.call; !call.Ruled || call.Class != ServiceRuleSend || call.Feature == "" || call.OwnDefinition {
		return nil, errTemplateNoHost
	}
	env := &ServiceToolEnv{RunId: self.args.run, Tainted: func() bool { return true }, CountsTainted: true}
	if _, err := self.component.hold(env, judgment.call, false); err != nil {
		return nil, err
	}
	return &serviceWriteEffect{component: self.component, env: env, judgment: judgment, arguments: arguments}, nil
}

// The mark's request for the pull request of a node id. Only GitHub's own API host has one.
func (self *templatePullHost) readyEffect(ctx context.Context, node string) (*serviceWriteEffect, error) {
	if api, err := url.Parse(self.host.api); err != nil || api.Path != "" || !self.host.checkRuns {
		return nil, errTemplateNoHost
	}
	return self.send(ctx, http.MethodPost, templateReadyPath, map[string]any{"query": templateReadyQuery, "variables": map[string]any{"id": node}})
}

// One proposal between its request and its read-back.
type templatePull struct {
	host     *templatePullHost
	args     *templateDeliverArgs
	proposal programPullProposal
	request  *StoredApprovalRequest
	granted  atomic.Pointer[programPullPermit]
	expires  time.Time
	clock    Clock
	pushed   atomic.Bool
	sent     atomic.Bool
}

var _ programPullHost = (*templatePull)(nil)

// Whether p is the one this holds, whichever request it names.
func (self *templatePull) same(p programPullProposal) bool {
	held := self.proposal.clone()
	p.Request, p.Action, held.Request, held.Action = Id{}, ProgramSha256{}, Id{}, ProgramSha256{}
	return reflect.DeepEqual(p, held)
}

// See programPullHost: the host's own answers, again at every step.
func (self *templatePull) Read(ctx context.Context, p programPullProposal) (*programPullView, error) {
	host := self.host
	if !self.same(p) || host.host == nil || host.remote == nil || host.args.current(ctx) != nil {
		return nil, errProgramPullParked
	}
	repository := &threadHostView{}
	if _, err := host.host.Get(ctx, "", nil, repository); err != nil {
		return nil, err
	}
	view := &programPullView{Prefix: host.args.prefix, Program: host.args.program, BranchGranted: true, Target: repository.DefaultBranch}
	_, err := host.remote.judgePush(ctx)
	view.PolicyAllowsGit = err == nil
	base, err := evsGitOidDecodeHex([]byte(p.Base))
	if err != nil {
		return nil, err
	}
	// the default branch may go on while the person reads: what they read is still its descendant
	if published, err := importPublished(ctx, host.host, view.Target, base); err != nil {
		return nil, err
	} else if published {
		view.Base = p.Base
	}
	head, protected, err := importHostBranch(ctx, host.host, p.Branch)
	if err != nil {
		return nil, err
	}
	view.Protected = protected
	if head != nil {
		view.Head = head.String()
	}
	view.Pushed = view.Head == p.NewHead
	// the new head follows the old one, or starts a branch: the Harness built it so
	view.FastForward = view.Head == p.OldHead
	pulls, err := host.pulls(ctx, p.Branch)
	if err != nil {
		return nil, err
	}
	for _, pull := range pulls {
		if view.OpenPull != "" || pull.Base.Ref != p.Target {
			view.Uncertain = true
		}
		view.OpenPull = strconv.Itoa(pull.Number)
		view.Sent = view.Pushed && pull.Head.Sha == p.NewHead && pull.Title == p.Title && strings.ReplaceAll(pull.Body, "\r\n", "\n") == p.Body
	}
	draft, err := self.draft(ctx, p)
	if err != nil {
		return nil, err
	}
	view.Draft = *draft.judgment.call
	if p.Ready {
		_, err := host.readyEffect(ctx, templateReadyNode)
		view.ReadyGranted = err == nil
	}
	return view, ctx.Err()
}

// The one request that opens or changes the draft.
func (self *templatePull) draft(ctx context.Context, p programPullProposal) (*serviceWriteEffect, error) {
	path := "/repos/" + p.Repository + "/pulls"
	if p.Pull != "" {
		return self.host.send(ctx, http.MethodPatch, path+"/"+p.Pull, map[string]any{"title": p.Title, "body": p.Body})
	}
	return self.host.send(ctx, http.MethodPost, path, map[string]any{"title": p.Title, "body": p.Body, "draft": true, "head": p.Branch, "base": p.Target})
}

// See programPullHost: nothing before the person's answer is being spent.
func (self *templatePull) Permit(ctx context.Context, id Id) (*programPullPermit, error) {
	permit := self.granted.Load()
	if permit == nil || permit.Request != id || self.host.args.current(ctx) != nil || !self.clock.Now().Before(self.expires) {
		return nil, errProgramPullParked
	}
	copied := *permit
	return &copied, nil
}

// See programPullHost: one compare-and-swap, sent once.
func (self *templatePull) Push(ctx context.Context, p programPullProposal, permit programPullPermit) error {
	granted := self.granted.Load()
	if granted == nil || *granted != permit || p.Request != permit.Request || !self.same(p) || p.NewHead != self.args.branch.Head || self.args.pack == nil ||
		self.host.args.current(ctx) != nil || !self.clock.Now().Before(self.expires) || !self.pushed.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	next, err := evsGitOidDecodeHex([]byte(p.NewHead))
	if err != nil {
		return err
	}
	update := &serviceGitUpdate{ref: GitBranchPrefix + p.Branch, next: next, pack: self.args.pack, packByteCount: self.args.pack.PackByteCount()}
	if p.OldHead != "" {
		old, err := evsGitOidDecodeHex([]byte(p.OldHead))
		if err != nil {
			return err
		}
		update.old = &old
	}
	return self.host.remote.update(ctx, update)
}

// See programPullHost: the member's own dispatcher keeps the approval's key, so a lost answer is never sent again.
func (self *templatePull) Send(ctx context.Context, call ServiceCall, permit programPullPermit) error {
	granted := self.granted.Load()
	if granted == nil || *granted != permit || self.host.args.current(ctx) != nil || !self.clock.Now().Before(self.expires) {
		return errProgramPullParked
	}
	effect, err := self.draft(ctx, self.proposal)
	if err != nil {
		return err
	}
	if *effect.judgment.call != call || !self.sent.CompareAndSwap(false, true) {
		return errProgramPullParked
	}
	_, err = effect.Run(ctx, permit.EffectKey[:])
	return err
}

// What the person's request holds of a delivery.
type templatePullWords struct {
	programPullProposal
	// What a parked install changes that its preview didn't list, "" for nothing.
	Difference string `json:"difference,omitempty"`
}

// What the person's request says beside the exact draft: the tap's line, then the whole proposal.
func templatePullSummary(line, difference string, proposal programPullProposal) (string, error) {
	proposal = proposal.clone()
	proposal.Request, proposal.Action = Id{}, ProgramSha256{}
	raw, err := programCanonicalJson(&templatePullWords{programPullProposal: proposal, Difference: difference})
	if err != nil {
		return "", err
	}
	return line + "\n" + string(raw), nil
}

// The proposal a summary says.
func templatePullOfSummary(summary string) (*programPullProposal, error) {
	_, raw, _ := strings.Cut(summary, "\n")
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	words := &templatePullWords{}
	if err := decoder.Decode(words); err != nil {
		return nil, err
	}
	return &words.programPullProposal, nil
}

// See templatePublishHost.
func (self *templatePullHost) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	approvals, err := self.approvals()
	if err != nil {
		return nil, err
	}
	return self.deliver(ctx, args, approvals)
}

// The person's yes is being spent, and nothing here says whether the host has the branch or its draft.
var errTemplateUnconfirmed = errors.New("the host's answer to the template's pull request is not known")

// Deliver under the approvals it asks.
func (self *templatePullHost) deliver(ctx context.Context, args *templateDeliverArgs, approvals *templatePullApprovals) (*templateDelivered, error) {
	gate, secrets := approvals.gate, approvals.secrets
	pull := &templatePull{host: self, args: args, proposal: args.proposal.clone(), clock: gate.args.Clock}
	if _, err := self.readyEffect(ctx, templateReadyNode); err == nil {
		pull.proposal.Ready = true
	}
	summary, err := templatePullSummary(args.line, args.difference, pull.proposal)
	if err != nil {
		return nil, err
	}
	if SafetySecretHolds(summary, secrets) || SafetySecretHolds(args.difference, secrets) {
		return nil, errTemplateSecret
	}
	delivered, request, err := self.asked(ctx, gate, pull, summary)
	if err != nil || delivered != nil {
		return delivered, err
	}
	// what an earlier try of this run may have sent under its request, whatever ends this one
	var answered *templateDelivered
	if request != nil {
		answered = &templateDelivered{Request: request.ApprovalId()}
	}
	// the request's id is the ledger's to give, and the review binds it
	staged := pull.proposal.clone()
	staged.Request = NewId()
	first, err := pull.review(ctx, staged, secrets, request != nil)
	switch {
	case errors.Is(err, errProgramPullParked), threadHostRefused(err):
		return answered, errors.Join(errTemplateNoHost, err)
	case err != nil:
		// the host didn't answer, which says nothing about the connection
		return answered, err
	}
	stored, err := ParseStoredCanonicalAction(first.action)
	if err != nil {
		return answered, err
	}
	// one pause for both questions, on the schedule's clock
	ends := clockOrReal(self.args.clock).Now().Add(self.args.pauseLimit)
	if args.review != nil {
		if err := self.overReview(ctx, gate, args, stored, ends, approvals.authorize); err != nil {
			return answered, err
		}
	}
	action, err := templatePersonalAction(stored, self.args.run, summary)
	if err != nil {
		return answered, err
	}
	begun := request != nil
	if !begun {
		if request, err = self.ask(ctx, gate, action, ends); err != nil {
			return answered, err
		}
	}
	id := request.ApprovalId()
	bound := pull.proposal.clone()
	bound.Request = id
	review, err := pull.review(ctx, bound, secrets, begun)
	if err != nil || !bytes.Equal(review.action, first.action) || !bytes.Equal(review.proposal.Action[:], request.Request.GetActionId()) {
		return answered, errors.Join(errProgramPullParked, err)
	}
	pull.request = request
	effect := &programImportRuntimeEffect{request: request, memberId: self.args.owner.MemberId, deviceId: self.args.owner.DeviceId, clock: gate.args.Clock,
		current: self.args.current, joint: review.digest}
	effect.deliver = func(ctx context.Context, permit programPullPermit) ([]byte, error) {
		pull.expires = effect.expires
		pull.granted.Store(&permit)
		if err := review.deliver(ctx, pull); err != nil {
			return nil, err
		}
		return id.Bytes(), nil
	}
	if err := self.answered(ctx, gate, id, ends); err != nil {
		return answered, err
	}
	status, err := gate.Inbox().Status(id)
	if err != nil {
		return answered, err
	}
	effect.expires = status.NotAfter
	action.Effect = effect
	action.mayReserve = func(approvalId Id) bool { return approvalId == id && ctx.Err() == nil }
	answered = &templateDelivered{Request: id}
	if err := approvals.authorize(ctx, action, nil); err != nil {
		return answered, err
	}
	if action.Outcome != nil && action.Outcome.State == ApprovalOutcomeUncertain {
		// not refused: an install's next try looks at the host first and goes on under this same yes, as after a restart
		return answered, errTemplateUnconfirmed
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone || action.Outcome.Err != nil || !effect.consumed.Load() {
		return answered, errProgramPullParked
	}
	view, err := pull.Read(ctx, review.proposal.clone())
	if err != nil {
		return answered, err
	}
	if !view.Sent || view.OpenPull == "" {
		return answered, errProgramPullParked
	}
	return &templateDelivered{Pull: view.OpenPull, Request: id}, nil
}

// The run's request, which no rule, standing approval or agent may answer (§29.10, QD-2096).
func templatePersonalAction(stored *StoredCanonicalAction, run Id, summary string) (*SidecarAction, error) {
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, &run, nil)
	if err != nil {
		return nil, err
	}
	action.readerTarget = true
	action.Uses = 1
	action.Summary = summary
	return action, nil
}

// Files the request the person answers, exactly as this run made it. It ends with the run's wait, on the approval's own
// clock, so nobody is left to say yes to what no run would send any more.
func (self *templatePullHost) ask(ctx context.Context, gate *ApprovalGate, action *SidecarAction, ends time.Time) (*StoredApprovalRequest, error) {
	remaining := ends.Sub(clockOrReal(self.args.clock).Now())
	if remaining < time.Millisecond {
		return nil, errTemplateUnanswered
	}
	action.notAfter = gate.args.Clock.Now().Add(remaining)
	request, err := gate.Router().FindOrFile(ctx, action)
	if err != nil {
		return nil, err
	}
	if request.Action == nil || !request.Request.GetTainted() || request.Request.GetUses() != 1 || !bytes.Equal(request.Action.Bytes, action.Canonical) ||
		request.Request.GetSummary() != action.Summary || !bytes.Equal(request.Request.GetRequesterSidecarId(), self.args.owner.DeviceId.Bytes()) ||
		!bytes.Equal(request.Request.GetRunId(), self.args.run.Bytes()) {
		return nil, errProgramPullParked
	}
	id := request.ApprovalId()
	if self.args.member != nil {
		self.args.member.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &id})
	}
	return request, nil
}

// The person's "Send anyway" on work that didn't pass its review (kind 31, §49.8), which no standing approval and no
// agent answers. It releases this one action and nothing of its own: the tap for the push comes after it.
func (self *templatePullHost) overReview(ctx context.Context, gate *ApprovalGate, args *templateDeliverArgs, stored *StoredCanonicalAction, ends time.Time,
	authorize func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error) error {
	now := gate.args.Clock.Now()
	// the pause as the approval's own clock counts it
	deadline := now.Add(ends.Sub(clockOrReal(self.args.clock).Now()))
	held := &HarnessAuthorizeRequest{Kind: SidecarActionKind(stored.Action.GetKind()), Action: stored, Effect: &harnessReviewEffect{}}
	preview := fmt.Sprintf("%s. Push %s, against %s: %s", args.line, args.proposal.Branch, args.proposal.Target, strings.Join(args.proposal.Files, ", "))
	review, err := newHarnessReviewAction(self.args.run, held, args.proposal.Title, preview, args.review, now, deadline)
	if err != nil {
		return err
	}
	asked := review.request()
	action, err := templatePersonalAction(asked.Action, self.args.run, asked.Summary)
	if err != nil {
		return err
	}
	request, err := self.ask(ctx, gate, action, ends)
	if err != nil {
		return err
	}
	id := request.ApprovalId()
	if err := self.answered(ctx, gate, id, ends); err != nil {
		return err
	}
	action.Effect = asked.Effect
	action.mayReserve = func(approvalId Id) bool { return approvalId == id && ctx.Err() == nil }
	if err := authorize(ctx, action, nil); err != nil {
		return err
	}
	if !review.released(action.Outcome, held, self.args.run, gate.args.Clock.Now()) {
		return errProgramPullParked
	}
	return nil
}

// Waits for the person's yes, at most until ends on the schedule's clock and the request's own life (K-86).
func (self *templatePullHost) answered(ctx context.Context, gate *ApprovalGate, id Id, ends time.Time) error {
	changed := make(chan struct{}, 1)
	remove := gate.Inbox().AddUpdateCallback(func(updated Id) {
		if id == updated {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	status, err := gate.Inbox().Status(id)
	if err != nil {
		return err
	}
	clock, paused := clockOrReal(self.args.clock), make(chan struct{})
	stop := ClockAfterFuncAt(clock, ends, sync.OnceFunc(func() { close(paused) }))
	defer stop()
	expired := gate.args.Clock.After(status.NotAfter.Sub(gate.args.Clock.Now()))
	for {
		if status, err = gate.Inbox().Status(id); err != nil {
			return err
		}
		switch status.State {
		case ApprovalStatusApproved, ApprovalStatusUncertain:
			// an uncertain use is this request's own, which its next try completes
			return ctx.Err()
		case ApprovalStatusDenied, ApprovalStatusCancelled:
			return errTemplateDeclined
		case ApprovalStatusPending:
		case ApprovalStatusExpired:
			return errTemplateUnanswered
		default:
			return errProgramPullParked
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-paused:
			return errTemplateUnanswered
		case <-expired:
			return errTemplateUnanswered
		case <-changed:
		}
	}
}

// See templatePublishHost. The request is the runner's own, and its summary is what the person answered.
func (self *templatePullHost) Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	if self.host == nil || delivery == nil || delivery.Request == nil {
		return errTemplateNoHost
	}
	gate, err := self.args.member.ApprovalGate()
	if err != nil {
		return err
	}
	if gate == nil {
		return errTemplateNoHost
	}
	id := *delivery.Request
	status, err := gate.Inbox().Status(id)
	if err != nil {
		return err
	}
	state, err := gate.args.Ledger.State(id)
	if err != nil {
		return err
	}
	request, err := ParseStoredApprovalRequest(state.Request)
	if err != nil {
		return err
	}
	proposal, err := templatePullOfSummary(request.Request.GetSummary())
	if err != nil {
		return err
	}
	if status.State != ApprovalStatusSpent || !proposal.Ready || proposal.Program != self.args.program || proposal.Connection != self.args.connection ||
		proposal.Repository != self.args.repository || proposal.Branch != delivery.Branch || proposal.NewHead != delivery.Head ||
		proposal.Pull != "" && proposal.Pull != delivery.Pull || self.args.current(ctx) != nil {
		return errTemplateNoHost
	}
	action := ApprovalActionId(id, request.Action.Bytes)
	used := ApprovalEffectKey(id, action)
	return self.mark(ctx, delivery, templateReadyKey(used, delivery.Head))
}

// The key of the mark of head's draft, whose request was spent under used. The draft was opened under used itself, so
// the mark has a key of its own and is not taken for it.
func templateReadyKey(used [sha256.Size]byte, head string) [sha256.Size]byte {
	return sha256.Sum256(slices.Concat([]byte("ur template ready\x00"), used[:], []byte(head)))
}

// Marks the draft of delivery's head ready once, under key, where CI passes there now.
func (self *templatePullHost) mark(ctx context.Context, delivery *ProgramTemplateRunDelivery, key [sha256.Size]byte) error {
	page, err := self.page(ctx, delivery.Pull)
	if err != nil {
		return err
	}
	if page == nil || page.Head.Sha != delivery.Head || page.Head.Ref != delivery.Branch {
		return errProgramPullParked
	}
	if !page.Draft {
		return nil
	}
	if failed, going, found, err := self.Checks(ctx, delivery.Head); err != nil || failed != 0 || going || !found {
		return errors.Join(errProgramPullParked, err)
	}
	effect, err := self.readyEffect(ctx, page.NodeId)
	if err != nil {
		return err
	}
	if _, err := effect.Run(ctx, key[:]); err != nil {
		return err
	}
	page, err = self.page(ctx, delivery.Pull)
	if err != nil {
		return err
	}
	if page == nil || page.Draft || page.Head.Sha != delivery.Head {
		return errProgramPullParked
	}
	return nil
}
