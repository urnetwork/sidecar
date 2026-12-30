//go:build !ios_extension && !sidecar_http

// ur repo create of an agent (CO-276, which changes owner decision 1176 for it): the agent asks for a new repository, and
// the person makes it by one press on a card (approval_repository_create.go). It is a command of ur alone, in a script or
// by the ur tool, so no session carries a tool for it.
//
//	name      a word or a few, as a folder under /evs may have. One that a repository has already is said, and nobody is
//	          asked
//	kind      for files, or for Git where the agent says so
//	yes       the repository is made on this device, as by the person's own act, and the agent hears where it is
//	otherwise the person may make it in their own way: under another name, for the other kind, or shown to their team. The
//	          request then ends, and the agent hears what was made (MakeAskedRepository)
//	no        nothing is made. The same call asks nobody a second time in that run
//	nobody    the request waits like any other act that waits for the person (harness_wait_park.go), and nothing is made
//	many      a run asks for RepositoryAskCount of them at most
//
// The requests for one name end together: once a repository of the name is made, whoever made it, the others are taken
// back, and each agent hears that it is there.

package sidecar

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const HarnessToolRepoCreate = "repo_create"

const (
	harnessRepoCreateDescription = "Ask the person for a new, empty repository. It is made once they say yes."
	harnessRepoCreateSchema      = `{"type":"object","properties":{"name":{"type":"string"},` +
		`"git":{"type":"boolean","description":"For Git. Otherwise it holds files"}},"required":["name"],"additionalProperties":false}`
)

// A tool whose request may end without a yes and still have come to something, or whose agent has to hear of the no in the
// tool's own words.
type harnessAnsweredTool interface {
	// What the agent hears once the request for action ended without a yes, and whether something was done instead.
	answered(ctx context.Context, approvalId Id, action *StoredCanonicalAction) (text string, isDone bool)
}

// A request that a call waited for.
type harnessAskedRequest struct {
	approvalId Id
	action     *StoredCanonicalAction
}

// The repositories a run asked for, by what it asked. Safe for concurrent use.
type harnessRepositoriesAsked struct {
	stateLock sync.Mutex
	asked     map[string]bool
}

// Whether the run may ask for this one: it did before, or asked for fewer than limit.
func (self *harnessRepositoriesAsked) admits(create *RepositoryCreate, limit int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := fmt.Sprintf("%t %s", create.Git, gitRepositoryKey(create.Name))
	if self.asked[key] {
		return true
	}
	if limit <= len(self.asked) {
		return false
	}
	if self.asked == nil {
		self.asked = map[string]bool{}
	}
	self.asked[key] = true
	return true
}

// ur repo create for one Harness.
type harnessRepoCreateTool struct {
	harness *Harness
	// The person's own repositories on this device.
	setup func() (*GitHostSetup, error)
}

var (
	_ HarnessToolAvailable = (*harnessRepoCreateTool)(nil)
	_ harnessAnsweredTool  = (*harnessRepoCreateTool)(nil)
)

func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:        HarnessToolRepoCreate,
		Profiles:    []HarnessProfile{HarnessProfileLocal},
		BuiltIn:     true,
		CommandOnly: true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.settings == nil {
				return nil, errors.New("a new repository needs the Harness's settings")
			}
			tool := &harnessRepoCreateTool{harness: harness, setup: func() (*GitHostSetup, error) { return nil, ErrComputeComponentUnavailable }}
			if network, ok := harness.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil {
				tool.setup = network.sidecar.GitHostSetup
			}
			return tool, nil
		},
	})
}

func (*harnessRepoCreateTool) Name() string        { return HarnessToolRepoCreate }
func (*harnessRepoCreateTool) Description() string { return harnessRepoCreateDescription }
func (*harnessRepoCreateTool) Schema() []byte      { return []byte(harnessRepoCreateSchema) }
func (*harnessRepoCreateTool) Mode() string        { return HarnessToolSequential }
func (*harnessRepoCreateTool) Tier() string        { return HarnessToolTierWrite }

// Whether this device may make a repository of the person's. See HarnessToolAvailable.
func (self *harnessRepoCreateTool) Available(ctx context.Context) bool {
	setup, err := self.setup()
	if err != nil || setup.network == nil {
		return false
	}
	_, err = setup.member(gitHostActName)
	return err == nil
}

// The name that a call gives, by itself or as the repository's folder or address.
func harnessRepositoryName(text string) string {
	name := strings.TrimSpace(text)
	for _, prefix := range []string{evsPlaceRoot + "/", gitRemoteScheme} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			return strings.TrimSuffix(rest, "/")
		}
	}
	return name
}

func (self *harnessRepoCreateTool) Execute(ctx context.Context, callId string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	in := struct {
		Name string `json:"name"`
		Git  bool   `json:"git"`
	}{}
	if err := harnessToolArgs(args, &in); err != nil {
		return nil, err
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	setup, err := self.setup()
	if err != nil || self.harness.network == nil {
		return nil, ErrHarnessToolOff
	}
	create := &RepositoryCreate{Name: harnessRepositoryName(in.Name), Git: in.Git}
	if create.check() != nil || !gitRepositoryNameValid(create.Name, setup.settings) || !evsNameStands(create.Name) {
		return nil, fmt.Errorf("nothing was made: a repository can't be called %s. Its name is a word or a few, without a slash", harnessListedNames([]string{in.Name}))
	}
	for _, approvalId := range call.announcedApprovals {
		// the yes that this call waited for was used already, before the app ended
		if made, err := setup.repositoryNamed(ctx, "", gitRepositoryRequestKey(approvalId, call.parkedAction)); err == nil && made != nil && !made.Unfinished {
			return self.result(ctx, made, create.Name), nil
		}
	}
	for ; create.Attempt < repositoryCreateAttemptCount; create.Attempt += 1 {
		if folder, err := self.taken(ctx, setup, create.Name); err != nil {
			return nil, err
		} else if folder != "" {
			return nil, fmt.Errorf("nothing was made: there is a repository %s already. It is %s", create.Name, folder)
		}
		if limit := self.harness.settings.RepositoryAskCount; !call.Run().repositoriesAsked.admits(create, limit) {
			return nil, fmt.Errorf("nobody was asked: this session has asked for %d new repositories, and that is the most. Use one of those that there are", limit)
		}
		asked := *create
		action, err := NewRepositoryCreateAction(&asked)
		if err != nil {
			return nil, err
		}
		effect := &repositoryCreateEffect{setup: setup, create: &asked}
		outcome, err := call.Run().Authorize(ctx, &HarnessAuthorizeRequest{
			Kind: SidecarActionRepositoryCreate, Action: action, PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: effect,
		})
		switch {
		case errors.Is(err, ErrHarnessApprovalRefused), errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalCancelled):
			approvalId := Id{}
			if call.asked != nil {
				approvalId = call.asked.approvalId
			}
			text, isDone := self.answered(ctx, approvalId, action)
			if !isDone {
				return nil, fmt.Errorf("%w: %s", ErrHarnessApprovalRefused, text)
			}
			return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
		case err != nil:
			return nil, err
		case outcome != nil && !effect.ran && outcome.State != ApprovalOutcomeUncertain:
			// an earlier yes to the same words, whose repository isn't there any more
			continue
		case outcome != nil && outcome.State == ApprovalOutcomeDone:
			made, err := setup.repositoryNamed(ctx, create.Name, "")
			if err != nil {
				return nil, err
			}
			if made != nil {
				return self.result(ctx, made, create.Name), nil
			}
		case outcome != nil && outcome.State == ApprovalOutcomeNotDone && outcome.Err != nil:
			return nil, self.refusal(ctx, setup, create, outcome.Err)
		}
		return nil, fmt.Errorf("the repository %s isn't finished, though your person said yes. In your last message ask them to finish it: %s", create.Name, create.command())
	}
	return nil, fmt.Errorf("nobody was asked: this session asked for a repository %s too often", create.Name)
}

// The command by which the person makes the repository themselves.
func (self *RepositoryCreate) command() string {
	words := []string{"ur", "repo", "create", gitWord(self.Name)}
	if self.Git {
		words = append(words, "--git")
	}
	return strings.Join(words, " ")
}

// The folder of the repository that has the name, the person's or one that others share with them; "" for none.
func (self *harnessRepoCreateTool) taken(ctx context.Context, setup *GitHostSetup, name string) (string, error) {
	held, err := setup.repositoryNamed(ctx, name, "")
	if err != nil {
		return "", err
	}
	places := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now())
	if held != nil {
		if held.Unfinished {
			// a yes finishes it
			return "", nil
		}
		return places.Path(held.RepoId, ""), nil
	}
	repoId, err := places.RepoId(name)
	if err != nil {
		// no repository has it, or several do
		if errors.Is(err, ErrRepoNameUnknown) {
			return "", nil
		}
		return "", err
	}
	return places.Path(repoId, ""), nil
}

// The answer for a repository that was made for the agent, which had asked for the name asked.
func (self *harnessRepoCreateTool) result(ctx context.Context, made *GitRepositoryView, asked string) *HarnessToolResult {
	return &HarnessToolResult{Text: self.madeText(ctx, made, asked), Trust: HarnessToolTrusted}
}

func (self *harnessRepoCreateTool) madeText(ctx context.Context, made *GitRepositoryView, asked string) string {
	folder := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()).Path(made.RepoId, "")
	text := folder + " is there now, and empty. "
	if gitRepositoryKey(made.Name) != gitRepositoryKey(asked) {
		text = "Your person made it under another name than " + asked + ": " + text
	}
	if made.Git {
		return text + "It is for Git: in that folder write files, then git add, git commit and git push."
	}
	return text + "It holds files: what you write in that folder is saved at once."
}

// See harnessAnsweredTool.
func (self *harnessRepoCreateTool) answered(ctx context.Context, approvalId Id, action *StoredCanonicalAction) (string, bool) {
	create, err := (*RepositoryCreate)(nil), ErrCanonicalActionInvalid
	if action != nil {
		create, err = parseRepositoryCreate(action.Action.GetDeviceAction())
	}
	if err != nil {
		return "", false
	}
	if setup, err := self.setup(); err == nil {
		made, err := setup.repositoryNamed(ctx, "", gitRepositoryRequestKey(approvalId, action))
		if made == nil && err == nil {
			// made meanwhile, by the person or for another agent
			made, err = setup.repositoryNamed(ctx, create.Name, "")
		}
		if err == nil && made != nil && !made.Unfinished {
			return self.madeText(ctx, made, create.Name), true
		}
	}
	return "nothing was made: your person said no to a new repository " + create.Name + ". Don't ask for it again. Go on without it, and say in your last message what is left", false
}

// Why the yes made nothing.
func (self *harnessRepoCreateTool) refusal(ctx context.Context, setup *GitHostSetup, create *RepositoryCreate, err error) error {
	if errors.Is(err, ErrGitRepositoryTaken) {
		if folder, takenErr := self.taken(ctx, setup, create.Name); takenErr == nil && folder != "" {
			return fmt.Errorf("nothing was made: there is a repository %s by now. It is %s", create.Name, folder)
		}
	}
	reason := err.Error()
	if refusal := GitRepositoryRefusalOf(err); refusal != nil {
		reason = refusal.Message
	}
	return fmt.Errorf("nothing was made, though your person said yes: %s", reason)
}

// The key of a request for a repository, which the repository that answers it keeps: what the gate runs its effect under.
func gitRepositoryRequestKey(approvalId Id, action *StoredCanonicalAction) string {
	if action == nil {
		return ""
	}
	key := ApprovalEffectKey(approvalId, ApprovalActionId(approvalId, action.Bytes))
	return hex.EncodeToString(key[:])
}

// The one repository that a yes makes.
type repositoryCreateEffect struct {
	setup  *GitHostSetup
	create *RepositoryCreate
	// Whether the call ran it, rather than hearing how an earlier one ended.
	ran bool
}

// Makes the repository on this device, for the person who said yes. Asked again, it finds the one that it made.
func (self *repositoryCreateEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.ran = true
	request := hex.EncodeToString(effectKey)
	notDone := func(err error) error { return fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err) }
	made, err := self.setup.repositoryNamed(ctx, "", request)
	if err != nil {
		return nil, notDone(err)
	}
	if made == nil || made.Unfinished {
		made, err = self.setup.MakeRepository(ctx, &GitRepositoryMakeArgs{Confirmed: true, Name: self.create.Name, Git: self.create.Git, request: request})
	}
	switch {
	case errors.Is(err, ErrGitRepositoryUnfinished):
		return nil, err
	case err != nil:
		return nil, notDone(err)
	}
	return []byte(made.RepoId.String()), nil
}

// Where a reserved yes to a repository stands after a restart, by the person's list alone.
func (self *GitHostSetup) repositoryCreateLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	made, err := self.repositoryNamed(ctx, "", hex.EncodeToString(effectKey))
	switch {
	case err != nil:
		return nil, err
	case made == nil:
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	case made.Unfinished:
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(made.RepoId.String())}, nil
}

// Makes the repository that an agent asks for in its person's own way: under the name they give, "" for the one asked
// for, for Git or for files, and shown to the team if they want. The request ends with it, and the agent hears what was
// made. The person's own act, as MakeRepository is.
func (self *Sidecar) MakeAskedRepository(ctx context.Context, approvalId Id, args *GitRepositoryMakeArgs) (*GitRepositoryView, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrGitHostUnconfirmed
	}
	setup, err := self.GitHostSetup()
	if err != nil {
		return nil, err
	}
	approver, err := self.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	waiting, err := approver.find(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	action := waiting.Request.Action
	if SidecarActionKind(action.Action.GetKind()) != SidecarActionRepositoryCreate {
		return nil, ErrSidecarApprovalUnknown
	}
	create, err := parseRepositoryCreate(action.Action.GetDeviceAction())
	if err != nil {
		return nil, err
	}
	asked := *args
	asked.Name, asked.request = cmp.Or(strings.TrimSpace(args.Name), create.Name), gitRepositoryRequestKey(approvalId, action)
	made, err := setup.MakeRepository(ctx, &asked)
	if err != nil {
		return made, err
	}
	if err := approver.Cancel(ctx, approvalId, SidecarActConfirmed); err != nil && ctx.Err() == nil {
		// it lapses by itself, and a yes to it still makes nothing but what it says
		self.log.Warningf("[git]a request for a repository that its person made in their own way was not withdrawn")
	}
	return made, nil
}

// Takes back the requests for a repository of that name that this device's person can answer, once there is one: each
// agent that waits hears that it is there. request is the one that made it, which ends by itself. What can't be taken back
// waits on, and a yes to it makes nothing.
func (self *Sidecar) withdrawRepositoryCreates(ctx context.Context, name string, request string) {
	approver, err := self.ApprovalApprover()
	if err == nil {
		err = approver.cancelRepositoryCreates(ctx, name, request)
	}
	if err != nil && ctx.Err() == nil {
		// a repository's name may be in the error, so it is not said (I-13)
		self.log.Warningf("[git]a request for a repository that was made since was not withdrawn")
	}
}

// See withdrawRepositoryCreates.
func (self *ApprovalApprover) cancelRepositoryCreates(ctx context.Context, name string, request string) error {
	if _, _, _, err := self.standing(); err != nil {
		return err
	}
	pending, err := self.log.Pending(ctx)
	if err != nil {
		return err
	}
	errs := []error{}
	for _, waiting := range pending {
		if waiting.Request == nil || SidecarActionKind(waiting.Request.Action.Action.GetKind()) != SidecarActionRepositoryCreate {
			continue
		}
		approvalId := waiting.Request.ApprovalId()
		create, err := parseRepositoryCreate(waiting.Request.Action.Action.GetDeviceAction())
		if err != nil || gitRepositoryKey(create.Name) != gitRepositoryKey(name) || gitRepositoryRequestKey(approvalId, waiting.Request.Action) == request {
			continue
		}
		if err := self.Cancel(ctx, approvalId, SidecarActConfirmed); !errors.Is(err, ErrSidecarApprovalNotEligible) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
