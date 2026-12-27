//go:build !ios_extension && !sidecar_http

// What a scan reads of a repository's host (DESIGN-COMPUTE §36.7's pushed and merged, §36.8's hosts): its branch heads,
// and the person's own pull requests, each with what it waits on, what it merged as, or who closed it.
//
//	whose     a pull request of the connection's own account, from a branch of this repository: never another person's,
//	          and never a fork's branch that shares a name with one of the person's; where the service lets the
//	          connection read no account, one the person's threads already name
//	waits     on the person: a draft, changes asked for, a check that failed, or nothing left but the merge; on a
//	          reviewer: a review asked for and not given, or a merge the host still blocks; on CI: checks still going
//	closed    who closed one unmerged is asked only for a pull request a counted thread names, once per scan
//	bounds    the newest pull requests by change and the first pages of heads; heads past them leave the
//	          remote-tracking refs standing for the rest
//	away      a host out of reach is no evidence: the scan goes on as it does with no connection

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The states a review leaves a pull request in, as a host's API names them.
const (
	threadHostReviewApproved         = "APPROVED"
	threadHostReviewChangesRequested = "CHANGES_REQUESTED"
	// Forgejo's word for changes requested
	threadHostReviewRejected  = "REQUEST_CHANGES"
	threadHostReviewDismissed = "DISMISSED"
)

// One side of a pull request.
type threadHostSide struct {
	Ref  string          `json:"ref"`
	Sha  string          `json:"sha"`
	Repo *threadHostView `json:"repo"`
}

// A pull request as a host's lists give one; Mergeable only as its own page does.
type threadHostPull struct {
	Number             int                 `json:"number"`
	Title              string              `json:"title"`
	State              string              `json:"state"`
	Draft              bool                `json:"draft"`
	User               *threadHostAccount  `json:"user"`
	Head               threadHostSide      `json:"head"`
	Base               threadHostSide      `json:"base"`
	MergedAt           *time.Time          `json:"merged_at"`
	MergeCommitSha     string              `json:"merge_commit_sha"`
	UpdatedAt          time.Time           `json:"updated_at"`
	RequestedReviewers []threadHostAccount `json:"requested_reviewers"`
	MergeableState     string              `json:"mergeable_state"`
}

// A pull request's number in a repository, however a thread names it: "#12", "acme/api#12", or its address.
func threadPullNumber(pull string) string {
	digits := pull[strings.LastIndexAny(pull, "#/")+1:]
	if number, err := strconv.Atoi(digits); err != nil || number <= 0 {
		return ""
	}
	return digits
}

var _ ThreadRepositoryReader = (*harnessSidecarThreads)(nil)

// The scan's fresh evidence of repository (ThreadRepositoryReader): nil with no connection to its host, or while the
// host does not answer.
func (self *harnessSidecarThreads) ThreadRepository(ctx context.Context, repository string) (string, *ThreadRemoteSnapshot, error) {
	if self.hosts == nil {
		return "", nil, nil
	}
	readCtx, cancel := context.WithTimeout(ctx, self.settings.HostReadTimeout)
	defer cancel()
	snapshot, err := self.hostSnapshot(readCtx, repository)
	if ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	if err != nil {
		self.sidecar.log.Warningf("[harness]a repository's host did not answer the check, which goes by the last fetch: %s", ServiceErrorCodeOf(err))
		return "", nil, nil
	}
	return "", snapshot, nil
}

// repository's heads and pull requests on its host, nil with no connection to it.
func (self *harnessSidecarThreads) hostSnapshot(ctx context.Context, repository string) (*ThreadRemoteSnapshot, error) {
	host, view, err := self.hosts.repository(ctx, repository, self.settings.Scan)
	if host == nil || err != nil {
		return nil, err
	}
	// the branches and the pull requests the person's own threads name here
	versions, err := self.List(ctx)
	if versions == nil && err != nil {
		return nil, err
	}
	threads := []*Thread{}
	for _, version := range versions {
		if threadRepositoryKey(version.Thread.Where.Repository) == threadRepositoryKey(repository) {
			threads = append(threads, version.Thread)
		}
	}
	return host.snapshot(ctx, view, threads, self.settings)
}

// The repository's heads and pull requests, view being what the host said of it and threads the person's own there.
func (self *threadHost) snapshot(ctx context.Context, view *threadHostView, threads []*Thread, settings *ThreadSettings) (*ThreadRemoteSnapshot, error) {
	snapshot := &ThreadRemoteSnapshot{Repository: self.Name, DefaultBranch: view.DefaultBranch, Heads: map[string]EvsGitOid{}, PushedByMember: map[string]bool{}}
	for page := 1; ; page += 1 {
		branches := []struct {
			Name   string `json:"name"`
			Commit struct {
				Sha string `json:"sha"`
				// Forgejo's name for it
				Id string `json:"id"`
			} `json:"commit"`
		}{}
		more, err := self.Get(ctx, "/branches", threadHostPage(page, settings.HostPageCount), &branches)
		if err != nil {
			return nil, err
		}
		for _, branch := range branches {
			sha := branch.Commit.Sha
			if sha == "" {
				sha = branch.Commit.Id
			}
			oid, err := evsGitOidDecodeHex([]byte(sha))
			if err != nil {
				return nil, fmt.Errorf("%w: a branch with no commit", ErrThreadInvalid)
			}
			snapshot.Heads[branch.Name] = oid
		}
		if !more {
			break
		}
		if settings.HostHeadPageCount <= page {
			snapshot.HeadsCut = true
			break
		}
	}

	numbers := map[string]bool{}
	for _, thread := range threads {
		if thread.Kind != ThreadKindWork || !thread.State.Counted() {
			continue
		}
		if thread.Where.Branch != "" {
			snapshot.PushedByMember[thread.Where.Branch] = true
		}
		if number := threadPullNumber(thread.Where.PullRequest); number != "" {
			numbers[number] = true
		}
	}
	waits := 0
	for page := 1; page <= settings.HostPullPageCount; page += 1 {
		pulls := []*threadHostPull{}
		query := threadHostPage(page, settings.HostPageCount)
		query.Set("state", "all")
		query.Set("sort", self.updatedFirst())
		query.Set("direction", "desc")
		more, err := self.Get(ctx, "/pulls", query, &pulls)
		if err != nil {
			return nil, err
		}
		for _, pull := range pulls {
			read, err := self.pull(ctx, pull, numbers, snapshot.PushedByMember, &waits, settings)
			if err != nil {
				return nil, err
			}
			if read != nil {
				snapshot.PullRequests = append(snapshot.PullRequests, *read)
			}
		}
		if !more {
			break
		}
	}
	return snapshot, nil
}

// The host's word for a list of pull requests by their last change, the newest first.
func (self *threadHost) updatedFirst() string {
	if self.checkRuns {
		return "updated"
	}
	return "recentupdate"
}

// A list's page as both dialects ask for one.
func threadHostPage(page int, count int) url.Values {
	return url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(count)}, "limit": {strconv.Itoa(count)}}
}

// One pull request as the scan judges by it, nil for one that is not the person's to see among their threads. numbers and
// branches are what the person's counted threads name; waits counts the open ones asked about.
func (self *threadHost) pull(ctx context.Context, pull *threadHostPull, numbers map[string]bool, branches map[string]bool, waits *int, settings *ThreadSettings) (*ThreadPullRequest, error) {
	number := strconv.Itoa(pull.Number)
	mine := pull.User != nil && strings.EqualFold(pull.User.Login, self.Login)
	if self.Login == "" {
		// a service that lets the connection read no account: what the person's threads name is theirs
		mine = numbers[number] || branches[pull.Head.Ref]
	}
	// a branch of this repository, not a fork's of the same name; a forge drops the side of a deleted fork
	if pull.Head.Repo == nil || !strings.EqualFold(pull.Head.Repo.FullName, self.Name) || pull.Head.Ref == "" {
		return nil, nil
	}
	tip, err := evsGitOidDecodeHex([]byte(pull.Head.Sha))
	if err != nil {
		return nil, fmt.Errorf("%w: a pull request with no head", ErrThreadInvalid)
	}
	read := &ThreadPullRequest{Id: "#" + number, Title: pull.Title, Branch: pull.Head.Ref, Base: pull.Base.Ref, Tip: tip, ActivityMillis: pull.UpdatedAt.UnixMilli()}
	switch {
	case pull.MergedAt != nil:
		read.Merged = true
		if commit, err := evsGitOidDecodeHex([]byte(pull.MergeCommitSha)); err == nil {
			read.MergeCommit = &commit
		}
	case pull.State == "closed":
		if !mine && !numbers[number] {
			return nil, nil
		}
		read.Closed, read.By = true, ThreadCloserUnknown
		if !numbers[number] && !branches[pull.Head.Ref] {
			break
		}
		issue := struct {
			ClosedBy *threadHostAccount `json:"closed_by"`
		}{}
		if _, err := self.Get(ctx, "/issues/"+number, nil, &issue); err != nil {
			if threadHostRefused(err) {
				break
			}
			return nil, err
		}
		if closer := issue.ClosedBy; closer != nil && closer.Login != "" {
			read.Who = closer.Login
			switch {
			case strings.EqualFold(closer.Login, self.Login):
				read.By = ThreadCloserPerson
			case closer.Type == "Bot" || strings.HasSuffix(closer.Login, "[bot]"):
				read.By = ThreadCloserBot
			default:
				read.By = ThreadCloserSomeoneElse
			}
		}
	default:
		if !mine {
			return nil, nil
		}
		read.WaitsOn, read.Next = ThreadWaitsOnPerson, "review the pull request"
		if *waits < settings.HostOpenPullCount {
			*waits += 1
			if read.WaitsOn, read.Next, err = self.waits(ctx, pull, settings); err != nil {
				return nil, err
			}
		}
	}
	return read, nil
}

// Whose move an open pull request is (§36.5's waits on), and the next step.
func (self *threadHost) waits(ctx context.Context, pull *threadHostPull, settings *ThreadSettings) (ThreadWaitsOn, string, error) {
	if pull.Draft {
		return ThreadWaitsOnPerson, "finish the draft pull request", nil
	}
	path := "/pulls/" + strconv.Itoa(pull.Number)
	reviews := []struct {
		User  *threadHostAccount `json:"user"`
		State string             `json:"state"`
	}{}
	if _, err := self.Get(ctx, path+"/reviews", threadHostPage(1, settings.HostPageCount), &reviews); err != nil && !threadHostRefused(err) {
		return 0, "", err
	}
	// each reviewer's last word, a comment alone being none
	last := map[string]string{}
	for _, review := range reviews {
		if review.User == nil {
			continue
		}
		switch review.State {
		case threadHostReviewApproved, threadHostReviewChangesRequested, threadHostReviewRejected, threadHostReviewDismissed:
			last[review.User.Login] = review.State
		}
	}
	asked := []string{}
	for _, reviewer := range pull.RequestedReviewers {
		asked = append(asked, reviewer.Login)
	}
	for login, state := range last {
		// one asked again since is waited for
		if (state == threadHostReviewChangesRequested || state == threadHostReviewRejected) && !slices.Contains(asked, login) {
			return ThreadWaitsOnPerson, "answer the review", nil
		}
	}
	failed, going, err := self.checks(ctx, pull.Head.Sha, settings)
	if err != nil {
		return 0, "", err
	}
	switch {
	case failed:
		return ThreadWaitsOnPerson, "fix the failed checks", nil
	case 0 < len(asked):
		return ThreadWaitsOnReviewer, "wait for the review", nil
	case going:
		return ThreadWaitsOnCi, "wait for the checks", nil
	}
	whole := &threadHostPull{}
	if _, err := self.Get(ctx, path, nil, whole); err != nil && !threadHostRefused(err) {
		return 0, "", err
	}
	if whole.MergeableState == "blocked" {
		return ThreadWaitsOnReviewer, "wait for a review", nil
	}
	return ThreadWaitsOnPerson, "merge the pull request", nil
}

// Whether a check of commit failed, and whether one is still going: its statuses, and its check runs where the host has
// them.
func (self *threadHost) checks(ctx context.Context, commit string, settings *ThreadSettings) (bool, bool, error) {
	failed, going := false, false
	statuses := struct {
		Statuses []struct {
			State string `json:"state"`
			// Forgejo's name for it
			Status string `json:"status"`
		} `json:"statuses"`
	}{}
	if _, err := self.Get(ctx, "/commits/"+commit+"/status", threadHostPage(1, settings.HostPageCount), &statuses); err != nil && !threadHostRefused(err) {
		return false, false, err
	}
	for _, status := range statuses.Statuses {
		switch cmp.Or(status.State, status.Status) {
		case "failure", "error":
			failed = true
		case "pending":
			going = true
		}
	}
	if !self.checkRuns {
		return failed, going, nil
	}
	runs := struct {
		CheckRuns []struct {
			Status     string `json:"status"`
			Conclusion string `json:"conclusion"`
		} `json:"check_runs"`
	}{}
	if _, err := self.Get(ctx, "/commits/"+commit+"/check-runs", threadHostPage(1, settings.HostPageCount), &runs); err != nil && !threadHostRefused(err) {
		return false, false, err
	}
	for _, run := range runs.CheckRuns {
		switch {
		case run.Status != "completed":
			going = true
		case !slices.Contains([]string{"success", "neutral", "skipped"}, run.Conclusion):
			failed = true
		}
	}
	return failed, going, nil
}
