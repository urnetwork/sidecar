//go:build !js

// The API's pull request, check and CI calls (git_host_api.go) over git_host_pulls.go and git_host_ci.go.

package computetest

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The prefix a forge that has no draft flag marks one with.
const fakeGitDraftPrefix = "WIP: "

func (self *FakeGitHost) pullRoutes(handle fakeGitHandle, at fakeGitAt, site *FakeGitSite) {
	const pulls = "/repos/{owner}/{repo}/pulls"
	reads := fakeGitReadsPulls
	// what a call may change is judged with the change: an author may change their own without the right to push
	writes := fakeGitNeed{role: FakeGitRoleRead, permission: "pull_requests:write"}
	numbered := func(serve func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull)) func(call *fakeGitCall, repository *fakeGitRepository) {
		return func(call *fakeGitCall, repository *fakeGitRepository) {
			number, _ := strconv.Atoi(call.r.PathValue("number"))
			pull := call.host.pullNumbered(repository, number)
			if pull == nil {
				call.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
				return
			}
			serve(call, repository, pull)
		}
	}
	handle("GET", pulls, "pulls", at(reads, (*fakeGitCall).servePulls))
	handle("POST", pulls, "pulls.create", at(writes, (*fakeGitCall).serveCreatePull))
	handle("GET", pulls+"/{number}", "pulls.read", at(reads, numbered((*fakeGitCall).servePull)))
	handle("PATCH", pulls+"/{number}", "pulls.change", at(writes, numbered((*fakeGitCall).serveChangePull)))
	handle("GET", pulls+"/{number}/files", "pulls.read", at(reads, numbered((*fakeGitCall).servePullFiles)))
	handle("GET", pulls+"/{number}/commits", "pulls.read", at(reads, numbered((*fakeGitCall).servePullCommits)))
	handle("GET", pulls+"/{number}/merge", "pulls.read", at(reads, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		if !call.host.pullView(repository, pull).Merged {
			call.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
			return
		}
		call.w.WriteHeader(http.StatusNoContent)
	})))
	merges := fakeGitNeed{role: FakeGitRoleRead, permission: "contents:write"}
	method := http.MethodPut
	if site.Dialect == FakeGitForgejo {
		method = http.MethodPost
	}
	handle(method, pulls+"/{number}/merge", "pulls.merge", at(merges, numbered((*fakeGitCall).serveMergePull)))
	handle("PUT", pulls+"/{number}/update-branch", "pulls.update", at(merges, numbered((*fakeGitCall).serveUpdatePull)))
	handle("GET", pulls+"/{number}/reviews", "reviews", at(reads, numbered((*fakeGitCall).serveReviews)))
	handle("POST", pulls+"/{number}/reviews", "reviews.create", at(writes, numbered((*fakeGitCall).serveCreateReview)))
	handle("GET", pulls+"/{number}/comments", "comments", at(reads, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.serveComments(repository, pull, true)
	})))
	handle("POST", pulls+"/{number}/comments", "comments.create", at(writes, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.serveCreateComment(repository, pull, true)
	})))
	handle("GET", pulls+"/{number}/requested_reviewers", "reviewers", at(reads, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.json(http.StatusOK, map[string]any{"users": call.accounts(call.host.pullView(repository, pull).RequestedReviewers), "teams": []any{}})
	})))
	handle("POST", pulls+"/{number}/requested_reviewers", "reviewers.change", at(writes, numbered((*fakeGitCall).serveChangeReviewers)))
	handle("DELETE", pulls+"/{number}/requested_reviewers", "reviewers.change", at(writes, numbered((*fakeGitCall).serveChangeReviewers)))
	const issues = "/repos/{owner}/{repo}/issues"
	handle("GET", issues+"/{number}", "issues.read", at(reads, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.json(http.StatusOK, call.issueObject(repository, pull))
	})))
	handle("GET", issues+"/{number}/comments", "comments", at(reads, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.serveComments(repository, pull, false)
	})))
	handle("POST", issues+"/{number}/comments", "comments.create", at(writes, numbered(func(call *fakeGitCall, repository *fakeGitRepository, pull *fakeGitPull) {
		call.serveCreateComment(repository, pull, false)
	})))
}

func (self *fakeGitCall) accounts(logins []string) []map[string]any {
	accounts := []map[string]any{}
	for _, login := range logins {
		accounts = append(accounts, self.account(login))
	}
	return accounts
}

// A pull request as the lists give one; whole adds what only its own page says.
func (self *fakeGitCall) pullObject(repository *fakeGitRepository, pull *fakeGitPull, whole bool) (map[string]any, error) {
	view := self.host.pullView(repository, pull)
	inner := self.repositoryObject(repository)
	fullName := view.Repository
	owner, _, _ := strings.Cut(fullName, "/")
	side := func(branch string, commit string) map[string]any {
		return map[string]any{"ref": branch, "sha": commit, "label": owner + ":" + branch, "repo": inner, "user": inner["owner"]}
	}
	state := "closed"
	if view.Open {
		state = "open"
	}
	title := view.Title
	if self.site.Dialect == FakeGitForgejo && view.Draft {
		title = fakeGitDraftPrefix + title
	}
	url := fmt.Sprintf("%s/repos/%s/pulls/%d", self.site.apiBase(), fullName, view.Number)
	object := map[string]any{
		"id": pull.id, "node_id": fmt.Sprintf("PR_%d", pull.id), "number": view.Number, "state": state, "title": title, "body": view.Body,
		"draft": view.Draft, "locked": false, "user": fakeGitOrNull(self.account(view.Author)), "head": side(view.Head, view.HeadCommit), "base": side(view.Base, view.BaseCommit),
		"url": url, "html_url": fmt.Sprintf("%s/%s/pull/%d", self.site.webBase(), fullName, view.Number),
		"created_at": fakeGitTime(view.CreatedAt), "updated_at": fakeGitTime(view.UpdatedAt), "closed_at": fakeGitTime(view.ClosedAt), "merged_at": fakeGitTime(view.MergedAt),
		"requested_reviewers": self.accounts(view.RequestedReviewers), "requested_teams": []any{}, "merge_commit_sha": nil,
	}
	if view.MergeCommit != "" {
		object["merge_commit_sha"] = view.MergeCommit
	}
	if self.site.Dialect == FakeGitForgejo {
		object["merged"], object["merged_by"] = view.Merged, fakeGitOrNull(self.account(view.MergedBy))
	}
	if !whole {
		return object, nil
	}
	ctx := self.r.Context()
	judged, err := self.host.mergeable(ctx, repository, view)
	if err != nil {
		return nil, err
	}
	commits, files, err := self.pullContents(repository, view)
	if err != nil {
		return nil, err
	}
	additions, deletions := 0, 0
	for _, file := range files {
		additions += file.additions
		deletions += file.deletions
	}
	lines := 0
	for _, comment := range view.Comments {
		if comment.Path != "" {
			lines += 1
		}
	}
	object["merged"], object["merged_by"] = view.Merged, fakeGitOrNull(self.account(view.MergedBy))
	object["mergeable"], object["mergeable_state"] = judged.mergeable, judged.state
	object["commits"], object["changed_files"], object["additions"], object["deletions"] = len(commits), len(files), additions, deletions
	object["comments"], object["review_comments"] = len(view.Comments)-lines, lines
	return object, nil
}

// What a pull request is measured against, and the commit its head left that at: its base, or once it merged, where it
// left it.
func (self *fakeGitCall) pullBase(repository *fakeGitRepository, view *FakeGitPull) (string, string, error) {
	base := view.BaseCommit
	if view.Merged {
		base = view.mergeBase
	}
	meet, err := self.host.mergeBase(self.r.Context(), repository, base, view.HeadCommit)
	return base, meet, err
}

// A pull request's commits, oldest first, and files.
func (self *fakeGitCall) pullContents(repository *fakeGitRepository, view *FakeGitPull) ([]*FakeGitCommit, []*fakeGitFileChange, error) {
	ctx := self.r.Context()
	base, meet, err := self.pullBase(repository, view)
	if err != nil {
		return nil, nil, err
	}
	commits, err := self.host.commits(ctx, repository, 0, view.HeadCommit, "^"+base)
	if err != nil {
		return nil, nil, err
	}
	slices.Reverse(commits)
	files, err := self.host.changes(ctx, repository, meet, view.HeadCommit)
	return commits, files, err
}

func (self *fakeGitCall) servePulls(repository *fakeGitRepository) {
	query := self.r.URL.Query()
	state := query.Get("state")
	if state == "" {
		state = "open"
	}
	head := query.Get("head")
	if _, branch, ok := strings.Cut(head, ":"); ok {
		head = branch
	}
	pulls := func() []*fakeGitPull {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		pulls := []*fakeGitPull{}
		for _, pull := range slices.Backward(repository.pulls) {
			if (state == "all" || pull.pull.Open == (state == "open")) && (head == "" || pull.pull.Head == head) && (query.Get("base") == "" || pull.pull.Base == query.Get("base")) {
				pulls = append(pulls, pull)
			}
		}
		if query.Get("sort") == "updated" {
			slices.SortStableFunc(pulls, func(a *fakeGitPull, b *fakeGitPull) int { return b.pull.UpdatedAt.Compare(a.pull.UpdatedAt) })
		}
		if query.Get("direction") == "asc" {
			slices.Reverse(pulls)
		}
		return pulls
	}()
	self.jsonPulls(repository, fakeGitPage(self, pulls))
}

func (self *fakeGitCall) jsonPulls(repository *fakeGitRepository, pulls []*fakeGitPull) {
	listed := []map[string]any{}
	for _, pull := range pulls {
		object, err := self.pullObject(repository, pull, false)
		if err != nil {
			self.refuseError(err)
			return
		}
		listed = append(listed, object)
	}
	self.json(http.StatusOK, listed)
}

func (self *fakeGitCall) jsonPull(status int, repository *fakeGitRepository, pull *fakeGitPull) {
	object, err := self.pullObject(repository, pull, true)
	if err != nil {
		self.refuseError(err)
		return
	}
	self.json(status, object)
}

func (self *fakeGitCall) servePull(repository *fakeGitRepository, pull *fakeGitPull) {
	if strings.Contains(self.r.Header.Get("Accept"), "diff") {
		view := self.host.pullView(repository, pull)
		_, meet, err := self.pullBase(repository, view)
		if err != nil {
			self.refuseError(err)
			return
		}
		diff, err := self.host.git(self.r.Context(), repository, nil, "diff", "--no-ext-diff", "--no-textconv", "-M", meet, view.HeadCommit, "--")
		if err != nil {
			self.refuseError(err)
			return
		}
		self.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		self.w.Write(diff)
		return
	}
	self.jsonPull(http.StatusOK, repository, pull)
}

func (self *fakeGitCall) serveCreatePull(repository *fakeGitRepository) {
	var body struct {
		Title string `json:"title"`
		Body  string `json:"body"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Draft bool   `json:"draft"`
	}
	if !self.decode(&body) {
		return
	}
	if self.site.Dialect == FakeGitForgejo {
		// this forge has no draft flag, only the title's prefix
		body.Title, body.Draft = strings.CutPrefix(body.Title, fakeGitDraftPrefix)
	}
	if body.Base == "" {
		self.refuse(&FakeGitRefusal{Status: http.StatusUnprocessableEntity, Message: "Validation Failed", Errors: []map[string]any{{"resource": "PullRequest", "field": "base", "code": "missing_field"}}})
		return
	}
	pull, refusal := self.host.openPull(self.r.Context(), repository, self.principal, &FakeGitPullArgs{
		Title: body.Title, Body: body.Body, Head: body.Head, Base: body.Base, Draft: body.Draft,
	})
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.jsonPull(http.StatusCreated, repository, pull)
}

func (self *fakeGitCall) serveChangePull(repository *fakeGitRepository, pull *fakeGitPull) {
	var body struct {
		Title *string `json:"title"`
		Body  *string `json:"body"`
		State *string `json:"state"`
		Base  *string `json:"base"`
	}
	if !self.decode(&body) {
		return
	}
	if body.Base != nil && *body.Base != self.host.pullView(repository, pull).Base {
		self.serveUnscripted()
		return
	}
	state := ""
	if body.State != nil {
		state = *body.State
	}
	change := func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		switch state {
		case "", "open":
		case "closed":
			fakeGitClose(self.principal.login)(pull, now)
		default:
			return fakeGitInvalid("PullRequest", "a state of %q", state)
		}
		if body.Title != nil {
			title, draft := *body.Title, pull.Draft
			if self.site.Dialect == FakeGitForgejo {
				title, draft = strings.CutPrefix(title, fakeGitDraftPrefix)
			}
			if title == "" {
				return fakeGitInvalid("PullRequest", "title is missing")
			}
			pull.Title, pull.Draft = title, draft
		}
		if body.Body != nil {
			pull.Body = *body.Body
		}
		return nil
	}
	var refusal *FakeGitRefusal
	if state == "open" && !self.host.pullView(repository, pull).Open {
		refusal = self.host.reopenPull(self.r.Context(), repository, self.principal, pull, change)
	} else {
		refusal = self.host.changePull(repository, self.principal, pull, change)
	}
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.jsonPull(http.StatusOK, repository, pull)
}

func (self *fakeGitCall) servePullFiles(repository *fakeGitRepository, pull *fakeGitPull) {
	view := self.host.pullView(repository, pull)
	_, changes, err := self.pullContents(repository, view)
	if err != nil {
		self.refuseError(err)
		return
	}
	files := []map[string]any{}
	for _, change := range fakeGitPage(self, changes) {
		file := map[string]any{
			"filename": change.path, "status": change.status, "additions": change.additions, "deletions": change.deletions,
			"changes": change.additions + change.deletions, "sha": change.object,
		}
		if change.previous != "" {
			file["previous_filename"] = change.previous
		}
		if change.patch != "" {
			file["patch"] = change.patch
		}
		files = append(files, file)
	}
	self.json(http.StatusOK, files)
}

func (self *fakeGitCall) servePullCommits(repository *fakeGitRepository, pull *fakeGitPull) {
	commits, _, err := self.pullContents(repository, self.host.pullView(repository, pull))
	if err != nil {
		self.refuseError(err)
		return
	}
	self.json(http.StatusOK, self.commitObjects(repository, fakeGitPage(self, commits)))
}

func (self *fakeGitCall) serveMergePull(repository *fakeGitRepository, pull *fakeGitPull) {
	var body struct {
		// GitHub's, then Forgejo's
		Method        FakeGitMergeMethod `json:"merge_method"`
		Sha           string             `json:"sha"`
		CommitTitle   string             `json:"commit_title"`
		CommitMessage string             `json:"commit_message"`
		Do            FakeGitMergeMethod `json:"Do"`
		HeadCommit    string             `json:"head_commit_id"`
		MergeTitle    string             `json:"MergeTitleField"`
		MergeMessage  string             `json:"MergeMessageField"`
	}
	if !self.decode(&body) {
		return
	}
	args := &FakeGitMergeArgs{Method: body.Method, HeadCommit: body.Sha, Title: body.CommitTitle, Message: body.CommitMessage}
	if self.site.Dialect == FakeGitForgejo {
		args = &FakeGitMergeArgs{Method: body.Do, HeadCommit: body.HeadCommit, Title: body.MergeTitle, Message: body.MergeMessage}
	}
	commit, refusal := self.host.mergePull(self.r.Context(), repository, self.principal, pull, args)
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	if self.site.Dialect == FakeGitForgejo {
		self.w.WriteHeader(http.StatusOK)
		return
	}
	self.json(http.StatusOK, map[string]any{"sha": commit, "merged": true, "message": "Pull Request successfully merged"})
}

func (self *fakeGitCall) serveUpdatePull(repository *fakeGitRepository, pull *fakeGitPull) {
	var body struct {
		Expected string `json:"expected_head_sha"`
	}
	if !self.decode(&body) {
		return
	}
	if _, refusal := self.host.updatePull(self.r.Context(), repository, self.principal, pull, body.Expected); refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.json(http.StatusAccepted, map[string]any{"message": "Updating pull request branch."})
}

func (self *fakeGitCall) reviewObject(review *FakeGitReview) map[string]any {
	return map[string]any{
		"id": review.Id, "user": fakeGitOrNull(self.account(review.Login)), "state": review.State, "body": review.Body, "commit_id": review.Commit, "submitted_at": fakeGitTime(review.At),
	}
}

func (self *fakeGitCall) serveReviews(repository *fakeGitRepository, pull *fakeGitPull) {
	listed := []map[string]any{}
	for _, review := range self.host.pullView(repository, pull).Reviews {
		listed = append(listed, self.reviewObject(review))
	}
	self.json(http.StatusOK, fakeGitPage(self, listed))
}

func (self *fakeGitCall) serveCreateReview(repository *fakeGitRepository, pull *fakeGitPull) {
	var body struct {
		Event    string `json:"event"`
		Body     string `json:"body"`
		Comments []struct {
			Path string `json:"path"`
			Line int    `json:"line"`
			Body string `json:"body"`
		} `json:"comments"`
	}
	if !self.decode(&body) {
		return
	}
	state := map[string]FakeGitReviewState{
		"APPROVE": FakeGitReviewApproved, "APPROVED": FakeGitReviewApproved, "REQUEST_CHANGES": FakeGitReviewChangesRequested, "COMMENT": FakeGitReviewCommented,
	}[body.Event]
	if state == "" {
		self.serveUnscripted()
		return
	}
	// the review and its comments are taken together or not at all
	for _, comment := range body.Comments {
		if comment.Path == "" || comment.Line <= 0 || comment.Body == "" {
			self.refuse(fakeGitInvalid("PullRequestReviewComment", "path, line or body is missing"))
			return
		}
	}
	review, refusal := self.host.reviewPull(repository, self.principal, pull, state, body.Body)
	for _, comment := range body.Comments {
		if refusal == nil {
			_, refusal = self.host.commentPull(repository, self.principal, pull, &FakeGitComment{Body: comment.Body, Path: comment.Path, Line: comment.Line})
		}
	}
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.json(http.StatusOK, self.reviewObject(review))
}

func (self *fakeGitCall) commentObject(comment *FakeGitComment) map[string]any {
	object := map[string]any{
		"id": comment.Id, "user": fakeGitOrNull(self.account(comment.Login)), "body": comment.Body, "created_at": fakeGitTime(comment.At), "updated_at": fakeGitTime(comment.At),
	}
	if comment.Path != "" {
		object["path"], object["line"] = comment.Path, comment.Line
	}
	return object
}

func (self *fakeGitCall) serveComments(repository *fakeGitRepository, pull *fakeGitPull, lines bool) {
	listed := []map[string]any{}
	for _, comment := range self.host.pullView(repository, pull).Comments {
		if (comment.Path != "") == lines {
			listed = append(listed, self.commentObject(comment))
		}
	}
	self.json(http.StatusOK, fakeGitPage(self, listed))
}

func (self *fakeGitCall) serveCreateComment(repository *fakeGitRepository, pull *fakeGitPull, line bool) {
	var body struct {
		Body string `json:"body"`
		Path string `json:"path"`
		Line int    `json:"line"`
	}
	if !self.decode(&body) {
		return
	}
	comment := &FakeGitComment{Body: body.Body}
	if line {
		if body.Path == "" || body.Line <= 0 {
			self.refuse(fakeGitInvalid("PullRequestReviewComment", "path and line are missing"))
			return
		}
		comment.Path, comment.Line = body.Path, body.Line
	}
	comment, refusal := self.host.commentPull(repository, self.principal, pull, comment)
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.json(http.StatusCreated, self.commentObject(comment))
}

func (self *fakeGitCall) serveChangeReviewers(repository *fakeGitRepository, pull *fakeGitPull) {
	var body struct {
		Reviewers []string `json:"reviewers"`
	}
	if !self.decode(&body) {
		return
	}
	status := http.StatusCreated
	refusal := self.host.changePull(repository, self.principal, pull, func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
		if self.r.Method == http.MethodDelete {
			status = http.StatusOK
			pull.RequestedReviewers = slices.DeleteFunc(pull.RequestedReviewers, func(login string) bool { return slices.Contains(body.Reviewers, login) })
			return nil
		}
		return self.host.requestReviewWithLock(pull, body.Reviewers)
	})
	if refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.jsonPull(status, repository, pull)
}

// A pull request as an issue, whose closed_by the pull request's own object lacks.
func (self *fakeGitCall) issueObject(repository *fakeGitRepository, pull *fakeGitPull) map[string]any {
	view := self.host.pullView(repository, pull)
	state, reason := "closed", any(nil)
	if view.Open {
		state = "open"
	}
	return map[string]any{
		"id": pull.id, "number": view.Number, "state": state, "state_reason": reason, "title": view.Title, "body": view.Body,
		"user": fakeGitOrNull(self.account(view.Author)), "closed_by": fakeGitOrNull(self.account(view.ClosedBy)), "closed_at": fakeGitTime(view.ClosedAt),
		"created_at": fakeGitTime(view.CreatedAt), "updated_at": fakeGitTime(view.UpdatedAt),
		"pull_request": map[string]any{"url": fmt.Sprintf("%s/repos/%s/pulls/%d", self.site.apiBase(), view.Repository, view.Number), "merged_at": fakeGitTime(view.MergedAt)},
	}
}

// The pull requests whose head or merge a commit is.
func (self *fakeGitCall) serveCommitPulls(repository *fakeGitRepository, ref string) {
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	pulls := func() []*fakeGitPull {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		return slices.DeleteFunc(slices.Clone(repository.pulls), func(pull *fakeGitPull) bool {
			return pull.pull.HeadCommit != commit && pull.pull.MergeCommit != commit
		})
	}()
	self.jsonPulls(repository, fakeGitPage(self, pulls))
}

func (self *fakeGitCall) statusObject(status *FakeGitStatus) map[string]any {
	return map[string]any{
		"context": status.Context, "state": status.State, "status": status.State, "description": status.Description, "target_url": status.TargetUrl,
		"creator": fakeGitOrNull(self.account(status.Login)), "created_at": fakeGitTime(status.At), "updated_at": fakeGitTime(status.At),
	}
}

// A commit's statuses, together with the verdict they make. Forgejo's CI jobs are statuses, where GitHub's are check
// runs alone.
func (self *fakeGitCall) serveStatuses(repository *fakeGitRepository, ref string, together bool) {
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	statuses := func() []*FakeGitStatus {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		statuses := []*FakeGitStatus{}
		if self.site.Dialect == FakeGitForgejo {
			for _, check := range checksWithLock(repository, commit) {
				state := "pending"
				if check.job.Status == FakeGitCiCompleted {
					state = map[string]string{FakeGitCiSuccess: "success", FakeGitCiNeutral: "success", FakeGitCiSkipped: "success", FakeGitCiCancelled: "error"}[check.job.Conclusion]
					if state == "" {
						state = "failure"
					}
				}
				statuses = append(statuses, &FakeGitStatus{Context: check.job.Name, State: state, Description: check.job.Title, At: check.job.CompletedAt})
			}
		}
		if together {
			return append(statuses, statusesWithLock(repository, commit)...)
		}
		all := slices.Clone(repository.statuses[commit])
		slices.Reverse(all)
		return append(statuses, all...)
	}()
	listed := []map[string]any{}
	verdict := "success"
	for _, status := range statuses {
		switch status.State {
		case "success":
		case "pending":
			if verdict == "success" {
				verdict = "pending"
			}
		default:
			verdict = "failure"
		}
		listed = append(listed, self.statusObject(status))
	}
	if !together {
		self.json(http.StatusOK, fakeGitPage(self, listed))
		return
	}
	if len(listed) == 0 {
		verdict = "pending"
	}
	self.json(http.StatusOK, map[string]any{"sha": commit, "state": verdict, "total_count": len(listed), "statuses": listed})
}

func (self *fakeGitCall) serveCreateStatus(repository *fakeGitRepository) {
	commit, ok := self.commitOf(repository, self.r.PathValue("ref"))
	if !ok {
		return
	}
	var body struct {
		Context     string `json:"context"`
		State       string `json:"state"`
		Description string `json:"description"`
		TargetUrl   string `json:"target_url"`
	}
	if !self.decode(&body) {
		return
	}
	status := &FakeGitStatus{Context: body.Context, State: body.State, Description: body.Description, TargetUrl: body.TargetUrl, Login: self.principal.login}
	if refusal := self.host.addStatus(repository, commit, status); refusal != nil {
		self.refuse(refusal)
		return
	}
	self.applied()
	self.json(http.StatusCreated, self.statusObject(status))
}

// GitHub's checks and actions.
func (self *FakeGitHost) ciRoutes(handle fakeGitHandle, at fakeGitAt) {
	const repo = "/repos/{owner}/{repo}"
	handle("GET", repo+"/check-runs/{id}", "checks", at(fakeGitReadsChecks, func(call *fakeGitCall, repository *fakeGitRepository) {
		if check := call.checkOf(repository); check != nil {
			call.json(http.StatusOK, call.checkObject(repository, check))
		}
	}))
	handle("GET", repo+"/check-runs/{id}/annotations", "checks", at(fakeGitReadsChecks, func(call *fakeGitCall, repository *fakeGitRepository) {
		check := call.checkOf(repository)
		if check == nil {
			return
		}
		listed := []map[string]any{}
		for _, annotation := range call.checkView(check).Annotations {
			listed = append(listed, map[string]any{
				"path": annotation.Path, "start_line": annotation.StartLine, "end_line": annotation.EndLine,
				"annotation_level": annotation.Level, "title": annotation.Title, "message": annotation.Message,
			})
		}
		call.json(http.StatusOK, fakeGitPage(call, listed))
	}))
	handle("GET", repo+"/actions/runs", "actions", at(fakeGitReadsActions, (*fakeGitCall).serveRuns))
	handle("GET", repo+"/actions/runs/{id}", "actions", at(fakeGitReadsActions, func(call *fakeGitCall, repository *fakeGitRepository) {
		if run := call.runOf(repository); run != nil {
			call.json(http.StatusOK, call.runObject(run))
		}
	}))
	handle("GET", repo+"/actions/runs/{id}/jobs", "actions", at(fakeGitReadsActions, func(call *fakeGitCall, repository *fakeGitRepository) {
		run := call.runOf(repository)
		if run == nil {
			return
		}
		jobs := []map[string]any{}
		for _, job := range run.Jobs {
			jobs = append(jobs, call.jobObject(run, job))
		}
		call.json(http.StatusOK, map[string]any{"total_count": len(jobs), "jobs": fakeGitPage(call, jobs)})
	}))
	reruns := fakeGitNeed{role: FakeGitRoleWrite, permission: "actions:write"}
	for _, rerun := range []struct {
		path   string
		failed bool
	}{{path: "/rerun"}, {path: "/rerun-failed-jobs", failed: true}} {
		handle("POST", repo+"/actions/runs/{id}"+rerun.path, "actions.rerun", at(reruns, func(call *fakeGitCall, repository *fakeGitRepository) {
			id, _ := strconv.ParseInt(call.r.PathValue("id"), 10, 64)
			if refusal := call.host.rerun(repository, id, rerun.failed); refusal != nil {
				call.refuse(refusal)
				return
			}
			call.applied()
			call.json(http.StatusCreated, map[string]any{})
		}))
	}
	handle("GET", repo+"/actions/jobs/{id}", "actions", at(fakeGitReadsActions, func(call *fakeGitCall, repository *fakeGitRepository) {
		if check := call.checkOf(repository); check != nil {
			run := func() *FakeGitCiRun {
				call.host.stateLock.Lock()
				defer call.host.stateLock.Unlock()
				return check.run.viewWithLock(repository)
			}()
			call.json(http.StatusOK, call.jobObject(run, call.checkView(check)))
		}
	}))
	handle("GET", repo+"/actions/jobs/{id}/logs", "actions.logs", at(fakeGitReadsActions, func(call *fakeGitCall, repository *fakeGitRepository) {
		check := call.checkOf(repository)
		if check == nil {
			return
		}
		view := call.checkView(check)
		if view.Status != FakeGitCiCompleted {
			call.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
			return
		}
		call.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(call.w, view.Log)
	}))
}

func (self *fakeGitCall) checkOf(repository *fakeGitRepository) *fakeGitCheck {
	id, _ := strconv.ParseInt(self.r.PathValue("id"), 10, 64)
	check := func() *fakeGitCheck {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		for _, check := range repository.checks {
			if check.job.Id == id {
				return check
			}
		}
		return nil
	}()
	if check == nil {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
	}
	return check
}

func (self *fakeGitCall) checkView(check *fakeGitCheck) *FakeGitCiJobRun {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	return check.viewWithLock()
}

func (self *fakeGitCall) runOf(repository *fakeGitRepository) *FakeGitCiRun {
	id, _ := strconv.ParseInt(self.r.PathValue("id"), 10, 64)
	run := func() *FakeGitCiRun {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		for _, run := range repository.runs {
			if run.run.Id == id {
				return run.viewWithLock(repository)
			}
		}
		return nil
	}()
	if run == nil {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
	}
	return run
}

// Null while a job hasn't ended.
func fakeGitConclusion(conclusion string) any {
	if conclusion == "" {
		return nil
	}
	return conclusion
}

func (self *fakeGitCall) checkObject(repository *fakeGitRepository, check *fakeGitCheck) map[string]any {
	view := self.checkView(check)
	fullName := self.host.fullNameOf(repository)
	page := fmt.Sprintf("%s/%s/actions/runs/%d/job/%d", self.site.webBase(), fullName, check.run.run.Id, view.Id)
	return map[string]any{
		"id": view.Id, "name": view.Name, "head_sha": check.commit, "status": view.Status, "conclusion": fakeGitConclusion(view.Conclusion),
		"started_at": fakeGitTime(view.StartedAt), "completed_at": fakeGitTime(view.CompletedAt), "html_url": page, "details_url": page,
		"url": fmt.Sprintf("%s/repos/%s/check-runs/%d", self.site.apiBase(), fullName, view.Id),
		"app": map[string]any{"slug": "actions", "name": "Actions"},
		"output": map[string]any{
			"title": view.Title, "summary": view.Summary, "annotations_count": len(view.Annotations),
			"annotations_url": fmt.Sprintf("%s/repos/%s/check-runs/%d/annotations", self.site.apiBase(), fullName, view.Id),
		},
	}
}

func (self *fakeGitCall) serveCheckRuns(repository *fakeGitRepository, ref string) {
	if self.site.Dialect == FakeGitForgejo {
		self.serveUnscripted()
		return
	}
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	checks := func() []*fakeGitCheck {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		checks := []*fakeGitCheck{}
		for _, check := range repository.checks {
			if check.commit == commit && (!check.old || self.r.URL.Query().Get("filter") == "all") {
				checks = append(checks, check)
			}
		}
		return checks
	}()
	listed := []map[string]any{}
	name := self.r.URL.Query().Get("check_name")
	for _, check := range checks {
		if object := self.checkObject(repository, check); name == "" || object["name"] == name {
			listed = append(listed, object)
		}
	}
	self.json(http.StatusOK, map[string]any{"total_count": len(listed), "check_runs": fakeGitPage(self, listed)})
}

func (self *fakeGitCall) runObject(run *FakeGitCiRun) map[string]any {
	pulls := []map[string]any{}
	if run.Pull != 0 {
		pulls = append(pulls, map[string]any{"number": run.Pull})
	}
	url := fmt.Sprintf("%s/repos/%s/actions/runs/%d", self.site.apiBase(), run.Repository, run.Id)
	return map[string]any{
		"id": run.Id, "name": run.Name, "path": run.Workflow, "event": run.Event, "head_branch": run.Branch, "head_sha": run.Commit,
		"status": run.Status, "conclusion": fakeGitConclusion(run.Conclusion), "run_attempt": run.Attempt, "pull_requests": pulls,
		"created_at": fakeGitTime(run.CreatedAt), "updated_at": fakeGitTime(run.UpdatedAt), "url": url, "jobs_url": url + "/jobs",
		"html_url": fmt.Sprintf("%s/%s/actions/runs/%d", self.site.webBase(), run.Repository, run.Id),
	}
}

func (self *fakeGitCall) jobObject(run *FakeGitCiRun, job *FakeGitCiJobRun) map[string]any {
	return map[string]any{
		"id": job.Id, "run_id": run.Id, "run_attempt": job.Attempt, "name": job.Name, "workflow_name": run.Name, "head_sha": run.Commit, "head_branch": run.Branch,
		"status": job.Status, "conclusion": fakeGitConclusion(job.Conclusion), "started_at": fakeGitTime(job.StartedAt), "completed_at": fakeGitTime(job.CompletedAt),
		"check_run_url": fmt.Sprintf("%s/repos/%s/check-runs/%d", self.site.apiBase(), run.Repository, job.Id),
		"html_url":      fmt.Sprintf("%s/%s/actions/runs/%d/job/%d", self.site.webBase(), run.Repository, run.Id, job.Id),
	}
}

func (self *fakeGitCall) serveRuns(repository *fakeGitRepository) {
	query := self.r.URL.Query()
	runs := func() []*FakeGitCiRun {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		runs := []*FakeGitCiRun{}
		for _, run := range slices.Backward(repository.runs) {
			view := run.viewWithLock(repository)
			matched := true
			for name, value := range map[string]string{"head_sha": view.Commit, "branch": view.Branch, "event": view.Event} {
				matched = matched && (query.Get(name) == "" || query.Get(name) == value)
			}
			if status := query.Get("status"); matched && (status == "" || status == view.Status || status == view.Conclusion) {
				runs = append(runs, view)
			}
		}
		return runs
	}()
	listed := []map[string]any{}
	for _, run := range fakeGitPage(self, runs) {
		listed = append(listed, self.runObject(run))
	}
	self.json(http.StatusOK, map[string]any{"total_count": len(runs), "workflow_runs": listed})
}
