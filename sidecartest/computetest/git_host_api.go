//go:build !js

// FakeGitHost's API (git_host.go): GitHub's REST calls and the one GraphQL mutation REST has no form of (a draft marked
// ready), at the API host's root or under /api/v3, and Forgejo's under /api/v1, whose paths and objects are GitHub's but
// where noted: its merge is a POST, a draft is a title that starts with WIP:, and CI's jobs are statuses. Every answer
// carries the fields a client of these calls reads; a list is paged with Link, and an answer the client already holds
// (If-None-Match) is 304.
//
// An endpoint of neither, or one named here that the specifications give no use for, answers 501 and is kept for Err.

package computetest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The site's routes for one of its hosts.
func (self *FakeGitHost) routes(site *FakeGitSite, host string) *http.ServeMux {
	mux := http.NewServeMux()
	// a fetch asks a host this first (§22.4)
	mux.Handle("GET /robots.txt", self.route(site, "robots", func(call *fakeGitCall) {
		call.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(call.w, "User-agent: *\nAllow: /\n")
	}))
	mux.Handle("/", self.route(site, "", (*fakeGitCall).serveUnscripted))
	if host == site.WebHost {
		self.gitRoutes(mux, site)
		self.pageRoutes(mux, site)
	}
	if host == site.WebHost || host == site.ArchiveHost {
		self.archiveRoutes(mux, site, host)
	}
	switch {
	case host == site.ApiHost && site.Dialect == FakeGitGithub:
		self.apiRoutes(mux, site, "")
	case host == site.WebHost && site.Dialect == FakeGitForgejo:
		self.apiRoutes(mux, site, "/api/v1")
	case host == site.WebHost && site.Dialect == FakeGitGithub:
		self.apiRoutes(mux, site, "/api/v3")
	}
	self.comparisonRoutes(mux, site, host)
	return mux
}

// A call the fake doesn't serve.
func (self *fakeGitCall) serveUnscripted() {
	err := self.host.keepUnscripted("%s https://%s%s", self.r.Method, self.request.Host, self.r.URL.RequestURI())
	self.refuse(&FakeGitRefusal{Status: http.StatusNotImplemented, Message: err.Error()})
}

// The address the site's API is under, and its pages.
func (self *FakeGitSite) apiBase() string {
	switch {
	case self.Dialect == FakeGitForgejo:
		return "https://" + self.WebHost + "/api/v1"
	case self.ApiHost != "":
		return "https://" + self.ApiHost
	}
	return "https://" + self.WebHost + "/api/v3"
}

func (self *FakeGitSite) webBase() string {
	return "https://" + self.WebHost
}

// Answers body as JSON.
func (self *fakeGitCall) json(status int, body any) {
	text := &strings.Builder{}
	encoder := json.NewEncoder(text)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(body); err != nil {
		self.host.keep(fmt.Errorf("computetest: an answer of %s: %w", self.request.Operation, err))
		http.Error(self.w, "computetest: an answer that did not encode", http.StatusInternalServerError)
		return
	}
	header := self.w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	if self.principal != nil {
		header.Set("X-OAuth-Scopes", strings.Join(self.principal.scopes, ", "))
	}
	if status == http.StatusOK && self.r.Method == http.MethodGet {
		tag := fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(text.String())))
		header.Set("ETag", tag)
		if slices.Contains(strings.Fields(strings.ReplaceAll(self.r.Header.Get("If-None-Match"), ",", " ")), tag) {
			self.w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	header.Set("Content-Length", strconv.Itoa(text.Len()))
	self.w.WriteHeader(status)
	io.WriteString(self.w, text.String())
}

// Answers a refusal in the caller's own form: git's for git's endpoints, else the API's.
func (self *fakeGitCall) refuse(refusal *FakeGitRefusal) {
	if strings.HasPrefix(self.request.Operation, "git.") {
		self.gitRefuse(refusal)
		return
	}
	body := map[string]any{"message": refusal.Message, "documentation_url": self.site.webBase() + "/docs/rest", "status": strconv.Itoa(refusal.Status)}
	if refusal.Errors != nil {
		body["errors"] = refusal.Errors
	}
	self.json(refusal.Status, body)
}

// Answers err: a refusal as it is, anything else as the fake's own failure, kept for Err.
func (self *fakeGitCall) refuseError(err error) {
	var refusal *FakeGitRefusal
	if !errors.As(err, &refusal) {
		self.host.keep(fmt.Errorf("%s: %w", self.request.Operation, err))
		refusal = fakeGitRefuse(http.StatusInternalServerError, "%v", err)
	}
	self.refuse(refusal)
}

// A token the host doesn't take.
func (self *fakeGitCall) unauthorized() {
	if strings.HasPrefix(self.request.Operation, "git.") {
		self.refuse(fakeGitRefuse(http.StatusUnauthorized, "Invalid username or token. Password authentication is not supported for Git operations."))
		return
	}
	self.refuse(fakeGitRefuse(http.StatusUnauthorized, "Bad credentials"))
}

// Where a renamed repository went.
func (self *fakeGitCall) moved(from string, to string) {
	target := *self.r.URL
	target.Path, target.RawPath = strings.Replace(target.Path, "/"+from, "/"+to, 1), ""
	location := "https://" + self.request.Host + target.RequestURI()
	self.w.Header().Set("Location", location)
	self.json(http.StatusMovedPermanently, map[string]any{"message": "Moved Permanently", "url": location})
}

// Reads the call's JSON body into value, logging it; false once it was refused.
func (self *fakeGitCall) decode(value any) bool {
	body, err := io.ReadAll(http.MaxBytesReader(self.w, self.r.Body, self.host.settings.ApiBodyMaxByteCount))
	func() {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		self.request.Body = string(body[:min(len(body), self.host.settings.LoggedBodyMaxByteCount)])
	}()
	if err != nil {
		self.refuse(fakeGitRefuse(http.StatusRequestEntityTooLarge, "Payload too large"))
		return false
	}
	if len(body) == 0 {
		return true
	}
	if err := json.Unmarshal(body, value); err != nil {
		self.refuse(fakeGitRefuse(http.StatusBadRequest, "Problems parsing JSON"))
		return false
	}
	return true
}

// One page of items by the call's per_page and page (Forgejo's limit), with Link naming the others.
func fakeGitPage[T any](call *fakeGitCall, items []T) []T {
	query := call.r.URL.Query()
	number := func(names ...string) int {
		for _, name := range names {
			if value, err := strconv.Atoi(query.Get(name)); err == nil && 0 < value {
				return value
			}
		}
		return 0
	}
	count := min(number("per_page", "limit"), call.host.settings.PageMaxCount)
	if count == 0 {
		count = call.host.settings.PageCount
	}
	page := max(number("page"), 1)
	last := max((len(items)+count-1)/count, 1)
	links := []string{}
	link := func(to int, rel string) {
		target := *call.r.URL
		values := target.Query()
		values.Set("page", strconv.Itoa(to))
		target.RawQuery = values.Encode()
		links = append(links, fmt.Sprintf(`<https://%s%s>; rel="%s"`, call.request.Host, target.RequestURI(), rel))
	}
	if 1 < page {
		link(page-1, "prev")
	}
	if page < last {
		link(page+1, "next")
		link(last, "last")
	}
	if 1 < page {
		link(1, "first")
	}
	if 0 < len(links) {
		call.w.Header().Set("Link", strings.Join(links, ", "))
	}
	call.w.Header().Set("X-Total-Count", strconv.Itoa(len(items)))
	start := min((page-1)*count, len(items))
	return items[start:min(start+count, len(items))]
}

func fakeGitTime(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at.UTC().Format(time.RFC3339)
}

// The needs the calls share.
var (
	fakeGitReadsContents = fakeGitNeed{role: FakeGitRoleRead, permission: "contents:read"}
	fakeGitReadsPulls    = fakeGitNeed{role: FakeGitRoleRead, permission: "pull_requests:read"}
	fakeGitReadsChecks   = fakeGitNeed{role: FakeGitRoleRead, permission: "checks:read"}
	fakeGitReadsActions  = fakeGitNeed{role: FakeGitRoleRead, permission: "actions:read"}
	fakeGitReadsAny      = fakeGitNeed{role: FakeGitRoleRead, permission: "metadata:read"}
)

// The REST calls under prefix.
func (self *FakeGitHost) apiRoutes(mux *http.ServeMux, site *FakeGitSite, prefix string) {
	handle := func(method string, pattern string, operation string, serve func(call *fakeGitCall)) {
		mux.Handle(method+" "+prefix+pattern, self.route(site, operation, serve))
	}
	at := func(need fakeGitNeed, serve func(call *fakeGitCall, repository *fakeGitRepository)) func(call *fakeGitCall) {
		return func(call *fakeGitCall) {
			if repository := call.access(need); repository != nil {
				serve(call, repository)
			}
		}
	}
	const repo = "/repos/{owner}/{repo}"
	handle("GET", "/user", "user", (*fakeGitCall).serveUser)
	handle("GET", repo, "repository", at(fakeGitReadsAny, (*fakeGitCall).serveRepository))
	handle("PATCH", repo, "repository.change", at(fakeGitNeed{role: FakeGitRoleAdmin, permission: "administration:write"}, func(call *fakeGitCall, repository *fakeGitRepository) {
		call.serveUnscripted()
	}))
	handle("GET", repo+"/languages", "languages", at(fakeGitReadsAny, (*fakeGitCall).serveLanguages))
	handle("GET", repo+"/license", "license", at(fakeGitReadsAny, (*fakeGitCall).serveLicense))
	handle("GET", repo+"/contents", "contents", at(fakeGitReadsContents, (*fakeGitCall).serveContents))
	handle("GET", repo+"/contents/{path...}", "contents", at(fakeGitReadsContents, (*fakeGitCall).serveContents))
	handle("GET", repo+"/git/trees/{ref...}", "trees", at(fakeGitReadsContents, (*fakeGitCall).serveTree))
	handle("GET", repo+"/git/blobs/{object}", "blobs", at(fakeGitReadsContents, (*fakeGitCall).serveBlob))
	handle("GET", repo+"/git/commits/{ref}", "commits.read", at(fakeGitReadsContents, (*fakeGitCall).serveGitCommit))
	handle("GET", repo+"/git/ref/{ref...}", "refs", at(fakeGitReadsContents, (*fakeGitCall).serveRef))
	handle("GET", repo+"/git/matching-refs/{ref...}", "refs", at(fakeGitReadsContents, (*fakeGitCall).serveMatchingRefs))
	handle("DELETE", repo+"/git/refs/{ref...}", "refs.delete", at(fakeGitNeed{role: FakeGitRoleWrite, permission: "contents:write"}, (*fakeGitCall).serveDeleteRef))
	handle("GET", repo+"/branches", "branches", at(fakeGitReadsContents, (*fakeGitCall).serveBranches))
	// a branch's name holds slashes, so its protection is told by the path's end
	handle("GET", repo+"/branches/{branch...}", "branches", func(call *fakeGitCall) {
		branch, protection := strings.CutSuffix(call.r.PathValue("branch"), "/protection")
		if !protection {
			if repository := call.access(fakeGitReadsContents); repository != nil {
				call.serveBranch(repository, branch)
			}
		} else if repository := call.access(fakeGitNeed{role: FakeGitRoleAdmin, permission: "administration:read"}); repository != nil {
			call.serveProtection(repository, branch)
		}
	})
	for _, method := range []string{"PUT", "DELETE"} {
		handle(method, repo+"/branches/{branch...}", "protection.change", at(fakeGitNeed{role: FakeGitRoleAdmin, permission: "administration:write"}, (*fakeGitCall).serveChangeProtection))
	}
	handle("GET", repo+"/tags", "tags", at(fakeGitReadsContents, (*fakeGitCall).serveTags))
	handle("GET", repo+"/commits", "commits", at(fakeGitReadsContents, (*fakeGitCall).serveCommits))
	handle("GET", repo+"/commits/{ref...}", "commits.read", (*fakeGitCall).serveCommitPath)
	handle("GET", repo+"/statuses/{ref...}", "statuses", at(fakeGitReadsChecks, func(call *fakeGitCall, repository *fakeGitRepository) {
		call.serveStatuses(repository, call.r.PathValue("ref"), false)
	}))
	handle("POST", repo+"/statuses/{ref}", "statuses.create", at(fakeGitNeed{role: FakeGitRoleWrite, permission: "statuses:write"}, (*fakeGitCall).serveCreateStatus))
	handle("GET", repo+"/compare/{range...}", "compare", at(fakeGitReadsContents, (*fakeGitCall).serveCompare))
	self.pullRoutes(handle, at, site)
	if site.Dialect == FakeGitGithub {
		self.ciRoutes(handle, at)
		handle("GET", repo+"/tarball/{ref...}", "archive", at(fakeGitReadsContents, (*fakeGitCall).serveArchiveRedirect))
		graphql := "/graphql"
		if prefix == "/api/v3" {
			graphql = "/api/graphql"
		}
		mux.Handle("POST "+graphql, self.route(site, "graphql", (*fakeGitCall).serveGraphql))
	} else {
		handle("GET", repo+"/archive/{archive...}", "archive", at(fakeGitReadsContents, func(call *fakeGitCall, repository *fakeGitRepository) {
			call.serveArchive(repository, call.r.PathValue("archive"))
		}))
		handle("GET", repo+"/raw/{path...}", "contents", at(fakeGitReadsContents, (*fakeGitCall).serveRaw))
	}
}

// What the pull request and CI parts register their calls with.
type fakeGitHandle func(method string, pattern string, operation string, serve func(call *fakeGitCall))
type fakeGitAt func(need fakeGitNeed, serve func(call *fakeGitCall, repository *fakeGitRepository)) func(call *fakeGitCall)

func (self *fakeGitCall) serveUser() {
	if self.principal == nil {
		self.refuse(fakeGitRefuse(http.StatusUnauthorized, "Requires authentication"))
		return
	}
	user := self.account(self.principal.login)
	func() {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		account := self.host.accountWithLock(self.principal.login)
		user["name"], user["email"] = account.args.Name, account.args.Email
	}()
	self.json(http.StatusOK, user)
}

// An account as an answer names one; nil for none.
func (self *fakeGitCall) account(login string) map[string]any {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	return self.accountWithLock(login)
}

func (self *fakeGitCall) accountWithLock(login string) map[string]any {
	account := self.host.accountWithLock(login)
	if account == nil {
		return nil
	}
	kind := "User"
	if account.args.Organization {
		kind = "Organization"
	} else if account.args.Bot {
		kind = "Bot"
	}
	return map[string]any{
		"login": account.args.Login, "id": account.id, "node_id": fmt.Sprintf("U_%d", account.id), "type": kind, "site_admin": false,
		"url": self.site.apiBase() + "/users/" + account.args.Login, "html_url": self.site.webBase() + "/" + account.args.Login,
	}
}

// Null, not {}, where an answer names nobody.
func fakeGitOrNull(object map[string]any) any {
	if object == nil {
		return nil
	}
	return object
}

func (self *fakeGitCall) repositoryObject(repository *fakeGitRepository) map[string]any {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	fullName := repository.fullNameWithLock()
	args := &repository.args
	visibility := "public"
	if args.Private {
		visibility = "private"
	}
	var license any
	if args.License != "" {
		license = map[string]any{"key": strings.ToLower(args.License), "name": args.License, "spdx_id": args.License}
	}
	role := self.host.roleWithLock(repository, self.principal)
	return map[string]any{
		"id": repository.id, "node_id": fmt.Sprintf("R_%d", repository.id), "name": repository.name, "full_name": fullName,
		"private": args.Private, "visibility": visibility, "owner": self.accountWithLock(repository.owner),
		"description": args.Description, "fork": false, "archived": args.Archived, "disabled": false, "default_branch": args.DefaultBranch,
		"html_url": self.site.webBase() + "/" + fullName, "url": self.site.apiBase() + "/repos/" + fullName,
		"clone_url":        self.site.webBase() + "/" + fullName + ".git",
		"stargazers_count": args.Stars, "stars_count": args.Stars, "license": license,
		"created_at": fakeGitTime(repository.createdAt), "pushed_at": fakeGitTime(repository.pushedAt), "updated_at": fakeGitTime(repository.pushedAt),
		"has_pull_requests": !args.PullsDisabled, "delete_branch_on_merge": args.DeleteBranchOnMerge,
		"allow_merge_commit": slices.Contains(args.MergeMethods, FakeGitMergeCommit),
		"allow_squash_merge": slices.Contains(args.MergeMethods, FakeGitMergeSquash),
		"allow_rebase_merge": slices.Contains(args.MergeMethods, FakeGitMergeRebase),
		"permissions": map[string]any{
			"admin": role == FakeGitRoleAdmin, "push": FakeGitRoleWrite.rank() <= role.rank(), "pull": FakeGitRoleRead.rank() <= role.rank(),
		},
	}
}

func (self *fakeGitCall) serveRepository(repository *fakeGitRepository) {
	self.json(http.StatusOK, self.repositoryObject(repository))
}

// The bytes of each language by the files' endings.
func (self *fakeGitCall) serveLanguages(repository *fakeGitRepository) {
	entries, err := self.host.tree(self.r.Context(), repository, "HEAD", true)
	if err != nil {
		self.json(http.StatusOK, map[string]any{})
		return
	}
	languages := map[string]int64{}
	endingLanguages := map[string]string{
		".go": "Go", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".py": "Python", ".rs": "Rust",
		".swift": "Swift", ".kt": "Kotlin", ".kts": "Kotlin", ".ex": "Elixir", ".exs": "Elixir", ".sh": "Shell",
	}
	for _, entry := range entries {
		if language := endingLanguages[path.Ext(entry.path)]; language != "" && entry.kind == "blob" {
			languages[language] += entry.byteCount
		}
	}
	self.json(http.StatusOK, languages)
}

func (self *fakeGitCall) serveLicense(repository *fakeGitRepository) {
	object := self.repositoryObject(repository)
	for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"} {
		body, ok, err := self.host.fileAt(self.r.Context(), repository, "HEAD", name)
		if err == nil && ok {
			self.json(http.StatusOK, map[string]any{
				"name": name, "path": name, "size": len(body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(body)), "license": object["license"],
			})
			return
		}
	}
	self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
}

// The commit a call's ref names, or a 404.
func (self *fakeGitCall) commitOf(repository *fakeGitRepository, ref string) (string, bool) {
	commit := self.host.resolve(self.r.Context(), repository, ref)
	if commit == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "No commit found for the ref %s", ref))
	}
	return commit, commit != ""
}

func (self *fakeGitCall) serveContents(repository *fakeGitRepository) {
	ref := self.r.URL.Query().Get("ref")
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	name := strings.Trim(self.r.PathValue("path"), "/")
	fullName := self.host.fullNameOf(repository)
	describe := func(entry *fakeGitTreeEntry) map[string]any {
		kind := map[string]string{"tree": "dir", "blob": "file", "commit": "submodule"}[entry.kind]
		if entry.mode == "120000" {
			kind = "symlink"
		}
		return map[string]any{
			"type": kind, "name": path.Base(entry.path), "path": entry.path, "sha": entry.object, "size": entry.byteCount,
			"url":      fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s", self.site.apiBase(), fullName, entry.path, commit),
			"html_url": fmt.Sprintf("%s/%s/blob/%s/%s", self.site.webBase(), fullName, commit, entry.path),
		}
	}
	entries, err := self.host.tree(self.r.Context(), repository, commit, true)
	if err != nil {
		self.refuseError(err)
		return
	}
	listed := []map[string]any{}
	folder := name == ""
	for _, entry := range entries {
		switch {
		case entry.path == name && entry.kind == "blob":
			body, err := self.host.git(self.r.Context(), repository, nil, "cat-file", "blob", entry.object)
			if err != nil {
				self.refuseError(err)
				return
			}
			if strings.Contains(self.r.Header.Get("Accept"), "raw") {
				self.w.Header().Set("Content-Type", "application/octet-stream")
				self.w.Write(body)
				return
			}
			object := describe(entry)
			object["encoding"], object["content"] = "base64", base64.StdEncoding.EncodeToString(body)
			self.json(http.StatusOK, object)
			return
		case entry.path == name:
			folder = true
		case fakeGitFolder(entry.path) == name:
			listed = append(listed, describe(entry))
		}
	}
	if !folder {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	self.json(http.StatusOK, listed)
}

// Forgejo's raw file.
func (self *fakeGitCall) serveRaw(repository *fakeGitRepository) {
	commit, ok := self.commitOf(repository, self.r.URL.Query().Get("ref"))
	if !ok {
		return
	}
	body, ok, err := self.host.fileAt(self.r.Context(), repository, commit, self.r.PathValue("path"))
	if err != nil || !ok {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	self.w.Header().Set("Content-Type", "application/octet-stream")
	io.WriteString(self.w, body)
}

func (self *fakeGitCall) serveTree(repository *fakeGitRepository) {
	ref := self.r.PathValue("ref")
	tree, err := self.host.gitLine(self.r.Context(), repository, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{tree}")
	if err != nil {
		commit, ok := self.commitOf(repository, ref)
		if !ok {
			return
		}
		if tree, err = self.host.gitLine(self.r.Context(), repository, "rev-parse", commit+"^{tree}"); err != nil {
			self.refuseError(err)
			return
		}
	}
	recursive := self.r.URL.Query().Get("recursive")
	entries, err := self.host.tree(self.r.Context(), repository, tree, recursive != "")
	if err != nil {
		self.refuseError(err)
		return
	}
	listed := []map[string]any{}
	for _, entry := range entries {
		object := map[string]any{"path": entry.path, "mode": entry.mode, "type": entry.kind, "sha": entry.object}
		if entry.kind == "blob" {
			object["size"] = entry.byteCount
		}
		listed = append(listed, object)
	}
	self.json(http.StatusOK, map[string]any{"sha": tree, "tree": listed, "truncated": false})
}

func (self *fakeGitCall) serveBlob(repository *fakeGitRepository) {
	object := self.r.PathValue("object")
	if !fakeGitObjectName(object) {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	body, err := self.host.git(self.r.Context(), repository, nil, "cat-file", "blob", object)
	if err != nil {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	self.json(http.StatusOK, map[string]any{"sha": object, "size": len(body), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(body)})
}

// A commit as the lists and comparisons give one.
func (self *fakeGitCall) commitObject(repository *fakeGitRepository, commit *FakeGitCommit) map[string]any {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	fullName := repository.fullNameWithLock()
	person := func(email string) any {
		if account := self.host.accountOfEmailWithLock(email); account != nil {
			return self.accountWithLock(account.args.Login)
		}
		return nil
	}
	parents := []map[string]any{}
	for _, parent := range commit.Parents {
		parents = append(parents, map[string]any{"sha": parent, "url": fmt.Sprintf("%s/repos/%s/commits/%s", self.site.apiBase(), fullName, parent)})
	}
	return map[string]any{
		"sha": commit.Id, "node_id": "C_" + commit.Id, "parents": parents,
		"url":      fmt.Sprintf("%s/repos/%s/commits/%s", self.site.apiBase(), fullName, commit.Id),
		"html_url": fmt.Sprintf("%s/%s/commit/%s", self.site.webBase(), fullName, commit.Id),
		"commit": map[string]any{
			"message":       commit.Message,
			"author":        map[string]any{"name": commit.AuthorName, "email": commit.AuthorEmail, "date": fakeGitTime(commit.AuthoredAt)},
			"committer":     map[string]any{"name": commit.CommitterName, "email": commit.CommitterEmail, "date": fakeGitTime(commit.CommittedAt)},
			"tree":          map[string]any{"sha": commit.Tree},
			"comment_count": 0, "verification": map[string]any{"verified": false, "reason": "unsigned"},
		},
		"author": person(commit.AuthorEmail), "committer": person(commit.CommitterEmail),
	}
}

func (self *fakeGitCall) commitObjects(repository *fakeGitRepository, commits []*FakeGitCommit) []map[string]any {
	objects := []map[string]any{}
	for _, commit := range commits {
		objects = append(objects, self.commitObject(repository, commit))
	}
	return objects
}

// One commit in git's own form.
func (self *fakeGitCall) serveGitCommit(repository *fakeGitRepository) {
	commit, ok := self.commitOf(repository, self.r.PathValue("ref"))
	if !ok {
		return
	}
	commits, err := self.host.commits(self.r.Context(), repository, 1, commit)
	if err != nil || len(commits) != 1 {
		self.refuseError(errors.Join(ErrFakeGitProgram, err))
		return
	}
	object := self.commitObject(repository, commits[0])
	inner, _ := object["commit"].(map[string]any)
	self.json(http.StatusOK, map[string]any{
		"sha": commit, "message": inner["message"], "author": inner["author"], "committer": inner["committer"], "tree": inner["tree"], "parents": object["parents"],
	})
}

// A ref's object. An annotated tag answers its commit's, which is what a client here asks for.
func (self *fakeGitCall) refObject(repository *fakeGitRepository, ref string, commit string) map[string]any {
	return map[string]any{
		"ref": "refs/" + ref, "url": fmt.Sprintf("%s/repos/%s/git/refs/%s", self.site.apiBase(), self.host.fullNameOf(repository), ref),
		"object": map[string]any{"type": "commit", "sha": commit},
	}
}

func (self *fakeGitCall) serveRef(repository *fakeGitRepository) {
	ref := self.r.PathValue("ref")
	commit := self.host.resolve(self.r.Context(), repository, "refs/"+ref)
	if commit == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	self.json(http.StatusOK, self.refObject(repository, ref, commit))
}

func (self *fakeGitCall) serveMatchingRefs(repository *fakeGitRepository) {
	prefix := self.r.PathValue("ref")
	refs, err := self.host.refs(self.r.Context(), repository, "refs/")
	if err != nil {
		self.refuseError(err)
		return
	}
	listed := []map[string]any{}
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		if strings.HasPrefix(ref, prefix) {
			listed = append(listed, self.refObject(repository, ref, refs[ref]))
		}
	}
	self.json(http.StatusOK, fakeGitPage(self, listed))
}

func (self *fakeGitCall) serveDeleteRef(repository *fakeGitRepository) {
	ref := "refs/" + self.r.PathValue("ref")
	refusal, err := func() (*FakeGitRefusal, error) {
		repository.gitLock.Lock()
		defer repository.gitLock.Unlock()
		old := self.host.resolve(self.r.Context(), repository, ref)
		if old == "" || strings.HasPrefix(ref, "refs/pull/") {
			return fakeGitRefuse(http.StatusUnprocessableEntity, "Reference does not exist"), nil
		}
		move := &fakeGitRefMove{ref: ref, old: old}
		refused := self.host.judgeMove(self.r.Context(), repository, self.principal, move)
		if refused == "" {
			if err := self.host.moveRefs(self.r.Context(), repository, self.principal.login, []*fakeGitRefMove{move}); err != nil {
				return nil, err
			}
			self.applied()
		}
		self.logPush(repository, []*fakeGitRefMove{move}, []string{refused})
		if refused != "" {
			return fakeGitRefuse(http.StatusUnprocessableEntity, "%s", refused), nil
		}
		return nil, nil
	}()
	switch {
	case err != nil:
		self.refuseError(err)
	case refusal != nil:
		self.refuse(refusal)
	default:
		self.w.WriteHeader(http.StatusNoContent)
	}
}

func (self *fakeGitCall) branchObject(repository *fakeGitRepository, branch string, commit string) map[string]any {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	url := fmt.Sprintf("%s/repos/%s/commits/%s", self.site.apiBase(), repository.fullNameWithLock(), commit)
	return map[string]any{
		// Forgejo's commit names itself id
		"name": branch, "commit": map[string]any{"sha": commit, "id": commit, "url": url}, "protected": protectionWithLock(repository, branch) != nil,
	}
}

func (self *fakeGitCall) serveBranches(repository *fakeGitRepository) {
	branches, err := self.host.refs(self.r.Context(), repository, "refs/heads/")
	if err != nil {
		self.refuseError(err)
		return
	}
	listed := []map[string]any{}
	for _, branch := range slices.Sorted(maps.Keys(branches)) {
		object := self.branchObject(repository, branch, branches[branch])
		if self.r.URL.Query().Get("protected") != "true" || object["protected"] == true {
			listed = append(listed, object)
		}
	}
	self.json(http.StatusOK, fakeGitPage(self, listed))
}

func (self *fakeGitCall) serveBranch(repository *fakeGitRepository, branch string) {
	commit := self.host.resolve(self.r.Context(), repository, "refs/heads/"+branch)
	if commit == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Branch not found"))
		return
	}
	self.json(http.StatusOK, self.branchObject(repository, branch, commit))
}

func (self *fakeGitCall) protectionObject(protection *FakeGitProtection) map[string]any {
	enabled := func(on bool) map[string]any { return map[string]any{"enabled": on} }
	object := map[string]any{
		"enforce_admins": enabled(protection.EnforceAdmins), "allow_force_pushes": enabled(protection.AllowForcePushes),
		"allow_deletions": enabled(protection.AllowDeletions),
	}
	if 0 < len(protection.RequiredChecks) || protection.Strict {
		checks := []map[string]any{}
		for _, name := range protection.RequiredChecks {
			checks = append(checks, map[string]any{"context": name, "app_id": nil})
		}
		object["required_status_checks"] = map[string]any{"strict": protection.Strict, "contexts": slices.Clone(protection.RequiredChecks), "checks": checks}
	}
	if protection.RequirePullRequest || 0 < protection.RequiredApprovals {
		object["required_pull_request_reviews"] = map[string]any{"required_approving_review_count": protection.RequiredApprovals}
	}
	return object
}

func (self *fakeGitCall) serveProtection(repository *fakeGitRepository, branch string) {
	protection := func() *FakeGitProtection {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		return protectionWithLock(repository, branch)
	}()
	if protection == nil {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Branch not protected"))
		return
	}
	self.json(http.StatusOK, self.protectionObject(protection))
}

func (self *fakeGitCall) serveChangeProtection(repository *fakeGitRepository) {
	branch, ok := strings.CutSuffix(self.r.PathValue("branch"), "/protection")
	if !ok {
		self.serveUnscripted()
		return
	}
	var protection *FakeGitProtection
	if self.r.Method == http.MethodPut {
		var body struct {
			RequiredStatusChecks *struct {
				Strict   bool     `json:"strict"`
				Contexts []string `json:"contexts"`
				Checks   []struct {
					Context string `json:"context"`
				} `json:"checks"`
			} `json:"required_status_checks"`
			EnforceAdmins *bool `json:"enforce_admins"`
			Reviews       *struct {
				Count int `json:"required_approving_review_count"`
			} `json:"required_pull_request_reviews"`
			AllowForcePushes bool `json:"allow_force_pushes"`
			AllowDeletions   bool `json:"allow_deletions"`
		}
		if !self.decode(&body) {
			return
		}
		protection = &FakeGitProtection{AllowForcePushes: body.AllowForcePushes, AllowDeletions: body.AllowDeletions}
		protection.EnforceAdmins = body.EnforceAdmins != nil && *body.EnforceAdmins
		if checks := body.RequiredStatusChecks; checks != nil {
			protection.Strict, protection.RequiredChecks = checks.Strict, checks.Contexts
			for _, check := range checks.Checks {
				if !slices.Contains(protection.RequiredChecks, check.Context) {
					protection.RequiredChecks = append(protection.RequiredChecks, check.Context)
				}
			}
		}
		if body.Reviews != nil {
			protection.RequirePullRequest, protection.RequiredApprovals = true, body.Reviews.Count
		}
	}
	func() {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		setProtectionWithLock(repository, branch, protection)
	}()
	self.applied()
	if protection == nil {
		self.w.WriteHeader(http.StatusNoContent)
		return
	}
	self.json(http.StatusOK, self.protectionObject(protection))
}

func (self *fakeGitCall) serveTags(repository *fakeGitRepository) {
	tags, err := self.host.refs(self.r.Context(), repository, "refs/tags/")
	if err != nil {
		self.refuseError(err)
		return
	}
	listed := []map[string]any{}
	for _, tag := range slices.Backward(slices.Sorted(maps.Keys(tags))) {
		listed = append(listed, map[string]any{"name": tag, "commit": map[string]any{"sha": tags[tag]}})
	}
	self.json(http.StatusOK, fakeGitPage(self, listed))
}

func (self *fakeGitCall) serveCommits(repository *fakeGitRepository) {
	query := self.r.URL.Query()
	commit, ok := self.commitOf(repository, query.Get("sha"))
	if !ok {
		return
	}
	commits, err := self.host.commits(self.r.Context(), repository, 0, commit)
	if err != nil {
		self.refuseError(err)
		return
	}
	for _, bound := range []struct {
		name string
		out  func(at time.Time, bound time.Time) bool
	}{{name: "since", out: time.Time.Before}, {name: "until", out: time.Time.After}} {
		if at, err := time.Parse(time.RFC3339, query.Get(bound.name)); err == nil {
			commits = slices.DeleteFunc(commits, func(commit *FakeGitCommit) bool { return bound.out(commit.CommittedAt, at) })
		}
	}
	if query.Get("path") != "" {
		self.serveUnscripted()
		return
	}
	self.json(http.StatusOK, self.commitObjects(repository, fakeGitPage(self, commits)))
}

// The calls under a commit: the commit itself, its pull requests, checks and statuses. A ref may hold slashes, so what
// is asked is told by the path's end.
func (self *fakeGitCall) serveCommitPath() {
	ref := self.r.PathValue("ref")
	for _, asked := range []struct {
		end   string
		need  fakeGitNeed
		serve func(repository *fakeGitRepository, ref string)
	}{
		{end: "/pulls", need: fakeGitReadsPulls, serve: self.serveCommitPulls},
		{end: "/check-runs", need: fakeGitReadsChecks, serve: self.serveCheckRuns},
		{end: "/status", need: fakeGitReadsChecks, serve: func(repository *fakeGitRepository, ref string) { self.serveStatuses(repository, ref, true) }},
		{end: "/statuses", need: fakeGitReadsChecks, serve: func(repository *fakeGitRepository, ref string) { self.serveStatuses(repository, ref, false) }},
		{end: "", need: fakeGitReadsContents, serve: self.serveCommit},
	} {
		if commit, ok := strings.CutSuffix(ref, asked.end); ok {
			if repository := self.access(asked.need); repository != nil {
				asked.serve(repository, commit)
			}
			return
		}
	}
}

func (self *fakeGitCall) serveCommit(repository *fakeGitRepository, ref string) {
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	commits, err := self.host.commits(self.r.Context(), repository, 1, commit)
	if err != nil || len(commits) != 1 {
		self.refuseError(errors.Join(ErrFakeGitProgram, err))
		return
	}
	object := self.commitObject(repository, commits[0])
	if 0 < len(commits[0].Parents) {
		files, err := self.fileObjects(repository, commits[0].Parents[0], commit)
		if err != nil {
			self.refuseError(err)
			return
		}
		object["files"] = files
	}
	self.json(http.StatusOK, object)
}

func (self *fakeGitCall) fileObjects(repository *fakeGitRepository, from string, to string) ([]map[string]any, error) {
	changes, err := self.host.changes(self.r.Context(), repository, from, to)
	if err != nil {
		return nil, err
	}
	files := []map[string]any{}
	for _, change := range changes {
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
	return files, nil
}

func (self *fakeGitCall) serveCompare(repository *fakeGitRepository) {
	from, to, ok := strings.Cut(self.r.PathValue("range"), "...")
	if !ok {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	ctx := self.r.Context()
	base, head := self.host.resolve(ctx, repository, from), self.host.resolve(ctx, repository, to)
	if base == "" || head == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return
	}
	meet, err := self.host.mergeBase(ctx, repository, base, head)
	if err == nil && meet == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "No common ancestor between %s and %s.", from, to))
		return
	}
	var ahead, behind, ends []*FakeGitCommit
	var files []map[string]any
	for _, step := range []func(){
		func() { ahead, err = self.host.commits(ctx, repository, 0, head, "^"+base) },
		func() { behind, err = self.host.commits(ctx, repository, 0, base, "^"+head) },
		func() { ends, err = self.host.commits(ctx, repository, 0, "--no-walk=unsorted", base, meet) },
		func() { files, err = self.fileObjects(repository, meet, head) },
	} {
		if err == nil {
			step()
		}
	}
	if err != nil || len(ends) == 0 {
		self.refuseError(errors.Join(ErrFakeGitProgram, err))
		return
	}
	status := "identical"
	switch {
	case 0 < len(ahead) && 0 < len(behind):
		status = "diverged"
	case 0 < len(ahead):
		status = "ahead"
	case 0 < len(behind):
		status = "behind"
	}
	total := len(ahead)
	// oldest first; Forgejo gives them newest first
	if self.site.Dialect != FakeGitForgejo {
		slices.Reverse(ahead)
	}
	self.json(http.StatusOK, map[string]any{
		"status": status, "ahead_by": total, "behind_by": len(behind), "total_commits": total,
		"base_commit": self.commitObject(repository, ends[0]), "merge_base_commit": self.commitObject(repository, ends[len(ends)-1]),
		"commits": self.commitObjects(repository, ahead[:min(len(ahead), self.host.settings.CompareCommitMaxCount)]), "files": files,
		"html_url": fmt.Sprintf("%s/%s/compare/%s", self.site.webBase(), self.host.fullNameOf(repository), self.r.PathValue("range")),
	})
}

// GraphQL's mutations on a pull request's draft, by its node id.
var fakeGitGraphqlDraft = regexp.MustCompile(`\b(markPullRequestReadyForReview|convertPullRequestToDraft)\b`)
var fakeGitGraphqlNode = regexp.MustCompile(`"PR_(\d+)"`)

func (self *fakeGitCall) serveGraphql() {
	var body struct {
		Query     string          `json:"query"`
		Variables json.RawMessage `json:"variables"`
	}
	if !self.decode(&body) {
		return
	}
	mutations := fakeGitGraphqlDraft.FindAllString(body.Query, -1)
	node := fakeGitGraphqlNode.FindStringSubmatch(body.Query)
	if node == nil {
		node = fakeGitGraphqlNode.FindStringSubmatch(string(body.Variables))
	}
	if self.principal == nil {
		self.refuse(fakeGitRefuse(http.StatusUnauthorized, "This endpoint requires you to be authenticated."))
		return
	}
	if len(mutations) != 1 || node == nil {
		err := self.host.keepUnscripted("a GraphQL query: %s", strings.Join(strings.Fields(body.Query), " "))
		self.json(http.StatusOK, map[string]any{"data": nil, "errors": []map[string]any{{"type": "UNSCRIPTED", "message": err.Error()}}})
		return
	}
	id, _ := strconv.ParseInt(node[1], 10, 64)
	repository, pull := func() (*fakeGitRepository, *fakeGitPull) {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		for _, repository := range self.host.repositories {
			for _, pull := range repository.pulls {
				if pull.id == id {
					self.request.Repository = repository.fullNameWithLock()
					return repository, pull
				}
			}
		}
		return nil, nil
	}()
	refusal := fakeGitRefuse(http.StatusNotFound, "Could not resolve to a node with the global id of 'PR_%d'.", id)
	draft := mutations[0] == "convertPullRequestToDraft"
	if pull != nil {
		refusal = self.host.changePull(repository, self.principal, pull, func(pull *FakeGitPull, now time.Time) *FakeGitRefusal {
			if !pull.Open {
				return fakeGitRefuse(http.StatusUnprocessableEntity, "Pull request is closed.")
			}
			pull.Draft = draft
			return nil
		})
	}
	if refusal != nil {
		self.json(http.StatusOK, map[string]any{"data": map[string]any{mutations[0]: nil}, "errors": []map[string]any{
			{"type": map[int]string{http.StatusNotFound: "NOT_FOUND", http.StatusForbidden: "FORBIDDEN"}[refusal.Status], "message": refusal.Message},
		}})
		return
	}
	self.applied()
	view := self.host.pullView(repository, pull)
	self.json(http.StatusOK, map[string]any{"data": map[string]any{mutations[0]: map[string]any{
		"pullRequest": map[string]any{"id": fmt.Sprintf("PR_%d", id), "number": view.Number, "isDraft": view.Draft, "headRefOid": view.HeadCommit},
	}}})
}

// A path's parts escaped for an address.
func fakeGitEscape(name string) string {
	return (&url.URL{Path: name}).EscapedPath()
}

// Whether ctx's end is why err came, so a client that left isn't a failure of the fake's.
func fakeGitLeft(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() != nil
}
