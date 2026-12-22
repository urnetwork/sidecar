//go:build !js

// What FakeGitHost serves of a repository outside git and the API (git_host.go; DESIGN-COMPUTE §42.10, §43.2): an
// archive of one commit at each forge's own address and in its own layout, the comparisons GitLab and Bitbucket answer,
// and the two pages a link leads to. A public repository's go to anyone; a private one's as its API would.
//
// An archive is git's own (git archive, .gitattributes honored), packed so that the same commit gives the same bytes,
// unless the test has them changed (ServeOtherBytes).

package computetest

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The archives a host of the site serves.
func (self *FakeGitHost) archiveRoutes(mux *http.ServeMux, site *FakeGitSite, host string) {
	archive := func(pattern string) {
		mux.Handle("GET /{owner}/{repo}/"+pattern, self.route(site, "archive", func(call *fakeGitCall) {
			if repository := call.access(fakeGitReadsContents); repository != nil {
				call.serveArchive(repository, call.r.PathValue("archive"))
			}
		}))
	}
	switch {
	case site.Dialect == FakeGitGithub && host == site.ArchiveHost:
		archive("tar.gz/{archive...}")
	case site.Dialect == FakeGitGithub && site.ArchiveHost != "":
		mux.Handle("GET /{owner}/{repo}/archive/{ref...}", self.route(site, "archive", func(call *fakeGitCall) {
			if repository := call.access(fakeGitReadsContents); repository != nil {
				call.serveArchiveRedirect(repository)
			}
		}))
	case site.Dialect == FakeGitGitlab:
		archive("-/archive/{archive...}")
	case site.Dialect == FakeGitBitbucket:
		archive("get/{archive...}")
	default:
		archive("archive/{archive...}")
	}
}

// Sends an archive's caller to the archive host.
func (self *fakeGitCall) serveArchiveRedirect(repository *fakeGitRepository) {
	ref := strings.TrimSuffix(self.r.PathValue("ref"), ".tar.gz")
	if ref == "" {
		ref = "HEAD"
	}
	if _, ok := self.commitOf(repository, ref); !ok {
		return
	}
	host, folder := self.site.ArchiveHost, "tar.gz"
	if host == "" {
		host, folder = self.site.WebHost, "archive"
	}
	location := fmt.Sprintf("https://%s/%s/%s/%s", host, self.host.fullNameOf(repository), folder, fakeGitEscape(ref))
	if folder == "archive" {
		location += ".tar.gz"
	}
	self.w.Header().Set("Location", location)
	self.w.WriteHeader(http.StatusFound)
}

// One commit's files as the forge packs them, named by the rest of the archive's address.
func (self *fakeGitCall) serveArchive(repository *fakeGitRepository, name string) {
	ref, packed := strings.CutSuffix(name, ".tar.gz")
	if !packed && !(self.site.Dialect == FakeGitGithub && self.request.Host == self.site.ArchiveHost) {
		self.serveUnscripted()
		return
	}
	if self.site.Dialect == FakeGitGitlab {
		// the last part is the file's name, which its root repeats
		ref = path.Dir(name)
	}
	commit, ok := self.commitOf(repository, ref)
	if !ok {
		return
	}
	owner, repositoryName, _ := strings.Cut(self.host.fullNameOf(repository), "/")
	root := repositoryName + "-" + strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/tags/")
	switch self.site.Dialect {
	case FakeGitForgejo:
		root = repositoryName
	case FakeGitGitlab:
		root = strings.TrimSuffix(path.Base(name), ".tar.gz")
	case FakeGitBitbucket:
		root = fmt.Sprintf("%s-%s-%s", owner, repositoryName, commit[:12])
	}
	served := func() string {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		substitution := repository.substitutions[commit]
		if substitution == nil {
			return commit
		}
		substitution.served = append(substitution.served, self.request.Index)
		return substitution.commit
	}()
	files, err := self.host.git(self.r.Context(), repository, nil, "archive", "--format=tar", "--prefix="+strings.ReplaceAll(root, "/", "-")+"/", served)
	if err != nil {
		self.refuseError(err)
		return
	}
	body := &bytes.Buffer{}
	writer := gzip.NewWriter(body)
	writer.Write(files)
	writer.Close()
	self.w.Header().Set("Content-Type", "application/x-gzip")
	self.w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", repositoryName+".tar.gz"))
	self.w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	self.w.Write(body.Bytes())
}

// GitLab's and Bitbucket's comparisons.
func (self *FakeGitHost) comparisonRoutes(mux *http.ServeMux, site *FakeGitSite, host string) {
	switch {
	case site.Dialect == FakeGitGitlab && (host == site.ApiHost || host == site.WebHost && site.ApiHost == ""):
		compare := self.route(site, "compare", (*fakeGitCall).serveGitlabCompare)
		mux.HandleFunc("GET /api/v4/projects/{project}/repository/compare", func(w http.ResponseWriter, r *http.Request) {
			// the path names a repository in one part, "owner%2Fname"
			owner, name, _ := strings.Cut(r.PathValue("project"), "/")
			r.SetPathValue("owner", owner)
			r.SetPathValue("repo", name)
			compare.ServeHTTP(w, r)
		})
	case site.Dialect == FakeGitBitbucket && (host == site.ApiHost || host == site.WebHost && site.ApiHost == ""):
		mux.Handle("GET /2.0/repositories/{owner}/{repo}/commits/{ref...}", self.route(site, "compare", (*fakeGitCall).serveBitbucketCommits))
	}
}

// The commits of to that from lacks, newest first, or a 404.
func (self *fakeGitCall) commitsBetween(from string, to string) ([]*FakeGitCommit, bool) {
	repository := self.access(fakeGitReadsContents)
	if repository == nil {
		return nil, false
	}
	ctx := self.r.Context()
	base, head := self.host.resolve(ctx, repository, from), self.host.resolve(ctx, repository, to)
	if from == "" || to == "" || base == "" || head == "" {
		self.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
		return nil, false
	}
	commits, err := self.host.commits(ctx, repository, 0, head, "^"+base)
	if err != nil {
		self.refuseError(err)
		return nil, false
	}
	return commits, true
}

func (self *fakeGitCall) serveGitlabCompare() {
	query := self.r.URL.Query()
	commits, ok := self.commitsBetween(query.Get("from"), query.Get("to"))
	if !ok {
		return
	}
	slices.Reverse(commits)
	listed := []map[string]any{}
	for _, commit := range commits {
		title, _, _ := strings.Cut(commit.Message, "\n")
		listed = append(listed, map[string]any{
			"id": commit.Id, "short_id": commit.Id[:8], "title": title, "message": commit.Message, "parent_ids": commit.Parents,
			"author_name": commit.AuthorName, "author_email": commit.AuthorEmail, "authored_date": fakeGitTime(commit.AuthoredAt),
			"committer_name": commit.CommitterName, "committed_date": fakeGitTime(commit.CommittedAt), "created_at": fakeGitTime(commit.CommittedAt),
		})
	}
	var last any
	if 0 < len(listed) {
		last = listed[len(listed)-1]
	}
	self.json(http.StatusOK, map[string]any{
		"commit": last, "commits": listed, "compare_timeout": false, "compare_same_ref": len(listed) == 0,
	})
}

func (self *fakeGitCall) serveBitbucketCommits() {
	commits, ok := self.commitsBetween(self.r.URL.Query().Get("exclude"), self.r.PathValue("ref"))
	if !ok {
		return
	}
	values := []map[string]any{}
	for _, commit := range fakeGitPage(self, commits) {
		values = append(values, map[string]any{
			"type": "commit", "hash": commit.Id, "date": fakeGitTime(commit.CommittedAt), "message": commit.Message,
			"author": map[string]any{"type": "author", "raw": fmt.Sprintf("%s <%s>", commit.AuthorName, commit.AuthorEmail)},
		})
	}
	body := map[string]any{"values": values, "pagelen": self.host.settings.PageCount}
	if link := self.w.Header().Get("Link"); strings.Contains(link, `rel="next"`) {
		for _, part := range strings.Split(link, ", ") {
			if next, ok := strings.CutSuffix(part, `>; rel="next"`); ok {
				body["next"] = strings.TrimPrefix(next, "<")
			}
		}
	}
	self.json(http.StatusOK, body)
}

// The pages a repository's and a pull request's links open.
func (self *FakeGitHost) pageRoutes(mux *http.ServeMux, site *FakeGitSite) {
	page := func(call *fakeGitCall, title string, lines ...string) {
		body := &strings.Builder{}
		fmt.Fprintf(body, "<!doctype html>\n<html lang=\"en\">\n<title>%s</title>\n<h1>%s</h1>\n", html.EscapeString(title), html.EscapeString(title))
		for _, line := range lines {
			fmt.Fprintf(body, "<p>%s</p>\n", html.EscapeString(line))
		}
		body.WriteString("</html>\n")
		call.w.Header().Set("Content-Type", "text/html; charset=utf-8")
		call.w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
		call.w.Write([]byte(body.String()))
	}
	mux.Handle("GET /{owner}/{repo}", self.route(site, "page", func(call *fakeGitCall) {
		repository := call.access(fakeGitReadsAny)
		if repository == nil {
			return
		}
		object := call.repositoryObject(repository)
		page(call, fmt.Sprint(object["full_name"]), fmt.Sprint(object["description"]), fmt.Sprintf("%v stars", object["stargazers_count"]))
	}))
	mux.Handle("GET /{owner}/{repo}/pull/{number}", self.route(site, "page", func(call *fakeGitCall) {
		repository := call.access(fakeGitReadsPulls)
		if repository == nil {
			return
		}
		number, _ := strconv.Atoi(call.r.PathValue("number"))
		pull := self.pullNumbered(repository, number)
		if pull == nil {
			call.refuse(fakeGitRefuse(http.StatusNotFound, "Not Found"))
			return
		}
		view := self.pullView(repository, pull)
		state := "Closed"
		switch {
		case view.Merged:
			state = "Merged"
		case view.Open && view.Draft:
			state = "Draft"
		case view.Open:
			state = "Open"
		}
		page(call, fmt.Sprintf("%s #%d", view.Title, view.Number), state, view.Body)
	}))
}
