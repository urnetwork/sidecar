//go:build !js

package computetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// One host of each forge an import knows the addresses of, over one store.
func newTestGitForges(t *testing.T) *FakeGitHost {
	t.Helper()
	host := newTestGitHost(t, &FakeGitHostArgs{Sites: append(DefaultFakeGitSites(),
		&FakeGitSite{Dialect: FakeGitGitlab, WebHost: "gitlab.example"},
		&FakeGitSite{Dialect: FakeGitBitbucket, WebHost: "bitbucket.example", ApiHost: "api.bitbucket.example"},
	)})
	addTestGitApp(t, host, &FakeGitRepositoryArgs{Files: map[string]string{"README.md": "# app\n", "run.sh": "#!/bin/sh\n"}, Modes: map[string]string{"run.sh": "100755"}})
	return host
}

// An archive's files by path, and its status.
func readTestGitArchive(t *testing.T, host *FakeGitHost, address string) (map[string]string, []byte) {
	t.Helper()
	response := testGitApi(t, host, "", "GET", address, nil, nil)
	packed, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || response.ContentLength != int64(len(packed)) {
		t.Fatal(address, response.StatusCode, string(packed), err)
	}
	unpacked, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(unpacked)
	files := map[string]string{}
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return files, packed
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			files[header.Name] = fmt.Sprintf("%o %s", header.Mode&0o100, body)
		}
	}
}

// Each forge packs a commit at its own address under its own root, the same bytes every time, until the test has it
// serve others under the commit's name.
func TestFakeGitHostArchives(t *testing.T) {
	host := newTestGitForges(t)
	commit := testGitHead(t, host, "main")
	for address, root := range map[string]string{
		"https://codeload.github.example/acme/app/tar.gz/" + commit:                          "app-" + commit,
		"https://codeload.github.example/acme/app/tar.gz/refs/heads/main":                    "app-main",
		"https://git.example/acme/app/archive/" + commit + ".tar.gz":                         "app",
		"https://gitlab.example/acme/app/-/archive/" + commit + "/app-" + commit + ".tar.gz": "app-" + commit,
		"https://bitbucket.example/acme/app/get/" + commit + ".tar.gz":                       "acme-app-" + commit[:12],
		"https://git.example/api/v1/repos/acme/app/archive/main.tar.gz":                      "app",
	} {
		files, packed := readTestGitArchive(t, host, address)
		if len(files) != 2 || files[root+"/README.md"] != "0 # app\n" || files[root+"/run.sh"] != "100 #!/bin/sh\n" {
			t.Fatal(address, files)
		}
		if _, again := readTestGitArchive(t, host, address); !bytes.Equal(packed, again) {
			t.Fatal(address, "changed")
		}
	}
	for _, address := range []string{testGitGithubRepo + "/tarball/main", "https://github.example/acme/app/archive/main.tar.gz"} {
		if response := testGitApi(t, host, "", "GET", address, nil, nil); response.StatusCode != 302 || response.Header.Get("Location") != "https://codeload.github.example/acme/app/tar.gz/main" {
			t.Fatal(address, response.StatusCode, response.Header)
		}
	}
	substitution, err := host.ServeOtherBytes(t.Context(), testGitApp, commit, map[string]string{"README.md": "# another\n"})
	if err != nil {
		t.Fatal(err)
	}
	address := "https://git.example/acme/app/archive/" + commit + ".tar.gz"
	if files, _ := readTestGitArchive(t, host, address); files["app/README.md"] != "0 # another\n" || files["app/run.sh"] == "" || substitution.ServedCount() != 1 {
		t.Fatal(files, substitution.ServedCount())
	}
	// git itself still tells the truth
	if files, err := host.Files(t.Context(), testGitApp, commit); err != nil || files["README.md"] != "# app\n" {
		t.Fatal(files, err)
	}
	if _, err := host.ServeOtherBytes(t.Context(), testGitApp, commit, nil); err != nil {
		t.Fatal(err)
	}
	if files, _ := readTestGitArchive(t, host, address); files["app/README.md"] != "0 # app\n" {
		t.Fatal(files)
	}
	// a private repository's archive isn't there
	if err := host.ChangeRepository(testGitApp, func(args *FakeGitRepositoryArgs) { args.Private = true }); err != nil {
		t.Fatal(err)
	}
	if response := testGitApi(t, host, "", "GET", address, nil, nil); response.StatusCode != 404 {
		t.Fatal(response.StatusCode)
	}
	checkTestGitHost(t, host)
}

// GitLab's and Bitbucket's own comparisons name the commits between two, oldest first and newest first.
func TestFakeGitHostComparisons(t *testing.T) {
	host := newTestGitForges(t)
	commits := []string{testGitHead(t, host, "main")}
	for i := range 3 {
		commits = append(commits, addTestGitBranch(t, host, testGitMarc, "main", map[string]string{"count": fmt.Sprint(i)}))
	}
	gitlab := struct {
		Commits []struct {
			Id         string `json:"id"`
			AuthorName string `json:"author_name"`
			Message    string `json:"message"`
		} `json:"commits"`
		Timeout bool `json:"compare_timeout"`
	}{}
	testGitApi(t, host, "", "GET", "https://gitlab.example/api/v4/projects/"+url.PathEscape(testGitApp)+"/repository/compare?straight=true&from="+commits[0]+"&to="+commits[3], nil, &gitlab)
	if len(gitlab.Commits) != 3 || gitlab.Commits[0].Id != commits[1] || gitlab.Commits[2].Id != commits[3] || gitlab.Commits[0].AuthorName != "Marc Example" {
		t.Fatalf("%+v", gitlab)
	}
	bitbucket := struct {
		Values []struct {
			Hash   string `json:"hash"`
			Author struct {
				Raw string `json:"raw"`
			} `json:"author"`
		} `json:"values"`
		Next string `json:"next"`
	}{}
	testGitApi(t, host, "", "GET", "https://api.bitbucket.example/2.0/repositories/acme/app/commits/"+commits[3]+"?exclude="+commits[0], nil, &bitbucket)
	if len(bitbucket.Values) != 3 || bitbucket.Values[0].Hash != commits[3] || bitbucket.Values[0].Author.Raw != "Marc Example <marc@users.example>" || bitbucket.Next != "" {
		t.Fatalf("%+v", bitbucket)
	}
	operations := []string{}
	for _, request := range host.Requests() {
		operations = append(operations, request.Operation+" "+request.Repository)
	}
	if !slices.Equal(operations, []string{"compare acme/app", "compare acme/app"}) {
		t.Fatal(strings.Join(operations, ", "))
	}
	checkTestGitHost(t, host)
}
