//go:build !js

package computetest_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// When the tests' holders sign.
var releaseSigned = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func releasePair(t *testing.T, number int) *computetest.FakeReleasePair {
	t.Helper()
	pair, err := computetest.NewFakeReleasePair("", number)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func newRelease(t *testing.T, args *computetest.FakeReleaseArgs) *computetest.FakeRelease {
	t.Helper()
	if args.Signed.IsZero() {
		args.Signed = releaseSigned
	}
	release, err := computetest.NewFakeRelease(args)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func newReleaseSite(t *testing.T) *computetest.FakeReleaseSite {
	t.Helper()
	site, err := computetest.NewFakeReleaseSite(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	return site
}

// Whether each kind's signature of a release verifies over its sums under pair: the Ed25519 one of both files it is in,
// and the ML-DSA-87 one.
func releaseSignaturesGood(t *testing.T, release *computetest.FakeRelease, pair *computetest.FakeReleasePair) (bool, bool) {
	t.Helper()
	keys := pair.Keys()
	lines, err := releasesig.ParseSigs(release.Signatures)
	if err != nil {
		t.Fatal(err)
	}
	ed25519Good, mldsaGood := false, false
	for _, line := range lines {
		switch line.Name {
		case releasesig.Ed25519Name:
			alone, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(release.Signature), "\n"))
			if err != nil || !bytes.Equal(alone, line.Signature) {
				t.Errorf("SHA256SUMS.sig is not the Ed25519 signature of SHA256SUMS.sigs: %v", err)
			}
			ed25519Good = ed25519.Verify(keys.Ed25519[0], release.Sums, line.Signature)
		case releasesig.MlDsa87Name:
			mldsaGood = mldsa.Verify(keys.MlDsa87[0], release.Sums, line.Signature, &mldsa.Options{Context: releasesig.ReleaseContext}) == nil
		}
	}
	return ed25519Good, mldsaGood
}

// A GET that follows redirects, its status and body.
func releaseGet(t *testing.T, client *http.Client, address string) (int, []byte, error) {
	t.Helper()
	client.CheckRedirect = nil
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("User-Agent", "ur")
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024*1024))
	return response.StatusCode, body, err
}

func TestFakeReleasePairsRepeatAndDiffer(t *testing.T) {
	lines := func(pair *computetest.FakeReleasePair) (string, string) {
		install, err := pair.InstallKeyLine()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(pair.MldsaKey.PublicKey().Bytes())
		return install, base64.RawStdEncoding.EncodeToString(digest[:])
	}
	first := releasePair(t, 1)
	fingerprint, err := first.InstallKeyFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	install, digest := lines(first)
	// a `ur` built on one machine pins what a test signs with on another, so the keys never change
	if fingerprint != "SHA256:gOen+0/Lyyr5FNoIAt/FJgEyevwGp6JW2u7hstBb1aw" || digest != "adrkNBoX9Uqr4m8KWCKcmf8HeRl6KemWdlkr+FU2p1o" {
		t.Fatalf("pair 1 is no longer the pair test builds pin: %s %s", fingerprint, digest)
	}
	seen := map[string]bool{install: true, digest: true}
	for _, number := range []int{2, 3} {
		pair := releasePair(t, number)
		install, digest := lines(pair)
		if pair.Number != number || seen[install] || seen[digest] {
			t.Fatalf("pair %d repeats a key", number)
		}
		seen[install], seen[digest] = true, true
	}
	mixed := releasePair(t, 2).Mixed(first)
	mixedInstall, mixedDigest := lines(mixed)
	if second, _ := lines(releasePair(t, 2)); mixedInstall != second || mixedDigest != digest {
		t.Fatal("a mixed pair is not one's Ed25519 key beside the other's ML-DSA-87 key")
	}
	if _, err := computetest.NewFakeReleasePair("", 0); !errors.Is(err, computetest.ErrFakeReleaseArgs) {
		t.Fatalf("a pair numbered 0: %v", err)
	}
}

func TestFakeReleaseIsSignedByBothKeys(t *testing.T) {
	pair := releasePair(t, 1)
	release := newRelease(t, &computetest.FakeReleaseArgs{
		Version: "0.4.2-1", Pair: pair,
		Files: map[string][]byte{"ur-0.4.2-1-linux-arm64.tar.gz": []byte("an archive\n")},
	})
	if ed25519Good, mldsaGood := releaseSignaturesGood(t, release, pair); !ed25519Good || !mldsaGood {
		t.Fatalf("a good release's signatures: ed25519 %t mldsa %t", ed25519Good, mldsaGood)
	}
	if ed25519Good, mldsaGood := releaseSignaturesGood(t, release, releasePair(t, 2)); ed25519Good || mldsaGood {
		t.Fatalf("pair 2 verifies pair 1's release: ed25519 %t mldsa %t", ed25519Good, mldsaGood)
	}
	statement := struct {
		Version         string
		Artifacts       []string
		Signed, Expires time.Time
		Sizes           map[string]int64
	}{}
	if err := json.Unmarshal(release.Statement, &statement); err != nil {
		t.Fatal(err)
	}
	if statement.Version != "0.4.2-1" || !statement.Signed.Equal(releaseSigned) ||
		statement.Expires.Sub(statement.Signed) != 60*24*time.Hour || len(statement.Artifacts) != 20 ||
		statement.Sizes["ur-0.4.2-1-linux-arm64.tar.gz"] != 11 {
		t.Fatalf("the statement: %+v", statement)
	}
	lines := strings.Split(strings.TrimSuffix(string(release.Sums), "\n"), "\n")
	if len(lines) != 21 || !strings.Contains(string(release.Sums), "  ur-release.json\n") {
		t.Fatalf("the sums list %d files", len(lines))
	}
	for _, args := range []*computetest.FakeReleaseArgs{
		{Version: "0.4.2", Pair: pair, Signed: releaseSigned},
		{Version: "0.4.2-1", Signed: releaseSigned},
		{Version: "0.4.2-1", Pair: pair},
		{Version: "0.4.2-1", Pair: pair, Signed: releaseSigned, Files: map[string][]byte{"other": nil}},
		{Version: "0.4.2-1", Pair: pair, Signed: releaseSigned, Files: map[string][]byte{"ur-0.4.2-1-linux-arm64.tar.gz": {}}},
		{Version: "0.4.2-1", Pair: pair, Signed: releaseSigned, Break: "other"},
	} {
		if _, err := computetest.NewFakeRelease(args); !errors.Is(err, computetest.ErrFakeReleaseArgs) {
			t.Errorf("%+v: %v", args, err)
		}
	}
}

// Each broken release is wrong in its own way and no other.
func TestFakeReleaseBreaksOneThing(t *testing.T) {
	pair := releasePair(t, 1)
	good := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.3-1", Pair: pair})
	for _, how := range computetest.FakeReleaseBreaks() {
		release := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.3-1", Pair: pair, Break: how})
		ed25519Good, mldsaGood := releaseSignaturesGood(t, release, pair)
		wantEd25519 := !strings.Contains(string(how), "ed25519-signature")
		wantMldsa := !strings.Contains(string(how), "mldsa-signature")
		if ed25519Good != wantEd25519 || mldsaGood != wantMldsa {
			t.Errorf("%s: ed25519 %t, wanted %t; mldsa %t, wanted %t", how, ed25519Good, wantEd25519, mldsaGood, wantMldsa)
		}
		if !bytes.Equal(release.Statement, good.Statement) {
			t.Errorf("%s: another statement", how)
		}
		sumsChanged := how == computetest.FakeReleaseOtherStatement || how == computetest.FakeReleaseUnlistedStatement
		if bytes.Equal(release.Sums, good.Sums) == sumsChanged {
			t.Errorf("%s: the sums changed is %t", how, !sumsChanged)
		}
		name := "ur-0.4.3-1-linux-amd64.tar.gz"
		if bytes.Equal(release.Files[name], good.Files[name]) == (how == computetest.FakeReleaseOtherArtifacts) ||
			len(release.Files[name]) != len(good.Files[name]) {
			t.Errorf("%s: %s is %q", how, name, release.Files[name])
		}
	}
}

// What a release publishes passes the check that every updater of ours makes, under its pair's keys or those beside a
// spare's, and one whose sums lack a signature, or have one that isn't theirs, does not. The one signature a break of the
// namespace is about is install.sh's, which that check never reads.
func TestFakeReleasePublishedPassesTheProductsCheck(t *testing.T) {
	const version = "2026.12.10-2"
	const archive = "ur-" + version + "-linux-amd64.tar.gz"
	pair := releasePair(t, 1)
	check := func(release *computetest.FakeRelease, keys releasesig.Keys) error {
		published := release.Published()
		_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, keys, releasesig.Release{
			Version: version, Sha256Sums: published[releasesig.Sha256SumsName], Sig: published[releasesig.SigName], Sigs: published[releasesig.SigsName],
		}, archive)
		return err
	}
	good := newRelease(t, &computetest.FakeReleaseArgs{Version: version, Pair: pair})
	if err := check(good, pair.Keys()); err != nil {
		t.Errorf("a good release: %v", err)
	}
	if err := check(good, releasePair(t, 2).Keys()); err == nil {
		t.Error("pair 2's keys take pair 1's release")
	}
	spare := releasePair(t, 2)
	both := pair.Keys()
	both.Ed25519, both.MlDsa87 = append(both.Ed25519, spare.Keys().Ed25519...), append(both.MlDsa87, spare.Keys().MlDsa87...)
	for _, signed := range []struct {
		by     *computetest.FakeReleasePair
		refuse bool
	}{
		{by: pair}, {by: spare.Mixed(pair)}, {by: spare}, {by: pair.Mixed(releasePair(t, 3)), refuse: true}, {by: releasePair(t, 3).Mixed(pair), refuse: true},
	} {
		if err := check(newRelease(t, &computetest.FakeReleaseArgs{Version: version, Pair: signed.by}), both); (err != nil) != signed.refuse {
			t.Errorf("a release by %+v under two keys of each kind: %v, wanted refused %t", signed.by.Number, err, signed.refuse)
		}
	}
	for _, how := range computetest.FakeReleaseBreaks() {
		release := newRelease(t, &computetest.FakeReleaseArgs{Version: version, Pair: pair, Break: how})
		wantRefused := strings.Contains(string(how), "ed25519-signature") || strings.Contains(string(how), "mldsa-signature")
		if err := check(release, pair.Keys()); (err != nil) != wantRefused {
			t.Errorf("%s: %v, wanted refused %t", how, err, wantRefused)
		}
	}
}

// ssh-keygen itself verifies the sums, as install.sh asks it to, where the machine has one.
func TestFakeReleaseVerifiesWithSshKeygen(t *testing.T) {
	program, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on this machine")
	}
	pair := releasePair(t, 1)
	release := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.2-1", Pair: pair})
	installLine, err := pair.InstallSignerLine()
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	signers, signature := filepath.Join(directory, "signers"), filepath.Join(directory, "sums.sshsig")
	for path, content := range map[string][]byte{signers: []byte(installLine + "\n"), signature: release.InstallSignature} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, sums := range [][]byte{release.Sums, append([]byte("x"), release.Sums...)} {
		command := exec.CommandContext(t.Context(), program, "-Y", "verify", "-f", signers, "-I", computetest.FakeInstallNamespace, "-n", computetest.FakeInstallNamespace, "-s", signature)
		command.Stdin = bytes.NewReader(sums)
		output, err := command.CombinedOutput()
		if good := bytes.Equal(sums, release.Sums); (err == nil) != good {
			t.Errorf("ssh-keygen over the signed bytes is %t: %v\n%s", good, err, output)
		}
	}
}

func TestFakeReleaseSiteServesReplaysAndLogs(t *testing.T) {
	site := newReleaseSite(t)
	pair := releasePair(t, 1)
	latest := computetest.FakeReleaseStatementUrl
	if status, _, err := releaseGet(t, site.Client(), latest); err != nil || status != http.StatusNotFound {
		t.Fatalf("before a promotion the newest statement answers %d: %v", status, err)
	}
	older := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.4-1", Pair: pair})
	newer := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.5-1", Pair: pair, Signed: releaseSigned.Add(time.Hour)})
	for _, release := range []*computetest.FakeRelease{older, newer} {
		if err := site.Promote(release); err != nil {
			t.Fatal(err)
		}
	}
	if _, body, err := releaseGet(t, site.Client(), latest); err != nil || !bytes.Equal(body, newer.Statement) {
		t.Fatalf("the newest statement is not that of the newest promoted: %v", err)
	}
	if err := site.Replay("0.4.4-1"); err != nil {
		t.Fatal(err)
	}
	if _, body, err := releaseGet(t, site.Client(), latest); err != nil || !bytes.Equal(body, older.Statement) {
		t.Fatalf("a replay does not serve the older statement: %v", err)
	}
	// GitHub answers every file of the Latest by its name alone, and none of a release that isn't the Latest
	index := len(site.Requests())
	for name, want := range older.Published() {
		if status, body, err := releaseGet(t, site.Client(), computetest.FakeReleaseLatestUrl+"/"+name); err != nil || status != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("the Latest's %s answers %d: %v", name, status, err)
		}
	}
	name := computetest.FakeReleaseArtifactName("0.4.5-1", computetest.FakeReleaseTarGz, "linux", "arm64")
	if status, _, err := releaseGet(t, site.Client(), computetest.FakeReleaseLatestUrl+"/"+name); err != nil || status != http.StatusNotFound {
		t.Errorf("a file of another release answers %d among the Latest's: %v", status, err)
	}
	if asked := site.StatementsAsked(index); asked != 1 {
		t.Errorf("the newest statement was asked for %d times among the Latest's files", asked)
	}
	if err := site.Replay("0.4.6-1"); !errors.Is(err, computetest.ErrFakeReleaseArgs) {
		t.Fatalf("a replay of a release never promoted: %v", err)
	}

	index = len(site.Requests())
	status, body, err := releaseGet(t, site.Client(), computetest.FakeReleaseArtifactUrl+"/v0.4.5-1/"+name)
	if err != nil || status != http.StatusOK || !bytes.Equal(body, newer.Files[name]) {
		t.Fatalf("the archive answers %d: %v", status, err)
	}
	requests := site.RequestsSince(index)
	if len(requests) != 2 || requests[0].Status != http.StatusFound || requests[1].ByteCount != int64(len(newer.Files[name])) {
		t.Fatalf("a download is a redirect and a file: %+v", requests)
	}
	if read := site.FilesRead(index); len(read) != 1 || read[0] != name {
		t.Fatalf("a download reads %q", read)
	}
	// a check asks once which release is the Latest, whatever redirects it follows from there
	if asked := site.StatementsAsked(0); asked != 4 || site.StatementsAsked(index) != 0 {
		t.Fatalf("the newest statement was asked for %d times, and %d by a download", asked, site.StatementsAsked(index))
	}
	for name, want := range newer.Published() {
		if status, body, err := releaseGet(t, site.Client(), computetest.FakeReleaseArtifactUrl+"/v0.4.5-1/"+name); err != nil || status != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("%s of the newer release answers %d: %v", name, status, err)
		}
	}
	// the same version again, with no Ed25519 signature, withdraws the files that held it
	unsigned := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.5-1", Pair: pair, Break: computetest.FakeReleaseNoEd25519Signature})
	if err := site.Promote(unsigned); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{releasesig.SigName, computetest.FakeReleaseInstallSignatureName} {
		if status, _, err := releaseGet(t, site.Client(), computetest.FakeReleaseArtifactUrl+"/v0.4.5-1/"+name); err != nil || status != http.StatusNotFound {
			t.Errorf("%s of a release without one answers %d: %v", name, status, err)
		}
		if status, _, err := releaseGet(t, site.Client(), computetest.FakeReleaseLatestUrl+"/"+name); err != nil || status != http.StatusNotFound {
			t.Errorf("%s of a Latest without one answers %d: %v", name, status, err)
		}
	}
	if err := site.CheckAnonymous(0, "0.4.2", "dana"); err != nil {
		t.Fatalf("Go's own client names someone: %v", err)
	}
	if err := site.Err(); err != nil {
		t.Fatal(err)
	}
}

// UPD-8's check fails for each thing a request could say about who sent it.
func TestFakeReleaseSiteFindsWhatNamesSomeone(t *testing.T) {
	site := newReleaseSite(t)
	address := computetest.FakeReleaseStatementUrl
	for name, change := range map[string]func(request *http.Request){
		"a query":      func(request *http.Request) { request.URL.RawQuery = "from=0.4.2-1" },
		"a cookie":     func(request *http.Request) { request.Header.Set("Cookie", "id=1") },
		"a version":    func(request *http.Request) { request.Header.Set("User-Agent", "ur/0.4.2-1") },
		"an account":   func(request *http.Request) { request.Header.Set("X-Network", "dana") },
		"another name": func(request *http.Request) { request.Header.Set("Accept", "dana") },
		"a HEAD":       func(request *http.Request) { request.Method = http.MethodHead },
	} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("User-Agent", "ur")
		change(request)
		index := len(site.Requests())
		response, err := site.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if err := site.CheckAnonymous(index, "dana"); !errors.Is(err, computetest.ErrFakeReleaseNamesSomeone) {
			t.Errorf("%s passes: %v", name, err)
		}
	}
}

// The pin alone changes, whether it was empty or our own key's, and a script that pins none, or two, is refused.
func TestFakeInstallScriptPinsThePair(t *testing.T) {
	pair := releasePair(t, 1)
	line, err := pair.InstallSignerLine()
	if err != nil {
		t.Fatal(err)
	}
	for _, pinned := range []string{"", `ur-install namespaces="ur-install" ssh-ed25519 AAAA`} {
		script := "main() {\n    release_signer='" + pinned + "'\n    prefix=/usr/local\n}\n"
		changed, err := computetest.FakeInstallScript([]byte(script), pair)
		if want := "main() {\n    release_signer='" + line + "'\n    prefix=/usr/local\n}\n"; err != nil || string(changed) != want {
			t.Errorf("the script that pins %q: %v\n%s", pinned, err, changed)
		}
		if _, err := computetest.FakeInstallScript([]byte(script+script), pair); !errors.Is(err, computetest.ErrFakeReleaseScript) {
			t.Errorf("a script with two pins: %v", err)
		}
	}
	if _, err := computetest.FakeInstallScript([]byte("main() {\n}\n"), pair); !errors.Is(err, computetest.ErrFakeReleaseScript) {
		t.Fatalf("a script with no pin: %v", err)
	}
}

// Every fault changes what its reader gets, counts it, and stops at its count.
func TestFakeFileSiteFaults(t *testing.T) {
	site, err := computetest.NewFakeFileSite(&computetest.FakeFileSiteArgs{
		Settings: &computetest.FakeFileSiteSettings{ChunkByteCount: 1024, EndlessMaxByteCount: 1024 * 1024 * 1024},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	address := "https://files.example/a/file"
	file := []byte("the file\n")
	if err := errors.Join(site.PutBytes(address, file), site.PutBytes("https://files.example/other", []byte("another file\n"))); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		fault  *computetest.FakeFileFault
		status int
		body   string
		fails  bool
	}{
		{&computetest.FakeFileFault{Kind: computetest.FakeFileWithheld}, http.StatusNotFound, "not found\n", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileStatus}, http.StatusServiceUnavailable, "Service Unavailable\n", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileStatus, Status: http.StatusTeapot}, http.StatusTeapot, "I'm a teapot\n", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileBroken, At: 4}, http.StatusOK, "the gile\n", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileSwapped, Body: []byte("other")}, http.StatusOK, "other", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFilePadded, ByteCount: 3}, http.StatusOK, "the file\nxxx", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFilePadded, ByteCount: 3, Unnamed: true}, http.StatusOK, "the file\nxxx", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileShort, At: 3}, http.StatusOK, "the", false},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileCut, At: 3}, http.StatusOK, "the", true},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileRedirected, Location: "https://files.example/other"}, http.StatusOK, "another file\n", false},
	} {
		test.fault.Address, test.fault.Count = "https://files.example/a/*", 1
		fault, err := site.AddFault(test.fault)
		if err != nil {
			t.Fatal(err)
		}
		status, body, err := releaseGet(t, site.Client(), address)
		if status != test.status || string(body) != test.body || (err != nil) != test.fails || fault.Acted() != 1 {
			t.Errorf("%s: %d %q %v, acted %d", fault.Kind, status, body, err, fault.Acted())
		}
		if status, body, err := releaseGet(t, site.Client(), address); status != http.StatusOK || !bytes.Equal(body, file) || err != nil || fault.Acted() != 1 {
			t.Errorf("%s did not stop at its count: %d %q %v", fault.Kind, status, body, err)
		}
	}
	if err := site.Err(); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []*computetest.FakeFileFault{
		{Kind: computetest.FakeFileWithheld}, {Kind: "other", Address: address}, {Kind: computetest.FakeFileRedirected, Address: address},
		{Kind: computetest.FakeFilePadded, Address: address}, {Kind: computetest.FakeFileCut, Address: address, At: -1},
	} {
		if _, err := site.AddFault(fault); !errors.Is(err, computetest.ErrFakeFileArgs) {
			t.Errorf("the fault %+v: %v", fault, err)
		}
	}
}

// A padded answer names its true length, or none, so a reader learns of the bytes past the file from the length or only
// from reading them.
func TestFakeFileSitePadsWithAndWithoutALength(t *testing.T) {
	site, err := computetest.NewFakeFileSite(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	const address = "https://files.example/a/file"
	if err := site.PutBytes(address, []byte("the file\n")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		unnamed bool
		length  int64
	}{{false, 12}, {true, -1}} {
		if _, err := site.AddFault(&computetest.FakeFileFault{Kind: computetest.FakeFilePadded, Address: address, ByteCount: 3, Unnamed: test.unnamed}); err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := site.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "the file\nxxx" || response.ContentLength != test.length {
			t.Errorf("unnamed %t: %q under the length %d, %v", test.unnamed, body, response.ContentLength, err)
		}
		site.ClearFaults()
	}
}

// A fault that would leave an answer as it is takes none, so Acted never names one that reached no reader.
func TestFakeFileSiteFaultsCountWhereTheyAct(t *testing.T) {
	site, err := computetest.NewFakeFileSite(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	const host = "https://files.example"
	if err := errors.Join(site.Absent(host+"/a/"), site.PutBytes(host+"/a/file", []byte("the file\n")), site.PutBytes(host+"/a/empty", nil),
		site.Redirect(host+"/a/moved", host+"/a/file")); err != nil {
		t.Fatal(err)
	}
	client := site.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	answer := func(method string, name string) (int, string) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), method, host+"/a/"+name, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, string(body) + response.Header.Get("Location")
	}
	for _, test := range []struct {
		fault  *computetest.FakeFileFault
		method string
		name   string
	}{
		{&computetest.FakeFileFault{Kind: computetest.FakeFileWithheld}, http.MethodGet, "none"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileStatus, Status: http.StatusNotFound}, http.MethodGet, "none"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileBroken}, http.MethodGet, "none"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileBroken}, http.MethodGet, "empty"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileBroken}, http.MethodGet, "moved"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileBroken}, http.MethodHead, "file"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileSwapped, Body: []byte("the file\n")}, http.MethodGet, "file"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileCut, At: 9}, http.MethodGet, "file"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileShort, At: 9}, http.MethodGet, "file"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileShort}, http.MethodGet, "none"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileEndless}, http.MethodHead, "file"},
		{&computetest.FakeFileFault{Kind: computetest.FakeFileRedirected, Location: host + "/a/file"}, http.MethodGet, "moved"},
	} {
		wantStatus, want := answer(test.method, test.name)
		test.fault.Address = host + "/a/" + test.name
		fault, err := site.AddFault(test.fault)
		if err != nil {
			t.Fatal(err)
		}
		if status, got := answer(test.method, test.name); status != wantStatus || got != want || fault.Acted() != 0 {
			t.Errorf("%s on %s %s: got %d %q and acted %d, want %d %q and none", fault.Kind, test.method, test.name, status, got, fault.Acted(), wantStatus, want)
		}
		if _, err := site.AddFault(fault); !errors.Is(err, computetest.ErrFakeFileArgs) {
			t.Errorf("%s added twice: %v", fault.Kind, err)
		}
		site.ClearFaults()
	}
	if err := site.Err(); err != nil {
		t.Fatal(err)
	}
	// a method the site does not answer reaches no fault
	fault, err := site.AddFault(&computetest.FakeFileFault{Kind: computetest.FakeFileStatus, Address: host + "/a/file"})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := answer(http.MethodPost, "file"); status != http.StatusNotImplemented || fault.Acted() != 0 || !errors.Is(site.Err(), computetest.ErrFakeFileUnscripted) {
		t.Errorf("a POST: %d, acted %d, %v", status, fault.Acted(), site.Err())
	}
}

// An endless answer goes on as long as its reader does, and a reader with no bound is a failure and never a full disk.
func TestFakeFileSiteEndlessAnswer(t *testing.T) {
	// less than a connection's buffers hold would blame the bounded reader for what the kernel took
	maxByteCount := int64(64 * 1024 * 1024)
	site, err := computetest.NewFakeFileSite(&computetest.FakeFileSiteArgs{
		Settings: &computetest.FakeFileSiteSettings{ChunkByteCount: 32 * 1024, EndlessMaxByteCount: maxByteCount},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	address := "https://files.example/latest.json"
	if err := site.PutBytes(address, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	fault, err := site.AddFault(&computetest.FakeFileFault{Kind: computetest.FakeFileEndless, Address: address})
	if err != nil {
		t.Fatal(err)
	}
	read := func(limit int64) (int64, error) {
		response, err := site.Client().Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.ContentLength != -1 {
			t.Errorf("an endless answer names a length, %d", response.ContentLength)
		}
		return io.Copy(io.Discard, io.LimitReader(response.Body, limit))
	}
	if count, err := read(64*1024 + 1); count != 64*1024+1 || err != nil {
		t.Fatalf("a bounded reader read %d: %v", count, err)
	}
	if err := site.Err(); err != nil {
		t.Fatalf("a bounded reader: %v", err)
	}
	if count, err := read(1024 * 1024 * 1024); err == nil || maxByteCount+32*1024 < count {
		t.Fatalf("an unbounded reader read %d: %v", count, err)
	}
	if err := site.Err(); !errors.Is(err, computetest.ErrFakeFileUnbounded) || fault.Acted() != 2 {
		t.Fatalf("an unbounded reader: %v, acted %d", err, fault.Acted())
	}
}

func TestFakeFileSiteHoldsAnAnswer(t *testing.T) {
	site := newReleaseSite(t)
	if err := site.Promote(newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.3-1", Pair: releasePair(t, 1)})); err != nil {
		t.Fatal(err)
	}
	fault, err := site.Fault("SHA256SUMS", computetest.FakeFileHeld)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	client := site.Client()
	go func() {
		response, err := client.Get(site.Address("SHA256SUMS"))
		if err != nil {
			done <- 0
			return
		}
		response.Body.Close()
		done <- response.StatusCode
	}()
	<-fault.Arrived()
	select {
	case status := <-done:
		t.Fatalf("a held answer came: %d", status)
	default:
	}
	fault.Release()
	if status := <-done; status != http.StatusOK || fault.Acted() != 1 {
		t.Fatalf("the released answer: %d, acted %d", status, fault.Acted())
	}
}

func TestFakeFileSiteNamesUnscriptedCalls(t *testing.T) {
	site := newReleaseSite(t)
	for _, address := range []string{computetest.FakeReleaseScriptUrl + "x", "https://release-assets.example/other"} {
		if status, _, err := releaseGet(t, site.Client(), address); err != nil || status != http.StatusNotImplemented {
			t.Errorf("%s answers %d: %v", address, status, err)
		}
	}
	response, err := site.Client().Post(computetest.FakeReleaseScriptUrl+"/report", "text/plain", strings.NewReader("a report"))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if err := site.Err(); !errors.Is(err, computetest.ErrFakeFileUnscripted) || !strings.Contains(err.Error(), "POST") || len(site.Requests()) != 3 {
		t.Fatalf("three unscripted calls: %v", err)
	}
	if _, err := site.DialContext(t.Context(), "tcp", "elsewhere.example:443"); !errors.Is(err, computetest.ErrFakeHostUnserved) {
		t.Fatalf("a host never named: %v", err)
	}
}

// A real program reaches the site by a listener of the test's own or by its proxy, trusting its root alone.
func TestFakeFileSiteServesARealProgram(t *testing.T) {
	program, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is not on this machine")
	}
	site := newReleaseSite(t)
	release := newRelease(t, &computetest.FakeReleaseArgs{Version: "0.4.3-1", Pair: releasePair(t, 1)})
	if err := site.Promote(release); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(root, site.RootPem(), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy, err := site.Proxy("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := site.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := strings.Cut(strings.TrimPrefix(site.Address(computetest.FakeReleaseStatementName), "https://"), "/")
	for name, route := range map[string][]string{
		"proxy":  {"--proxy", proxy},
		"listen": {"--connect-to", host + ":443:" + listener.String()},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		command := exec.CommandContext(ctx, program, append([]string{"-q", "-fsS", "--cacert", root}, append(route, site.Address(computetest.FakeReleaseStatementName))...)...)
		command.Env = []string{"PATH=/usr/bin:/bin"}
		output, err := command.CombinedOutput()
		cancel()
		if err != nil || !bytes.Equal(output, release.Statement) {
			t.Errorf("curl by the %s: %v\n%s", name, err, output)
		}
	}
	if connects := site.Connects(); len(connects) != 1 || connects[0] != host+":443" {
		t.Errorf("the proxy was asked for %v", connects)
	}
	if requests := site.Requests(); len(requests) != 2 || requests[0].Proxied == requests[1].Proxied {
		t.Errorf("want one request by the proxy and one past it, got %+v", requests)
	}
	if _, err := site.Listen("192.0.2.1:443"); !errors.Is(err, computetest.ErrFakeFileArgs) {
		t.Errorf("a listener off loopback: %v", err)
	}
	if _, err := site.Proxy("192.0.2.1:3128"); !errors.Is(err, computetest.ErrFakeFileArgs) {
		t.Errorf("a proxy off loopback: %v", err)
	}
}
