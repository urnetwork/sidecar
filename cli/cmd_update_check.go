// ur update's check (DESIGN-COMPUTE §45.7, §45.11; D-UPD-2 to D-UPD-5, D-UPD-12, D-UPD-16, D-UPD-17): what it reads,
// what it trusts, and what it keeps.
//
//	read      latest.json from StatementBaseUrl, capped; when it names a release above the one running, above the
//	          floor, or the floor's release signed again later, that release's SHA256SUMS, SHA256SUMS.sig and
//	          SHA256SUMS.mldsa beside it under <version>/, each capped, and the key statements (cmd_update_keys.go)
//	both      both signatures over the sums must verify under the newest pair this build reaches; nothing is used
//	          before they do
//	listed    the sums must list latest.json's bytes, under the name the release signs them as, ur-release.json
//	          (ursums writes it, ur-promote.zsh publishes it as latest.json); the file an install needs is checked
//	          against its own line when it is fetched
//	floor     the person's update state keeps the highest version a verified statement named, and the newest such
//	          statement's signed and expires times; a statement below them is refused, "ur.io sent an older release
//	          statement than one already seen", and no release at or below the running one is offered
//	expires   a statement past its expires still moves ur forward, and ur says it can't confirm it's up to date
//	clock     a statement's age is judged by the latest of the computer's clock, the api's time from its last
//	          answer (within ApiTimeLife) and the newest verified signed time; a clock behind, before signed, or
//	          ahead of the api's time by more than ClockAheadAllowance is named; no time moves the floor or the
//	          signatures
//	caps      what is read before verifying stops at its fixed cap, and an archive or package at the size the
//	          verified latest.json lists for it; what was kept of a download stopped past its cap is removed before any
//	          hash is checked, and the failure names the file and its limit
//
// A check is one GET of a public file, with User-Agent ur and no cookie, query, account, token, id or version, over the
// computer's own routes and HTTPS_PROXY where it is set; a download names only its file. A redirect is followed only
// on its request's own scheme. Nothing about a check is reported anywhere: its result is kept only in the person's
// update state, $XDG_STATE_HOME/ur/update.json.
//
// latest.json's form is ursums' ur-release.json, {"version", "artifacts"}, with §45.7's fields beside them:
// "signed" and "expires", RFC 3339 times, and "sizes", each artifact's size in bytes by its name. ur-promote.zsh and
// ursums write them (the release side of the update, build's ur-promote); a statement without signed or expires is
// refused.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The name the signed sums list latest.json's bytes under: the release's ur-release.json, which a promotion publishes
// as latest.json.
const urUpdateStatementSumName = "ur-release.json"

// The User-Agent of every request: ur, and nothing more (§45.11).
const urUpdateUserAgent = "ur"

// What ur update answers a replayed statement (§45.7's floor).
var errUrUpdateOlderStatement = errors.New("refused: ur.io sent an older release statement than one already seen")

// A release version, yyyy.m.d-code as the release names it, or three numbers alone; compared number by number.
type urUpdateVersion struct {
	text  string
	parts [4]uint64
}

var urUpdateVersionPattern = regexp.MustCompile(`^([0-9]{1,19})\.([0-9]{1,19})\.([0-9]{1,19})(?:-([0-9]{1,19}))?$`)

// text as a release version; an error for anything else, so a version is always a safe folder name.
func parseUrUpdateVersion(text string) (urUpdateVersion, error) {
	match := urUpdateVersionPattern.FindStringSubmatch(text)
	if match == nil {
		return urUpdateVersion{}, fmt.Errorf("%q is not a release version", text)
	}
	version := urUpdateVersion{text: text}
	for i, part := range match[1:] {
		if part == "" {
			continue
		}
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return urUpdateVersion{}, fmt.Errorf("%q is not a release version", text)
		}
		version.parts[i] = value
	}
	return version, nil
}

// A binary's version as its release names it: a release's binary carries yyyy.m.d+code (sidecar.Version), and its tag,
// files, folder and statement spell the same version yyyy.m.d-code.
func urUpdateReleaseName(version string) string {
	return strings.Replace(version, "+", "-", 1)
}

// Negative when self is older than other, zero when the same, positive when newer.
func (self urUpdateVersion) compare(other urUpdateVersion) int {
	for i := range self.parts {
		if self.parts[i] != other.parts[i] {
			if self.parts[i] < other.parts[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// A release statement, latest.json.
type urUpdateStatement struct {
	Version   string           `json:"version"`
	Artifacts []string         `json:"artifacts"`
	Signed    time.Time        `json:"signed"`
	Expires   time.Time        `json:"expires"`
	Sizes     map[string]int64 `json:"sizes"`
}

// latest.json's fields, read as sent: before verifying, only to pick what to fetch and to refuse a replay.
func parseUrUpdateStatement(data []byte) (*urUpdateStatement, urUpdateVersion, error) {
	statement := &urUpdateStatement{}
	// a newer release may add fields an older ur does not know, and the signed sums bind them all
	if err := json.Unmarshal(data, statement); err != nil {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: latest.json does not parse: %w", err)
	}
	version, err := parseUrUpdateVersion(statement.Version)
	if err != nil {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: latest.json: %w", err)
	}
	if statement.Signed.IsZero() || statement.Expires.IsZero() {
		return nil, urUpdateVersion{}, errors.New("refused: latest.json carries no signed or expires time")
	}
	for name, size := range statement.Sizes {
		if size < 0 || !urReleaseSumLine.MatchString(strings.Repeat("0", 64)+"  "+name) {
			return nil, urUpdateVersion{}, fmt.Errorf("refused: latest.json lists a size for %q that is not a file's", name)
		}
	}
	return statement, version, nil
}

// The person's update state (§45.10's state), $XDG_STATE_HOME/ur/update.json.
type urUpdateState struct {
	// The highest version a verified statement named: the floor (D-UPD-3).
	Floor string `json:"floor,omitempty"`
	// SHA-256 of the exact verified statement. Only the background check reuses a match. An install
	// always obtains and checks its own copies of the signed sums.
	StatementHash string `json:"statement_hash,omitempty"`
	// The newest verified statement's signed and expires times.
	Signed  time.Time `json:"signed,omitzero"`
	Expires time.Time `json:"expires,omitzero"`
	// The last check's time, by the computer's clock, and its result.
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Result    string    `json:"result,omitempty"`

	// The daily check's schedule (§45.10; cmd_update_daily.go): "off" once the person ran `ur update --daily off`; the
	// time drawn for the next check; and the daily checks failed in a row since the last one that passed. And when the
	// last check, the person's or the daily one, passed.
	Daily       string    `json:"daily,omitempty"`
	NextCheckAt time.Time `json:"next_check_at,omitzero"`
	FailedCount int       `json:"failed_count,omitempty"`
	GoodAt      time.Time `json:"good_at,omitzero"`
	// `ur update --restart now`'s time: each of the person's daemons started before it restarts at once (§45.8;
	// daemon_update.go).
	RestartAt time.Time `json:"restart_at,omitzero"`
	// The release the console's hint line last named, and when (DESIGN-UI.md CN1; cmd_update_status.go).
	HintVersion string    `json:"hint_version,omitempty"`
	HintAt      time.Time `json:"hint_at,omitzero"`
}

// Where the person's update state is kept.
func (self *urUpdater) statePath() (string, error) {
	directory, err := self.host.stateDirectory(self.cli)
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "update.json"), nil
}

// The state, empty where none is kept yet. A state that does not parse refuses the check: its floor is unknown.
func (self *urUpdater) readState() (*urUpdateState, error) {
	path, err := self.statePath()
	if err != nil {
		return nil, err
	}
	data, err := urReleaseReadBounded(path, self.settings.StatementByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return &urUpdateState{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the update state %s cannot be read: %w", path, err)
	}
	state := &urUpdateState{}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("the update state %s does not parse, so its floor is unknown: remove it to start again", path)
	}
	if state.FailedCount < 0 {
		return nil, fmt.Errorf("the update state %s has a negative retry count", path)
	}
	return state, nil
}

// Writes state whole: a temporary file beside it, then one rename, so a reader sees the old state or the new.
func (self *urUpdater) writeState(state *urUpdateState) error {
	path, err := self.statePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".update.json.*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(append(data, '\n')); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

// The clock as §45.7 reads it.
type urUpdateClock struct {
	// The time a statement's age is judged by.
	now time.Time
	// How far the computer's clock is behind the later of the api's time and the newest signed time, past
	// ClockBehindAllowance or behind signed at all; zero when it is not.
	behind time.Duration
	// The computer's clock is earlier than the newest verified signed time.
	beforeSigned bool
	// How far the computer's clock is ahead of the api's time, past ClockAheadAllowance; zero when it is not.
	ahead time.Duration
}

// §45.7's clock: the latest of the computer's clock, the api's time where it is known, and signed; the api's time
// instead of the clock where the clock runs ahead of it by more than a day.
func judgeUrUpdateClock(settings *urUpdateSettings, clock time.Time, apiTime time.Time, apiKnown bool, signed time.Time) urUpdateClock {
	judged := urUpdateClock{now: clock}
	if apiKnown && settings.ClockAheadAllowance < clock.Sub(apiTime) {
		judged.ahead = clock.Sub(apiTime)
		judged.now = apiTime
	} else if apiKnown && judged.now.Before(apiTime) {
		judged.now = apiTime
	}
	if judged.now.Before(signed) {
		judged.now = signed
	}
	later := signed
	if apiKnown && later.Before(apiTime) {
		later = apiTime
	}
	if clock.Before(signed) {
		judged.beforeSigned = true
		judged.behind = later.Sub(clock)
	} else if settings.ClockBehindAllowance < later.Sub(clock) {
		judged.behind = later.Sub(clock)
	}
	return judged
}

// A distance as the person reads it: days past a day, else hours, else minutes.
func urUpdateDistance(distance time.Duration) string {
	switch {
	case 48*time.Hour <= distance:
		return fmt.Sprintf("%d days", int(distance/(24*time.Hour)))
	case 24*time.Hour <= distance:
		return "a day"
	case 2*time.Hour <= distance:
		return fmt.Sprintf("%d hours", int(distance/time.Hour))
	case 2*time.Minute <= distance:
		return fmt.Sprintf("%d minutes", int(distance/time.Minute))
	case time.Minute <= distance:
		return "a minute"
	}
	return "under a minute"
}

// What one check found.
type urUpdateCheckResult struct {
	// The running release.
	running urUpdateVersion
	// The statement verified by this check, nil where nothing newer than the state's needed verifying.
	statement *urUpdateStatement
	version   urUpdateVersion
	// The verified sums: each listed file's SHA-256 by its name.
	sums map[string]string
	// The state after the check.
	state *urUpdateState
	clock urUpdateClock
}

// Whether a release above the running one was verified now.
func (self *urUpdateCheckResult) newer() bool {
	return self.statement != nil && 0 < self.version.compare(self.running)
}

// Whether the newest verified statement has expired, by the judged time.
func (self *urUpdateCheckResult) expired() bool {
	return !self.state.Expires.IsZero() && self.clock.now.After(self.state.Expires)
}

// The lines a check prints beside its result: the expired statement and the clock, in §45.7's words.
func (self *urUpdateCheckResult) notes() []string {
	notes := []string{}
	if self.expired() {
		notes = append(notes, urUpdateExpiredNote(self.state.Expires))
	}
	if self.clock.beforeSigned {
		notes = append(notes, fmt.Sprintf("This computer's clock is %s behind: it is earlier than the newest release statement's signing.", urUpdateDistance(self.clock.behind)))
	} else if 0 < self.clock.behind {
		notes = append(notes, fmt.Sprintf("This computer's clock is %s behind.", urUpdateDistance(self.clock.behind)))
	}
	if 0 < self.clock.ahead {
		notes = append(notes, fmt.Sprintf("This computer's clock is %s ahead of the api's time, so ur judges by the api's time.", urUpdateDistance(self.clock.ahead)))
	}
	return notes
}

// §45.7's words for an expired statement, which the check and `ur status` print.
func urUpdateExpiredNote(expires time.Time) string {
	return fmt.Sprintf("The newest release statement ur can find expired on %s, so ur can't confirm it's up to date.", expires.UTC().Format(time.DateOnly))
}

// Print clock and expiry notes once, in the preview when it follows or here for a standalone check.
func (self *urUpdater) printCheck(result *urUpdateCheckResult, preview bool) {
	if result.newer() {
		self.cli.printf("ur %s is out (this is %s)\n", result.version.text, result.running.text)
	} else {
		self.cli.printf("ur %s is the newest\n", result.running.text)
	}
	if preview {
		return
	}
	for _, note := range result.notes() {
		self.cli.printf("%s\n", note)
	}
}

// One check (§45.7). Its result, refusals included, is kept in the person's state; the floor moves only on a verified
// statement. It holds the person's update lock from reading the state to writing it (cmd_update_daily.go), waiting for
// a daemon's daily check that holds it, so no two checks can lower the floor between them.
func (self *urUpdater) check(ctx context.Context) (*urUpdateCheckResult, error) {
	running, err := parseUrUpdateVersion(self.host.version)
	if err != nil {
		return nil, fmt.Errorf("this ur's version: %w", err)
	}
	unlock, _, err := self.lockState(true)
	if err != nil {
		return nil, err
	}
	defer unlock()
	state, err := self.readState()
	if err != nil {
		return nil, err
	}
	result, err := self.checkState(ctx, running, state, false)
	if writeErr := self.writeState(state); writeErr != nil && err == nil {
		return nil, fmt.Errorf("the update state could not be kept: %w", writeErr)
	}
	return result, err
}

// check's reads and verification against state, read under the lock, recording the check's time and result in it for
// the caller to write.
func (self *urUpdater) checkState(ctx context.Context, running urUpdateVersion, state *urUpdateState, daily bool) (*urUpdateCheckResult, error) {
	result, err := self.checkWith(ctx, running, state, daily)
	state.CheckedAt = self.host.now()
	if err == nil {
		state.GoodAt = state.CheckedAt
	}
	if err != nil {
		state.Result = err.Error()
	} else if result.newer() {
		state.Result = "newer " + result.version.text
	} else {
		state.Result = "up to date"
	}
	return result, err
}

// check's reads and verification against state, which it moves only on a verified statement.
func (self *urUpdater) checkWith(ctx context.Context, running urUpdateVersion, state *urUpdateState, daily bool) (*urUpdateCheckResult, error) {
	statementData, err := self.fetch(ctx, self.settings.StatementBaseUrl+"/latest.json", "latest.json", self.settings.StatementByteCount)
	if err != nil {
		return nil, err
	}
	sent, version, err := parseUrUpdateStatement(statementData)
	if err != nil {
		return nil, err
	}
	var floor urUpdateVersion
	if state.Floor != "" {
		if floor, err = parseUrUpdateVersion(state.Floor); err != nil {
			return nil, fmt.Errorf("the update state's floor: %w", err)
		}
		order := version.compare(floor)
		if order < 0 || (order == 0 && sent.Signed.Before(state.Signed)) {
			return nil, errUrUpdateOlderStatement
		}
	}
	result := &urUpdateCheckResult{running: running, state: state}
	verify := 0 < version.compare(running) || state.Floor == "" || 0 < version.compare(floor) || sent.Signed.After(state.Signed)
	hash := fmt.Sprintf("%x", sha256.Sum256(statementData))
	if daily && hash == state.StatementHash && state.Floor == version.text {
		result.statement = sent
		result.version = version
	} else if verify || daily {
		sums, err := self.verifyStatement(ctx, version, statementData)
		if err != nil {
			return nil, err
		}
		result.statement = sent
		result.version = version
		result.sums = sums
		state.StatementHash = hash
		if state.Floor == "" || 0 < version.compare(floor) || sent.Signed.After(state.Signed) {
			state.Floor = version.text
			state.Signed = sent.Signed
			state.Expires = sent.Expires
		}
	}
	result.clock = self.releaseClock(ctx, state.Signed)
	return result, nil
}

// Fetches version's signed sums and verifies them and statementData (§45.7's both and listed), answering the sums.
func (self *urUpdater) verifyStatement(ctx context.Context, version urUpdateVersion, statementData []byte) (map[string]string, error) {
	base := self.settings.StatementBaseUrl + "/" + version.text + "/"
	sums, err := self.fetch(ctx, base+"SHA256SUMS", "SHA256SUMS", self.settings.SumsByteCount)
	if err != nil {
		return nil, err
	}
	rsaSignature, err := self.fetch(ctx, base+"SHA256SUMS.sig", "SHA256SUMS.sig", self.settings.SignatureByteCount)
	if err != nil {
		return nil, urUpdateUnsigned(err)
	}
	mldsaSignature, err := self.fetch(ctx, base+"SHA256SUMS.mldsa", "SHA256SUMS.mldsa", self.settings.SignatureByteCount)
	if err != nil {
		return nil, urUpdateUnsigned(err)
	}
	pair, err := self.reachKeys(ctx)
	if err != nil {
		return nil, err
	}
	if err := pair.verify(sums, rsaSignature, mldsaSignature); err != nil {
		return nil, fmt.Errorf("refused: ur %s's SHA256SUMS is not signed by both release keys of pair %d, the newest this ur reaches from its own (signed by release keys this ur can't reach from its own, or not by both): %w", version.text, pair.number, err)
	}
	listed := map[string]string{}
	for index, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		match := urReleaseSumLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("refused: ur %s's SHA256SUMS line %d is not shasum -a 256's", version.text, index+1)
		}
		if _, ok := listed[match[2]]; ok {
			return nil, fmt.Errorf("refused: ur %s's SHA256SUMS lists %s twice", version.text, match[2])
		}
		listed[match[2]] = match[1]
	}
	statementSum := sha256.Sum256(statementData)
	if listed[urUpdateStatementSumName] != hex.EncodeToString(statementSum[:]) {
		return nil, fmt.Errorf("refused: latest.json is not the %s ur %s's signed SHA256SUMS lists", urUpdateStatementSumName, version.text)
	}
	return listed, nil
}

// The refusal of sums one of whose signatures could not be read, for err. One past its cap is a refusal already.
func urUpdateUnsigned(err error) error {
	if strings.HasPrefix(err.Error(), "refused: ") {
		return fmt.Errorf("%w; both signatures are required", err)
	}
	return fmt.Errorf("refused: %w; both signatures are required", err)
}

// The client every request goes through, made once for the update: the computer's own routes, HTTPS_PROXY for https
// where it is set and NO_PROXY leaves the host to it, no cookie jar, and at most RedirectCount redirects, each on its
// request's own scheme.
func (self *urUpdater) httpClient() *http.Client {
	if self.client != nil {
		return self.client
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = func(request *http.Request) (*url.URL, error) {
		if request.URL.Scheme != "https" {
			return nil, nil
		}
		value := self.cli.getenv("HTTPS_PROXY")
		if value == "" {
			value = self.cli.getenv("https_proxy")
		}
		if value == "" || urNoProxyCovers(urNoProxy(self.cli.getenv), request.URL.Hostname()) {
			return nil, nil
		}
		if !strings.Contains(value, "://") {
			value = "http://" + value
		}
		proxy, err := url.Parse(value)
		if err != nil {
			// the parser's own words repeat the value, which may hold a password
			return nil, fmt.Errorf("%w: it names no proxy host", errUrHttpsProxy)
		}
		return proxy, nil
	}
	self.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != via[0].URL.Scheme {
				return errors.New("a redirect to another scheme")
			}
			if self.settings.RedirectCount <= len(via) {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	return self.client
}

// A GET of address, answering its response when the status is 200, nil when 404.
func (self *urUpdater) get(ctx context.Context, address string, name string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", urUpdateUserAgent)
	response, err := self.httpClient().Do(request)
	if err != nil {
		return nil, fmt.Errorf("cannot download %s: %w", name, err)
	}
	switch response.StatusCode {
	case http.StatusOK:
		return response, nil
	case http.StatusNotFound:
		response.Body.Close()
		return nil, nil
	}
	response.Body.Close()
	return nil, fmt.Errorf("cannot download %s: %s", name, response.Status)
}

// address's body, at most limit bytes; an error naming name past them or where there is none.
func (self *urUpdater) fetch(ctx context.Context, address string, name string, limit int64) ([]byte, error) {
	data, found, err := self.fetchOptional(ctx, address, name, limit)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("cannot download %s: there is none", name)
	}
	return data, nil
}

// fetch, with found false for a 404.
func (self *urUpdater) fetchOptional(ctx context.Context, address string, name string, limit int64) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.FileTimeout)
	defer cancel()
	response, err := self.get(ctx, address, name)
	if err != nil || response == nil {
		return nil, false, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if limit < int64(len(data)) {
		return nil, false, fmt.Errorf("refused: %s passed its limit of %s before it was verified, and ur stopped reading there", name, urUpdateByteCount(limit))
	}
	if err != nil {
		return nil, false, fmt.Errorf("cannot download %s: %w", name, err)
	}
	return data, true, nil
}

// Downloads address to path, stopping past size: what was kept is removed, and the error names the file and its size.
// An archive shorter than size is kept, for its SHA-256 to refuse.
func (self *urUpdater) download(ctx context.Context, address string, name string, path string, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.ArtifactTimeout)
	defer cancel()
	response, err := self.get(ctx, address, name)
	if err != nil {
		return err
	}
	if response == nil {
		return fmt.Errorf("cannot download %s: the release has none", name)
	}
	defer response.Body.Close()
	stopped := func() error {
		return fmt.Errorf("refused: %s passed its listed size, %s, and ur stopped there and removed what it kept", name, urUpdateByteCount(size))
	}
	if size < response.ContentLength {
		return stopped()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	os.Remove(path)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	over, err := urUpdateCopy(file, response.Body, size)
	closeErr := file.Close()
	if over {
		os.Remove(path)
		return stopped()
	}
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("cannot download %s: %w", name, err)
	}
	return nil
}

// Copies body to file, never past size: whether body holds more is read, and not written.
func urUpdateCopy(file io.Writer, body io.Reader, size int64) (bool, error) {
	if _, err := io.Copy(file, io.LimitReader(body, size)); err != nil {
		return false, err
	}
	count, err := io.ReadFull(body, make([]byte, 1))
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return 0 < count, err
}

// path's SHA-256 against sum and its size against size.
func urUpdateCheckFile(path string, name string, sum string, size int64) error {
	actual, err := urReleaseFileSum(path)
	if err != nil {
		return fmt.Errorf("refused: %s: %w", name, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("refused: %s: %w", name, err)
	}
	if actual != sum || info.Size() != size {
		return fmt.Errorf("refused: %s does not match its signed sum", name)
	}
	return nil
}

// A byte count as the person reads it.
func urUpdateByteCount(count int64) string {
	switch {
	case 1024*1024 <= count && count%(1024*1024) == 0:
		return fmt.Sprintf("%d MiB", count/(1024*1024))
	case 1024 <= count && count%1024 == 0:
		return fmt.Sprintf("%d KiB", count/1024)
	}
	return fmt.Sprintf("%d bytes", count)
}
