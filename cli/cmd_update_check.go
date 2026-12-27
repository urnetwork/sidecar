// ur update's check (DESIGN-COMPUTE §45.7, §45.11; D-UPD-2 to D-UPD-5, D-UPD-12, D-UPD-16, D-UPD-17; owner decision
// 1149): what it reads, what it trusts, and what it keeps. The releases are the sidecar repository's own on GitHub, and
// factury/release's ur-github channel makes them; its urupdater.go is the other side of this contract, and its
// TestUrUpdaterOwnCode runs this file on what the channel publishes.
//
//	latest    ur-release.json, the statement, from the release GitHub marks Latest (ReleasesBaseUrl), capped; its
//	          version is yyyy.m.d-code. Not verified yet, it can only pick what to read next or be refused: nothing of
//	          it is kept, printed or downloaded
//	floor     a statement below the highest version a verified one named, or that version's signed earlier than the one
//	          verified, is refused, "GitHub sent an older release statement than one already seen"
//	tag       SHA256SUMS and both its signature files (cmd_update_keys.go), each capped, by
//	          the statement's exact tag, v<version>, so a release published meanwhile never mixes two releases' files
//	signed    both signatures over the sums must verify, and the sums must list the statement's exact bytes
//	keep      only then does the person's update state keep the version as the floor, the statement's signed and
//	          expires times and its hash. A check that is refused keeps when it was and why, in ur's own words
//	file      the archive or package an install needs, from the same tag, by its size in the statement and its line in
//	          the sums
//	expires   a statement past its expires still moves ur forward, and ur says it can't confirm it's up to date
//	clock     a statement's age is judged by the latest of the computer's clock, the api's time from its last
//	          answer (within ApiTimeLife) and the newest verified signed time; a clock behind, before signed, or
//	          ahead of the api's time by more than ClockAheadAllowance is named; no time moves the floor or the
//	          signatures
//	caps      what is read before verifying stops at its fixed cap, and an archive or package at the size the
//	          verified statement lists for it; what was kept of a download stopped past its cap is removed before any
//	          hash is checked, and the failure names the file and its limit
//
// Only a statement whose exact bytes were verified before, the floor's own, is taken without reading its sums again:
// by the daily check, and by ur update where it offers nothing newer than the running ur. An install always reads and
// checks its own copies.
//
// GitHub answers 404 while there is no release: ur says that none is published yet. A published release is never signed
// again, so a newer one has to follow before the statement expires.
//
// A check is one GET of a public file, with User-Agent ur and no cookie, query, account, token, id or version, over the
// computer's own routes and HTTPS_PROXY where it is set; a download names only its file. A redirect is followed only
// on its request's own scheme: GitHub sends a download on to its object store. Nothing about a check is reported
// anywhere: its result is kept only in the person's update state, $XDG_STATE_HOME/ur/update.json.
//
// The statement is {"version", "commit", "artifacts", "sizes", "signed", "expires"}: the release, the sidecar commit it
// was built from, its files, each one's size in bytes by its name, and two RFC 3339 times. build's ursums writes the
// first four and the release channel adds the times when it signs.

package cli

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

// A release's statement, as its file and its line in the signed sums are named.
const urUpdateStatementName = "ur-release.json"

// The User-Agent of every request: ur, and nothing more (§45.11).
const urUpdateUserAgent = "ur"

// What ur update answers a replayed statement (§45.7's floor).
var errUrUpdateOlderStatement = errors.New("refused: GitHub sent an older release statement than one already seen")

// What it says while the repository has no release: GitHub's 404, before any statement was ever verified here.
var errUrUpdateNoRelease = errors.New("no release of ur is published yet at github.com/urnetwork/sidecar/releases, so there is nothing to check this ur against")

// The same 404 on a computer that has verified a release before: the release was taken away or GitHub hides it.
var errUrUpdateNoStatement = errors.New("cannot download ur-release.json: GitHub has no newest release of ur now, though ur has seen one before")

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

// A release statement, ur-release.json.
type urUpdateStatement struct {
	Version string `json:"version"`
	// The sidecar repository's commit this release was built from.
	Commit    string           `json:"commit"`
	Artifacts []string         `json:"artifacts"`
	Signed    time.Time        `json:"signed"`
	Expires   time.Time        `json:"expires"`
	Sizes     map[string]int64 `json:"sizes"`
}

// A full commit id.
var urUpdateCommitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// A statement's fields, read as sent: before verifying, only to pick what to fetch and to refuse a replay. Its errors
// name nothing the statement says, since nobody signed it yet and the state keeps a check's error.
func parseUrUpdateStatement(data []byte) (*urUpdateStatement, urUpdateVersion, error) {
	statement := &urUpdateStatement{}
	// a newer release may add fields an older ur does not know, and the signed sums bind them all
	if err := json.Unmarshal(data, statement); err != nil {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: %s is not a release statement", urUpdateStatementName)
	}
	version, err := parseUrUpdateVersion(statement.Version)
	if err != nil || !strings.Contains(statement.Version, "-") {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: %s names no release version", urUpdateStatementName)
	}
	if statement.Signed.IsZero() || statement.Expires.IsZero() {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: %s carries no signed or expires time", urUpdateStatementName)
	}
	if statement.Commit != "" && !urUpdateCommitPattern.MatchString(statement.Commit) {
		return nil, urUpdateVersion{}, fmt.Errorf("refused: %s names no commit where it says what ur was built from", urUpdateStatementName)
	}
	for name, size := range statement.Sizes {
		if size < 0 || !urReleaseSumLine.MatchString(strings.Repeat("0", 64)+"  "+name) {
			return nil, urUpdateVersion{}, fmt.Errorf("refused: %s lists a size for something that is not a file's name", urUpdateStatementName)
		}
	}
	return statement, version, nil
}

// The person's update state (§45.10's state), $XDG_STATE_HOME/ur/update.json.
type urUpdateState struct {
	// The highest version a verified statement named: the floor (D-UPD-3).
	Floor string `json:"floor,omitempty"`
	// SHA-256 of the exact verified statement. A match is taken without its sums only where nothing is
	// installed from it: an install always obtains and checks its own copies of the signed sums.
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
	// The same for one instance's daemon, by the instance: `ur app-daemon restart`'s time (cmd_app_daemon.go).
	InstanceRestartAt map[string]time.Time `json:"instance_restart_at,omitempty"`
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

// §45.7's words for an expired statement, which the check and `ur status` print. Nothing else of ur depends on it.
func urUpdateExpiredNote(expires time.Time) string {
	return fmt.Sprintf("The newest signed release of ur is too old to rely on (it was good until %s), so ur can't confirm that it's up to date. ur keeps working.", expires.UTC().Format(time.DateOnly))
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
	return self.checkAgainst(ctx, running)
}

// check for a release's own sake, whatever ur asks: its signatures are always read, and it has its sums. A build from
// source, whose version is none, can ask too.
func (self *urUpdater) checkRelease(ctx context.Context) (*urUpdateCheckResult, error) {
	return self.checkAgainst(ctx, urUpdateVersion{})
}

func (self *urUpdater) checkAgainst(ctx context.Context, running urUpdateVersion) (*urUpdateCheckResult, error) {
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
		state.Result = urUpdateKeptText(err.Error())
	} else if result.newer() {
		state.Result = "newer " + result.version.text
	} else {
		state.Result = "up to date"
	}
	return result, err
}

// The most of a failed check's words the state keeps, in bytes: past any of ur's own, so no answer of a server's can fill
// the state past what readState reads.
const urUpdateKeptTextByteCount = 512

// text as the state keeps it.
func urUpdateKeptText(text string) string {
	if len(text) <= urUpdateKeptTextByteCount {
		return text
	}
	return strings.ToValidUTF8(text[:urUpdateKeptTextByteCount], "") + "..."
}

// check's reads and verification against state, which it moves only on a verified statement: until verifyStatement
// answers, sent and version only pick what to read, or are refused.
func (self *urUpdater) checkWith(ctx context.Context, running urUpdateVersion, state *urUpdateState, daily bool) (*urUpdateCheckResult, error) {
	statementData, found, err := self.fetchOptional(ctx, self.settings.latestFileUrl(urUpdateStatementName), urUpdateStatementName, self.settings.StatementByteCount)
	if err != nil {
		return nil, err
	}
	if !found {
		if state.Floor == "" {
			return nil, errUrUpdateNoRelease
		}
		return nil, errUrUpdateNoStatement
	}
	sent, version, err := parseUrUpdateStatement(statementData)
	if err != nil {
		return nil, err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(statementData))
	verified := false
	if state.Floor != "" {
		floor, err := parseUrUpdateVersion(state.Floor)
		if err != nil {
			return nil, fmt.Errorf("the update state's floor: %w", err)
		}
		order := version.compare(floor)
		if order < 0 || (order == 0 && sent.Signed.Before(state.Signed)) {
			return nil, errUrUpdateOlderStatement
		}
		// the floor's own statement, byte for byte
		verified = version.text == floor.text && hash == state.StatementHash
	}
	result := &urUpdateCheckResult{running: running, state: state}
	if !verified || (!daily && 0 < version.compare(running)) {
		sums, err := self.verifyStatement(ctx, version, statementData)
		if err != nil {
			return nil, err
		}
		result.sums = sums
		state.Floor = version.text
		state.StatementHash = hash
		state.Signed = sent.Signed
		state.Expires = sent.Expires
	}
	result.statement = sent
	result.version = version
	result.clock = self.releaseClock(ctx, state.Signed)
	return result, nil
}

// Fetches the sums and signatures of version's own tag and verifies them and statementData, answering the sums. Its
// errors do not name version: nobody signed it before they verify.
func (self *urUpdater) verifyStatement(ctx context.Context, version urUpdateVersion, statementData []byte) (map[string]string, error) {
	listed, err := urReleaseVerifySums(ctx, self.settings, self.host.releaseKeys, func(ctx context.Context, name string, limit int64) ([]byte, bool, error) {
		return self.fetchOptional(ctx, self.settings.releaseFileUrl(version, name), name, limit)
	})
	if err != nil {
		return nil, err
	}
	statementSum := sha256.Sum256(statementData)
	if listed[urUpdateStatementName] != hex.EncodeToString(statementSum[:]) {
		return nil, fmt.Errorf("refused: %s is not the one the release's signed SHA256SUMS lists", urUpdateStatementName)
	}
	return listed, nil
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
			// the address before it is nothing the next host needs
			request.Header.Del("Referer")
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
		// without the address, which a redirect names: the state keeps this error
		if addressed, ok := errors.AsType[*url.Error](err); ok {
			err = addressed.Err
		}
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
	return nil, fmt.Errorf("cannot download %s: GitHub answered %d %s", name, response.StatusCode, http.StatusText(response.StatusCode))
}

// address's body, at most limit bytes, with found false for a 404; an error naming name past them.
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
