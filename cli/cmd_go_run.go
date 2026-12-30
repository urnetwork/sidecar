// ur go run, ls, stop and permissions (DESIGN-COMPUTE.md §58.4 to §58.7; DESIGN-UI's T74 and T75 in a terminal), over the
// daemon's goapps.* methods.
//
// A Go app belongs to the folder of the network's storage that its source is in, so ur go run takes a folder of a clone
// of one of the network's repositories. It runs the file that the storage's source gives and no other: the same source
// gives the same file on every computer, so a file built here that differs says that something here isn't pushed yet.
// Then the person sees what the review shows, as in the apps, and what the program prints comes here until it ends.
// Ctrl-C ends it. Its questions come as numbered choices; one left open can be answered in any app.
//
// An agent's program runs one in that agent's own run, with what the agent may do. It sees no review and answers nothing.

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's goapps.* methods, over one session or a test's.
type urGoDaemon interface {
	Call(ctx context.Context, method string, params any, confirmed bool, result any) error
}

type urGoDaemonHost struct {
	// a test's, in place of a session with the instance's daemon
	open func(ctx context.Context, cli *urCli) (urGoDaemon, func(), error)
}

func init() {
	urGoApps = &urGoDaemonHost{open: func(ctx context.Context, cli *urCli) (urGoDaemon, func(), error) {
		client, err := cli.connectDaemon(ctx, cli.hello(sidecar.DaemonModeControl), nil)
		if err != nil {
			return nil, nil, err
		}
		return client, func() { client.Close() }, nil
	}}
}

var (
	errUrGoNotInStorage = errors.New("this folder isn't in your network's storage, where a Go app has its place: " +
		"clone one of your network's repositories, put the folder into it and push it, or begin with New Go app in an app")
	errUrGoNotPushed = errors.New("your network's storage has other source than this folder: push what you changed here, then run it again")
	errUrGoNoFile    = errors.New("this isn't the last file of a Go app of your network: run the folder with its source")
	// Ctrl-C, whose code a shell expects. The person knows why it ended.
	errUrGoInterrupted = &urExitError{code: 130}
)

// One goapps.* method; the core's refusal is the error.
func urGoCall(ctx context.Context, daemon urGoDaemon, method string, params any, confirmed bool) (*sidecar.DaemonGoAppsReply, error) {
	reply := &sidecar.DaemonGoAppsReply{}
	if err := daemon.Call(ctx, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	refusal := &sidecar.GoAppRefusal{}
	if err := reply.Err(); errors.As(err, &refusal) {
		return nil, errors.New(refusal.Text)
	} else if err != nil {
		return nil, err
	}
	return reply, nil
}

func urGoIsPersonOnly(err error) bool {
	return err != nil && strings.Contains(err.Error(), sidecar.ErrDaemonMethodPersonOnly.Error())
}

// The key of the Go app in a folder of a clone, and its network's selector where the caller names none. ur reads the
// clone's own files for it, so it needs no git on the computer and runs nothing that a repository's config names.
func urGoFolderKey(network string, folder string) (string, string, error) {
	folder, err := filepath.Abs(folder)
	if err != nil {
		return "", "", err
	}
	// the clone's top is found by the folder's real path, as git finds it
	if folder, err = filepath.EvalSymlinks(folder); err != nil {
		return "", "", err
	}
	tree := sidecar.FindSidecarProjectTree(folder, "", sidecar.DefaultSidecarProjectSettings())
	if tree == nil || !tree.Git {
		return "", "", errUrGoNotInStorage
	}
	within, err := filepath.Rel(tree.TopLevel, folder)
	if err != nil {
		return "", "", err
	}
	if within == "." {
		within = ""
	}
	remote, err := urJjRemote(tree.Remotes)
	if err != nil {
		return "", "", err
	}
	if remote == nil {
		return "", "", errUrGoNotInStorage
	}
	if network == "" {
		network = remote.Network
	}
	return sidecar.GoAppKey(remote.RepoId, filepath.ToSlash(within)), network, nil
}

func (self *urGoDaemonHost) run(ctx context.Context, cli *urCli, args *urGoRunArgs) error {
	content, err := os.ReadFile(args.filePath)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(content)
	folder := args.sourceFolder
	if folder == "" {
		folder = filepath.Dir(args.filePath)
	}
	key, network, err := urGoFolderKey(args.network, folder)
	if err != nil {
		return err
	}
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	running := &urGoRunning{host: self, cli: cli, daemon: daemon, network: network, key: key, shownQuestions: map[string]bool{}}
	if err = running.prepare(ctx, hex.EncodeToString(digest[:]), args.sourceFolder != ""); err == nil {
		if err = running.start(ctx); err == nil {
			err = running.follow(ctx)
		}
	}
	if ctx.Err() == nil {
		return err
	}
	if !running.isSent {
		return errUrGoInterrupted
	}
	// the session went with ctx
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cli.settings.CallTimeout)
	defer cancel()
	stopper, stopped, err := self.open(stopCtx, cli)
	if err != nil {
		return fmt.Errorf("it may still run, since the daemon doesn't answer (ur go stop %s): %w", running.name, err)
	}
	defer stopped()
	if _, err := urGoCall(stopCtx, stopper, sidecar.DaemonMethodGoAppsStop, &sidecar.DaemonGoAppsDeviceParams{Network: network, Key: key}, false); err != nil {
		return fmt.Errorf("it may still run (ur go stop %s): %w", running.name, err)
	}
	running.note("%s is stopped", urSearchSafe(running.name))
	return errUrGoInterrupted
}

// One ur go run.
type urGoRunning struct {
	host    *urGoDaemonHost
	cli     *urCli
	daemon  urGoDaemon
	network string
	key     string
	// set once, before anything is asked
	name string
	// the file that is run
	sha256 string
	// it may be running, whatever the answer was
	isSent bool
	// the newest line that is printed, or was there before
	lastSeq uint64
	// whose log is printed, nil for this device's, and which lines of it: those with a text, and at most so many at first
	logDeviceId  *sidecar.Id
	logSearch    string
	logLineCount int
	// that device can't be reached, and its log is of this time
	logAsOfMillis int64
	// the questions that were shown, and that it is slow here
	shownQuestions map[string]bool
	shownSlow      bool

	// one question at a time has the terminal
	askLock   sync.Mutex
	stateLock sync.Mutex
	// the questions that are open now
	openQuestions map[string]bool
}

// Tells the person something of the run, apart from what the program prints.
func (self *urGoRunning) note(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fmt.Fprintf(self.cli.stderr, format+"\n", args...)
}

func (self *urGoRunning) params() *sidecar.DaemonGoAppsParams {
	return &sidecar.DaemonGoAppsParams{Network: self.network, Key: self.key}
}

func (self *urGoRunning) page(ctx context.Context) (*sidecar.GoAppPage, error) {
	reply, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsPage, self.params(), false)
	if errors.Is(err, sidecar.ErrGoAppUnknown) {
		return nil, errUrGoNotPushed
	}
	if err != nil {
		return nil, err
	}
	if self.name == "" {
		self.name = reply.Page.App.Name
	}
	return reply.Page, nil
}

// Holds the file here to the network's, which is built first where the storage's source is newer than its file.
func (self *urGoRunning) prepare(ctx context.Context, sha256 string, hasSource bool) error {
	self.sha256 = sha256
	page, err := self.page(ctx)
	if err != nil {
		return err
	}
	isSame := func() bool { return page.App.File != nil && page.App.File.Sha256 == sha256 }
	if isSame() {
		return nil
	}
	if !hasSource {
		return errUrGoNoFile
	}
	if _, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsBuild, &sidecar.DaemonGoAppsBuildParams{Network: self.network, Key: self.key}, false); err != nil {
		return err
	}
	for {
		reply, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsBuildShow, self.params(), false)
		if err != nil {
			return err
		}
		build := reply.Build
		if build == nil || build.Phase == "" {
			if build != nil && (len(build.Faults) != 0 || len(build.MissingModules) != 0 || build.ErrorText != "") {
				// what lies here did build
				return errUrGoNotPushed
			}
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if page, err = self.page(ctx); err != nil {
		return err
	}
	if !isSame() {
		return errUrGoNotPushed
	}
	return nil
}

// Shows the person what the file may do, unless they ran it before, and starts it.
func (self *urGoRunning) start(ctx context.Context) error {
	lines, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsLog, &sidecar.DaemonGoAppsLogParams{Network: self.network, Key: self.key, Limit: 1}, false)
	if err != nil {
		return err
	}
	if len(lines.Lines) != 0 {
		self.lastSeq = lines.Lines[len(lines.Lines)-1].Seq
	}
	params := &sidecar.DaemonGoAppsRunParams{Network: self.network, Key: self.key}
	reply, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsReview, self.params(), false)
	if err != nil && !urGoIsPersonOnly(err) {
		return err
	}
	if err == nil {
		review := reply.Review
		params.Digest = review.Digest
		if !review.Seen {
			var runs bool
			if params.PermissionKeys, runs, err = self.askReview(review, "Run it? [y/N] "); err != nil {
				return err
			}
			if !runs {
				return errors.New("it wasn't run")
			}
		}
	} else {
		// an agent has seen no review: it names the file
		params.Sha256 = self.sha256
	}
	self.isSent = true
	_, err = urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsRun, params, false)
	return err
}

var urGoAreaWords = map[string]string{
	"tls": "publish web addresses", "evs": "read and write files in your network's storage", "mail": "send mail",
	"net": "talk to devices in your network",
}

func urGoAreasSentence(areas []string) string {
	words := []string{}
	for _, area := range areas {
		// device gives a program its own name and place, and Go's own net the public internet, which any program has
		if area != "device" {
			said := urGoAreaWords[area]
			if said == "" {
				said = area
			}
			words = append(words, said)
		}
	}
	if len(words) == 0 {
		return "It asks for nothing."
	}
	return "It can ask to " + strings.Join(words, ", to ") + ". Each asks you first."
}

// The review in the terminal: what the file can ask for, what changed, and which earlier permissions stay.
func (self *urGoRunning) askReview(review *sidecar.GoAppReview, question string) ([]string, bool, error) {
	tty, err := self.cli.openTty()
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s: %s\n", urSearchSafe(self.name), urGoAreasSentence(review.Areas))
	if review.AgentName != "" {
		fmt.Fprintf(tty, "The agent %s built it. Until you allow it something here, it may do no more than that agent.\n", urSearchSafe(review.AgentName))
	}
	if review.Rebuilt {
		fmt.Fprintf(tty, "It was built again, so nothing allowed before counts.\n")
		for _, change := range review.Changes {
			fmt.Fprintf(tty, "  changed: %s\n", urSearchSafe(change.Path))
		}
	}
	keep := []string{}
	if len(review.Permissions) != 0 {
		fmt.Fprintf(tty, "Allowed before:\n")
		for i, permission := range review.Permissions {
			fmt.Fprintf(tty, "  %d) %s\n", i+1, urGoPermissionLine(permission))
		}
		fmt.Fprintf(tty, "Which stay allowed? [numbers with spaces between, or Enter for none] ")
		line, err := tty.readLine()
		if err != nil {
			return nil, false, err
		}
		for _, word := range strings.Fields(strings.ReplaceAll(line, ",", " ")) {
			number, err := strconv.Atoi(word)
			if err != nil || number < 1 || len(review.Permissions) < number {
				return nil, false, fmt.Errorf("there is no permission %q", word)
			}
			if permissionKey := review.Permissions[number-1].Key; !slices.Contains(keep, permissionKey) {
				keep = append(keep, permissionKey)
			}
		}
	}
	fmt.Fprint(tty, question)
	line, err := tty.readLine()
	if err != nil {
		return nil, false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return keep, answer == "y" || answer == "yes", nil
}

// Prints what the program prints and asks what it asks, until it ends. Its own failure is the error.
func (self *urGoRunning) follow(ctx context.Context) error {
	cursor := ""
	var runId *sidecar.Id
	for {
		// the cursor first, so what changes while this looks is in the next answer
		watched, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsWatch, &sidecar.DaemonGoAppsWatchParams{Network: self.network, Cursor: cursor}, false)
		if err != nil {
			return err
		}
		cursor = watched.Cursor
		if !watched.All && !slices.ContainsFunc(watched.Changes, func(change *sidecar.GoAppKeyChange) bool { return change.Key == self.key }) {
			continue
		}
		page, err := self.page(ctx)
		if err != nil {
			return err
		}
		if len(page.App.Runs) == 0 || !page.App.Runs[0].ThisDevice {
			return errors.New("it runs here no longer")
		}
		run := page.App.Runs[0]
		if runId == nil {
			runId = &run.RunId
		} else if *runId != run.RunId {
			return fmt.Errorf("%s was started again, which ended this run", urSearchSafe(self.name))
		}
		// after the state, so a run that ended has all its lines
		if err := self.printLines(ctx); err != nil {
			return err
		}
		if run.Slow && !self.shownSlow {
			self.shownSlow = true
			self.note("%s runs slowly here: on this computer ur interprets Go apps and doesn't compile them", urSearchSafe(self.name))
		}
		switch run.State {
		case sidecar.GoAppStateFinished:
			return nil
		case sidecar.GoAppStateStopped:
			self.note("%s was stopped", urSearchSafe(self.name))
			return nil
		case sidecar.GoAppStateFailed:
			return fmt.Errorf("%s ended with an error: %s", urSearchSafe(self.name), urSearchSafe(run.ErrorText))
		}
		self.ask(ctx, run.Questions)
	}
}

// The lines since the last, the program's own to stdout and the app's words about it to stderr.
func (self *urGoRunning) printLines(ctx context.Context) error {
	newer, before := []*sidecar.GoAppLogLine{}, uint64(0)
	for {
		reply, err := urGoCall(ctx, self.daemon, sidecar.DaemonMethodGoAppsLog,
			&sidecar.DaemonGoAppsLogParams{Network: self.network, Key: self.key, DeviceId: self.logDeviceId, Search: self.logSearch, BeforeSeq: before, Limit: 500}, false)
		if err != nil {
			return err
		}
		self.logAsOfMillis = reply.AsOfMillis
		lines := slices.DeleteFunc(slices.Clone(reply.Lines), func(line *sidecar.GoAppLogLine) bool { return line.Seq <= self.lastSeq })
		newer = append(lines, newer...)
		if len(lines) == 0 || len(lines) < len(reply.Lines) || !reply.More || 0 < self.logLineCount && self.logLineCount <= len(newer) {
			break
		}
		before = lines[0].Seq
	}
	if 0 < self.logLineCount && self.logLineCount < len(newer) {
		newer = newer[len(newer)-self.logLineCount:]
	}
	for _, line := range newer {
		text := line.Text
		if self.cli.stdoutIsTerminal() {
			text = urSearchSafe(text)
		}
		if line.App {
			self.note("[%s] %s", urSearchSafe(self.name), urSearchSafe(line.Text))
		} else {
			self.cli.printf("%s\n", text)
		}
		self.lastSeq = line.Seq
	}
	return nil
}

var urGoAudienceWords = map[string]string{
	sidecar.TlsPublishAudienceMembers: "Members of your network who are signed in", sidecar.TlsPublishAudienceAccounts: "Anybody with an account, signed in",
	sidecar.TlsPublishAudienceInvited: "People you invite", sidecar.TlsPublishAudienceLink: "Anybody who has the link", sidecar.TlsPublishAudiencePublic: "Anybody",
}

var urGoAccessWords = map[string]string{
	sidecar.GoAppAccessReadWrite: "Read and write", sidecar.GoAppAccessRead: "Read only", sidecar.GoAppAccessAllow: "Allow", sidecar.GoAppAccessDeny: "Don't allow",
}

// What a question or a permission of evs is for, in a word.
func urGoEvsKind(isFile bool) string {
	if isFile {
		return "file"
	}
	return "folder"
}

func urGoShownKey(question *sidecar.GoAppQuestion) string {
	shownKey := question.Key + " " + question.Digest
	if question.ApprovalId != nil {
		shownKey += " approval"
	}
	return shownKey
}

// Shows each question once, beside the run: it goes on printing, and ends, while one has the terminal.
func (self *urGoRunning) ask(ctx context.Context, questions []*sidecar.GoAppQuestion) {
	open := map[string]bool{}
	for _, question := range questions {
		open[urGoShownKey(question)] = true
	}
	self.stateLock.Lock()
	self.openQuestions = open
	self.stateLock.Unlock()
	for _, question := range questions {
		shownKey := urGoShownKey(question)
		if self.shownQuestions[shownKey] {
			continue
		}
		self.shownQuestions[shownKey] = true
		if question.ApprovalId != nil {
			self.note("%s waits for your approval of %s: ur approve, or any app", urSearchSafe(self.name), urSearchSafe(question.Thing))
			continue
		}
		go func() {
			self.askLock.Lock()
			defer self.askLock.Unlock()
			self.stateLock.Lock()
			isOpen := self.openQuestions[shownKey]
			self.stateLock.Unlock()
			if !isOpen || ctx.Err() != nil {
				return
			}
			if err := self.askOne(ctx, question); err != nil && ctx.Err() == nil {
				self.note("the answer didn't count: %v", err)
			}
		}()
	}
}

// One question on the terminal. One without an answer here stays open, and any app can answer it.
func (self *urGoRunning) askOne(ctx context.Context, question *sidecar.GoAppQuestion) error {
	name, thing := urSearchSafe(self.name), urSearchSafe(question.Thing)
	words, answers := "", []*sidecar.GoAppAnswer{}
	choices := []string{}
	if len(question.Audiences) != 0 {
		words = fmt.Sprintf("%s wants to publish %s for %s. Who may open it?", name, urSearchSafe(question.Host), urGoDuration(question.DurationMillis))
		if question.EndsWithApp {
			words += " It ends when this computer's app closes."
		}
		for _, audience := range question.Audiences {
			said := urGoAudienceWords[audience]
			if said == "" {
				said = audience
			}
			choices = append(choices, said)
			answers = append(answers, &sidecar.GoAppAnswer{Access: sidecar.GoAppAccessAllow, Audience: audience, DurationMillis: question.DurationMillis})
		}
		choices, answers = append(choices, "Don't publish"), append(answers, &sidecar.GoAppAnswer{Access: sidecar.GoAppAccessDeny})
	} else {
		switch question.Area {
		case "evs":
			words = fmt.Sprintf("%s wants to use the %s %s.", name, urGoEvsKind(question.IsFile), thing)
		case "mail":
			words = fmt.Sprintf("%s wants to send mail to %s.", name, thing)
		default:
			words = fmt.Sprintf("%s wants to use %s.", name, thing)
		}
		accesses := question.Accesses
		if !slices.Contains(accesses, sidecar.GoAppAccessDeny) {
			accesses = append(slices.Clone(accesses), sidecar.GoAppAccessDeny)
		}
		for _, access := range accesses {
			said := urGoAccessWords[access]
			if said == "" {
				said = access
			}
			choices, answers = append(choices, said), append(answers, &sidecar.GoAppAnswer{Access: access})
		}
	}
	chosen, err := chooseOnTty(self.cli, words, choices)
	if errors.Is(err, errUrNoTty) {
		self.note("%s It waits for your answer in an app.", words)
		return nil
	}
	if err != nil {
		return err
	}
	if chosen < 0 {
		self.note("%s waits: answer it in an app", name)
		return nil
	}
	// the run's own session waits for its next change
	daemon, done, err := self.host.open(ctx, self.cli)
	if err != nil {
		return err
	}
	defer done()
	_, err = urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsAnswer, &sidecar.DaemonGoAppsAnswerParams{
		Network: self.network, Key: self.key, QuestionKey: question.Key, Digest: question.Digest, Answer: answers[chosen],
	}, true)
	return err
}

func urGoDuration(millis int64) string {
	duration := time.Duration(millis) * time.Millisecond
	if hours := int64(duration / time.Hour); 48 <= hours && hours%24 == 0 {
		return fmt.Sprintf("%d days", hours/24)
	} else if 1 < hours {
		return fmt.Sprintf("%d hours", hours)
	}
	return duration.Round(time.Minute).String()
}

func urGoPermissionLine(permission *sidecar.GoAppPermission) string {
	name := urSearchSafe(permission.Name)
	switch permission.Area {
	case "tls":
		line := "publish " + name
		if said := urGoAudienceWords[permission.Audience]; said != "" {
			line += " (" + strings.ToLower(said[:1]) + said[1:] + ")"
		}
		if permission.DeviceName != "" {
			line += " on " + urSearchSafe(permission.DeviceName)
		}
		if permission.ExpiresMillis != 0 {
			line += " until " + time.UnixMilli(permission.ExpiresMillis).Format("2006-01-02 15:04")
		}
		return line
	case "evs":
		if permission.Access == sidecar.GoAppAccessRead {
			return "read the " + urGoEvsKind(permission.IsFile) + " " + name
		}
		return "read and write the " + urGoEvsKind(permission.IsFile) + " " + name
	case "mail":
		return "send mail to " + name
	}
	return permission.Area + " " + name
}

func (self *urGoDaemonHost) list(ctx context.Context, daemon urGoDaemon, network string) ([]*sidecar.GoApp, error) {
	reply, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsList, &sidecar.DaemonGoAppsParams{Network: network}, false)
	if err != nil {
		return nil, err
	}
	return reply.Apps, nil
}

// The Go app that a person names, by its name or its key.
func (self *urGoDaemonHost) named(ctx context.Context, daemon urGoDaemon, network string, name string) (*sidecar.GoApp, error) {
	apps, err := self.list(ctx, daemon, network)
	if err != nil {
		return nil, err
	}
	found := []*sidecar.GoApp{}
	for _, app := range apps {
		if app.Key == name {
			return app, nil
		}
		if app.Name == name {
			found = append(found, app)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("your network has no Go app %q: ur go ls shows them", name)
	case 1:
		return found[0], nil
	}
	keys := []string{}
	for _, app := range found {
		keys = append(keys, urSearchSafe(app.Key))
	}
	return nil, fmt.Errorf("%d Go apps are called %q: name one by its key, %s", len(found), name, strings.Join(keys, " or "))
}

func urGoIsOut(run *sidecar.GoAppRunView) bool {
	return run.State == sidecar.GoAppStateRunning || run.State == sidecar.GoAppStateWaiting
}

func (self *urGoDaemonHost) ls(ctx context.Context, cli *urCli, network string, jsonOut bool) error {
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	apps, err := self.list(ctx, daemon, network)
	if err != nil {
		return err
	}
	if jsonOut {
		if apps == nil {
			apps = []*sidecar.GoApp{}
		}
		return printUrComputeJson(cli, apps)
	}
	if len(apps) == 0 {
		cli.printf("No Go apps yet.\n")
	}
	for _, app := range apps {
		cli.printf("%s  %s\n", urSearchSafe(app.Name), urSearchSafe(app.Key))
		if app.File == nil {
			cli.printf("  not built yet\n")
		}
		for _, run := range app.Runs {
			words := run.State
			if run.State == sidecar.GoAppStateWaiting && len(run.Questions) != 0 {
				words = "waiting for you"
			} else if run.State == sidecar.GoAppStateFailed {
				words = "ended with an error"
			}
			cli.printf("  %s on %s", words, urSearchSafe(run.DeviceName))
			if urGoIsOut(run) && run.Slow {
				cli.printf(", slowly: Go apps are interpreted there")
			}
			for _, name := range run.Names {
				cli.printf("  %s", urSearchSafe(name.Host))
			}
			cli.printf("\n")
		}
	}
	return nil
}

// Ends it on every device that runs it.
func (self *urGoDaemonHost) stop(ctx context.Context, cli *urCli, network string, name string) error {
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	app, err := self.named(ctx, daemon, network, name)
	if err != nil {
		return err
	}
	isOut, errs := false, []error{}
	for _, run := range app.Runs {
		if !urGoIsOut(run) {
			continue
		}
		isOut = true
		params := &sidecar.DaemonGoAppsDeviceParams{Network: network, Key: app.Key}
		if !run.ThisDevice {
			params.DeviceId = &run.DeviceId
		}
		if _, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsStop, params, false); err != nil {
			errs = append(errs, fmt.Errorf("on %s: %w", urSearchSafe(run.DeviceName), err))
			continue
		}
		if !run.ThisDevice && !run.Online {
			cli.printf("%s stops on %s once that device is online\n", urSearchSafe(app.Name), urSearchSafe(run.DeviceName))
			continue
		}
		cli.printf("%s stopped on %s\n", urSearchSafe(app.Name), urSearchSafe(run.DeviceName))
	}
	if !isOut {
		cli.printf("%s runs nowhere\n", urSearchSafe(app.Name))
	}
	return errors.Join(errs...)
}

// What ur go permissions --json prints of one Go app.
type urGoPermissions struct {
	Key         string                     `json:"key"`
	Name        string                     `json:"name"`
	FileSha256  string                     `json:"file_sha256,omitempty"`
	Permissions []*sidecar.GoAppPermission `json:"permissions"`
}

// Shows what each file may do. For one Go app in a terminal the person can withdraw there.
func (self *urGoDaemonHost) permissions(ctx context.Context, cli *urCli, network string, name string, jsonOut bool) error {
	daemon, done, err := self.open(ctx, cli)
	if err != nil {
		return err
	}
	defer done()
	apps := []*sidecar.GoApp{}
	if name == "" {
		apps, err = self.list(ctx, daemon, network)
	} else {
		var app *sidecar.GoApp
		app, err = self.named(ctx, daemon, network, name)
		apps = append(apps, app)
	}
	if err != nil {
		return err
	}
	all := []*urGoPermissions{}
	for _, app := range apps {
		reply, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsPage, &sidecar.DaemonGoAppsParams{Network: network, Key: app.Key}, false)
		if err != nil {
			return err
		}
		one := &urGoPermissions{Key: app.Key, Name: app.Name, Permissions: reply.Page.Permissions}
		if one.Permissions == nil {
			one.Permissions = []*sidecar.GoAppPermission{}
		}
		if app.File != nil {
			one.FileSha256 = app.File.Sha256
		}
		all = append(all, one)
	}
	if jsonOut {
		return printUrComputeJson(cli, all)
	}
	for _, one := range all {
		cli.printf("%s\n", urSearchSafe(one.Name))
		if len(one.Permissions) == 0 {
			cli.printf("  nothing allowed\n")
		}
		for i, permission := range one.Permissions {
			cli.printf("  %d) %s\n", i+1, urGoPermissionLine(permission))
		}
	}
	if name == "" || len(all[0].Permissions) == 0 || !cli.stdinIsTerminal() || !cli.stdoutIsTerminal() {
		return nil
	}
	choices := []string{}
	for _, permission := range all[0].Permissions {
		choices = append(choices, urGoPermissionLine(permission))
	}
	chosen, err := chooseOnTty(cli, "Withdraw one? It ends the Go app if it runs.", choices)
	if err != nil || chosen < 0 {
		return err
	}
	if _, err := urGoCall(ctx, daemon, sidecar.DaemonMethodGoAppsWithdraw,
		&sidecar.DaemonGoAppsWithdrawParams{Network: network, Key: all[0].Key, PermissionKey: all[0].Permissions[chosen].Key}, false); err != nil {
		return err
	}
	cli.printf("withdrawn: %s\n", choices[chosen])
	return nil
}
