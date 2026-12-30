// Package skillhub keeps the skill library on a device and searches it (DESIGN-COMPUTE §60.4): sidecar's SkillsHost, over
// package skillpack's file.
//
//	comes    once somebody on the device wants it, whole, from our api: the signed statement by GET /skills/pack, the file by the model files' routes and with
//	         their downloader, each part checked as it comes. The questions are the same from every device. They carry no
//	         token, and say neither which library is here nor what is searched
//	when     soon after the start and then about once a day, at a time of the device's own. A phone downloads where it
//	         doesn't pay by the byte
//	stays    one copy for all networks of the device. A run that reads the one before reads on in it
//	goes     when the person deletes it, and it comes again when they want it
//
// Safe for concurrent use.
package skillhub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect/releasesig"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/skillpack"
)

type Settings struct {
	// The wait between two looks for a newer library, each drawn between the two so that devices don't ask together.
	CheckMinInterval time.Duration
	CheckMaxInterval time.Duration
	// The wait after a look that failed, and before the first one, which leaves the start of the device to other work.
	RetryInterval time.Duration
	FirstWait     time.Duration
	// The bound of the statement's request, and the largest one taken.
	StatementTimeout      time.Duration
	StatementMaxByteCount int64
	Pack                  *skillpack.Settings
	Infer                 *sidecar.InferSettings
}

func DefaultSettings() *Settings {
	return &Settings{
		CheckMinInterval:      20 * time.Hour,
		CheckMaxInterval:      28 * time.Hour,
		RetryInterval:         time.Hour,
		FirstWait:             20 * time.Second,
		StatementTimeout:      30 * time.Second,
		StatementMaxByteCount: 64 * 1024,
		Pack:                  skillpack.DefaultSettings(),
		Infer:                 sidecar.DefaultInferSettings(),
	}
}

type HostArgs struct {
	// The device's own folder for the library, made where it is missing. Nothing else may be there.
	Directory string
	// skillpack.KindFull, or skillpack.KindText for a phone and a page.
	Kind string
	// The release's own keys, but for a test's.
	Keys   releasesig.Keys
	ApiUrl string
	// Whether the device pays nothing for a download now. Nil for one that never does.
	Unmetered func() bool
	Clock     sidecar.Clock
	Log       sidecar.Logger
	// Nil for the defaults.
	Settings *Settings
}

// The marker of a library that somebody on this device wanted, in its folder. Without it nothing is asked of the api.
const keptName = "kept"

const filesFolder = "files"

var errNotNow = errors.New("the skill library waits for a connection that costs nothing by the byte")

type Host struct {
	args     *HostArgs
	settings *Settings
	apis     *transports
	library  *skillpack.Library
	download *sidecar.InferModelDownload
	client   *http.Client
	// a look that was asked for
	wake chan struct{}

	stateLock sync.Mutex
	checked   time.Time
	problem   error
	// Ends the look that is out, nil for none.
	cancel context.CancelFunc
}

var _ sidecar.SkillsHost = (*Host)(nil)

// Keeps the library until ctx ends.
func NewHost(ctx context.Context, args *HostArgs) (*Host, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultSettings()
	}
	host := &Host{args: args, settings: settings, apis: &transports{}, wake: make(chan struct{}, 1)}
	host.client = &http.Client{Transport: host.apis, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	download, err := sidecar.NewInferModelDownload(&sidecar.InferModelDownloadArgs{
		ApiUrl: args.ApiUrl, Transport: host.apis, Directory: host.filesDirectory(), Settings: settings.Infer, Clock: args.Clock, Log: args.Log,
		Index: func(string) []byte { return nil },
	})
	if err != nil {
		return nil, err
	}
	host.download = download
	host.library = skillpack.NewLibrary(&skillpack.LibraryArgs{Directory: args.Directory, Kind: args.Kind, Keys: args.Keys, Source: host, Now: args.Clock.Now, Settings: settings.Pack})
	go host.run(ctx)
	return host, nil
}

func (self *Host) filesDirectory() string { return filepath.Join(self.args.Directory, filesFolder) }

// Gives a network of the device this host, whose requests go by the newest network's connection from then on.
func (self *Host) Attach(skills *sidecar.Skills) error {
	_, transport, err := skills.Api()
	if err != nil {
		return err
	}
	self.apis.add(transport)
	skills.SetHost(self)
	return nil
}

func (self *Host) run(ctx context.Context) {
	wait := self.settings.FirstWait
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.wake:
		case <-self.args.Clock.After(wait):
		}
		wait = self.settings.CheckMinInterval + rand.N(max(1, self.settings.CheckMaxInterval-self.settings.CheckMinInterval))
		if !self.isKept() {
			continue
		}
		if err := self.look(ctx, false); err != nil && ctx.Err() == nil {
			wait = min(wait, self.settings.RetryInterval)
			self.args.Log.Infof("[skills]no newer library was taken: %s\n", err)
		}
	}
}

// Looks for a newer library and takes it. asked is the person's own, who takes it by any connection.
func (self *Host) look(ctx context.Context, asked bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.cancel = cancel
	}()
	err := errNotNow
	if asked || self.args.Unmetered == nil || self.args.Unmetered() {
		_, err = self.library.Update(ctx)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !errors.Is(err, errNotNow) {
		self.checked = self.args.Clock.Now()
	}
	self.problem = err
	return err
}

func (self *Host) isKept() bool {
	_, err := os.Stat(filepath.Join(self.args.Directory, keptName))
	return err == nil
}

func (self *Host) pack() (*skillpack.Pack, *skillpack.Statement, error) {
	if !self.isKept() {
		return nil, nil, skillpack.ErrNoLibrary
	}
	return self.library.Pack()
}

func (self *Host) Find(ctx context.Context, needed string, count int, own []*sidecar.SkillEntry, library bool) ([]*sidecar.SkillFound, error) {
	var pack *skillpack.Pack
	if library {
		held, _, err := self.pack()
		if err != nil && !errors.Is(err, skillpack.ErrNoLibrary) {
			return nil, err
		}
		// without it yet, own skills are all there is
		pack = held
	}
	return findIn(needed, count, own, pack, self.settings.Pack), nil
}

// pack is nil where there is no library to search.
func findIn(needed string, count int, own []*sidecar.SkillEntry, pack *skillpack.Pack, settings *skillpack.Settings) []*sidecar.SkillFound {
	ownSkills := []*skillpack.OwnSkill{}
	for _, text := range own {
		ownSkills = append(ownSkills, skillpack.NewOwnSkill(text.Name, text.Description, text.Origin, text.Description+"\n"+text.Text))
	}
	found := []*sidecar.SkillFound{}
	for _, one := range skillpack.Find(needed, ownSkills, pack, count, settings) {
		if one.Own != nil {
			found = append(found, &sidecar.SkillFound{Name: one.Own.Name, Description: one.Own.Description, Origin: one.Own.Origin})
			continue
		}
		found = append(found, foundOf(one.Library))
	}
	return found
}

func foundOf(skill *skillpack.Skill) *sidecar.SkillFound {
	return &sidecar.SkillFound{Name: skill.Name, Description: skill.Description, Origin: sidecar.SkillOriginLibrary, Repository: skill.Repository, License: skill.License}
}

func (self *Host) Open(ctx context.Context, name string, file string) (*sidecar.SkillContent, error) {
	pack, _, err := self.pack()
	if errors.Is(err, skillpack.ErrNoLibrary) {
		return nil, sidecar.ErrSkillAbsent
	}
	if err != nil {
		return nil, err
	}
	skill := pack.Catalog.Skill(name)
	if skill == nil {
		return nil, sidecar.ErrSkillAbsent
	}
	opened := &sidecar.SkillContent{SkillFound: *foundOf(skill), File: file, Digest: skill.Digest}
	if opened.Content, err = pack.ReadFile(skill, file); errors.Is(err, fs.ErrNotExist) {
		return nil, sidecar.ErrSkillFileAbsent
	} else if err != nil {
		return nil, err
	}
	for _, other := range skill.Files {
		if other.Path != file && pack.Has(skill, other.Path) {
			opened.Files = append(opened.Files, other.Path)
		}
	}
	return opened, nil
}

func (self *Host) Status(ctx context.Context) (*sidecar.SkillLibraryStatus, error) {
	status := &sidecar.SkillLibraryStatus{}
	pack, statement, err := self.pack()
	switch {
	case err == nil:
		status.Counter, status.MadeMillis, status.SkillCount = statement.Counter, statement.MadeMillis, len(pack.Catalog.Skills)
		if file := statement.File(self.args.Kind); file != nil {
			status.ByteCount = file.ByteCount
		}
	case !errors.Is(err, skillpack.ErrNoLibrary):
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.checked.IsZero() {
		status.CheckedMillis = self.checked.UnixMilli()
	}
	status.Kept = self.isKept()
	status.Waits = status.Kept && errors.Is(self.problem, errNotNow)
	if self.problem != nil && status.Kept && !status.Waits {
		status.Problem = self.problem.Error()
	}
	return status, nil
}

// The person asks for the newest, and so wants the library here.
func (self *Host) Update(ctx context.Context) error {
	if err := self.SetKept(ctx, true); err != nil {
		return err
	}
	return self.look(ctx, true)
}

func (self *Host) SetKept(ctx context.Context, kept bool) error {
	marker := filepath.Join(self.args.Directory, keptName)
	if kept {
		if self.isKept() {
			return nil
		}
		if err := errors.Join(os.MkdirAll(self.args.Directory, 0o700), os.WriteFile(marker, nil, 0o600)); err != nil {
			return err
		}
		select {
		case self.wake <- struct{}{}:
		default:
		}
		return nil
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.cancel != nil {
			// nobody waits for the rest of a download that would be deleted
			self.cancel()
		}
	}()
	return self.library.Delete(ctx)
}

// skillpack.Source's four, over our api.

func (self *Host) Statement(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.StatementTimeout)
	defer cancel()
	address, err := url.JoinPath(self.args.ApiUrl, "skills", "pack")
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the skill library isn't out now (%d)", response.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(response.Body, self.settings.StatementMaxByteCount+1))
	if err == nil && self.settings.StatementMaxByteCount < int64(len(document)) {
		err = skillpack.ErrStatement
	}
	return document, err
}

func modelFileOf(file *skillpack.StatementFile) *sidecar.InferManifestModelFile {
	return &sidecar.InferManifestModelFile{InferManifestFile: sidecar.InferManifestFile{Sha256: file.Sha256, ByteCount: file.ByteCount}, IndexSha256: file.IndexSha256}
}

func (self *Host) Fetch(ctx context.Context, file *skillpack.StatementFile) error {
	_, err := self.download.Fetch(ctx, modelFileOf(file), func(*sidecar.InferModelDownloadProgress) {})
	return err
}

func (self *Host) Path(file *skillpack.StatementFile) string {
	held, err := self.download.File(modelFileOf(file))
	if err != nil {
		// a statement whose pins aren't whole has no file here
		return filepath.Join(self.filesDirectory(), "none")
	}
	return held.Path()
}

func (self *Host) Keep(ctx context.Context, files []*skillpack.StatementFile) error {
	entries, err := os.ReadDir(self.filesDirectory())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if slices.ContainsFunc(files, func(file *skillpack.StatementFile) bool { return strings.HasPrefix(entry.Name(), file.Sha256) }) {
			continue
		}
		if err := os.Remove(filepath.Join(self.filesDirectory(), entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// The connections of the device's networks. A request goes by the newest, and by the next where that one is gone.
type transports struct {
	stateLock sync.Mutex
	held      []http.RoundTripper
}

// The networks a device leaves are few, and so are the connections that answer no more.
const transportCount = 8

func (self *transports) add(transport http.RoundTripper) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = append([]http.RoundTripper{transport}, self.held...)
	self.held = self.held[:min(transportCount, len(self.held))]
}

func (self *transports) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	held := slices.Clone(self.held)
	self.stateLock.Unlock()
	err := errors.New("no network is open on this device")
	for _, transport := range held {
		response, tried := transport.RoundTrip(request)
		if tried == nil || request.Context().Err() != nil {
			return response, tried
		}
		err = tried
	}
	return nil, err
}
