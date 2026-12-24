// The two checks of a case's stores, logs and pushes (INTEGRATION.md 10.3's checks 1 and 2): the canary scan over the
// world's PrivacyCapture, and the schema guard over what its stores hold.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

type CasePrivacySettings struct {
	// The classes that must have held something when the scan ran. A class the case never reached proves nothing.
	Classes []PrivacyClass
	// The canary kinds no device can show, each with why. Every other must be in something a device Showed: a canary
	// that never reached a device was planted and not used.
	UnshownKindReasons map[string]string
	// Why the case plants no canary, where nobody in it writes anything of their own. The scan then looks for its keys
	// and its unsealed frames alone, and a canary it plants all the same is a finding.
	NoCanaryReason string
	// Whether the case's keys come through a test hook, so that a scan which knows no key shows the hook is broken and
	// not that no key leaked.
	KeysHooked bool
}

func DefaultCasePrivacySettings() *CasePrivacySettings {
	return &CasePrivacySettings{
		Classes:            []PrivacyClass{PrivacyClassHandler, PrivacyClassObject, PrivacyClassRedis, PrivacyClassPostgres, PrivacyClassLog},
		UnshownKindReasons: map[string]string{},
	}
}

// Plants text, which the case chose itself, as a canary of kind: a name or a note a person would write. It is looked for
// as CanaryText's own are, except that a text under 16 bytes is looked for raw alone, and some device must show it.
func (self *CaseClose) Plant(capture *PrivacyCapture, kind string, text string) {
	capture.Forbid(kind, []byte(text))
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.kindPlants[kind] = append(self.kindPlants[kind], text)
	}()
	self.log.Add("privacy", "plant", fmt.Sprintf("%s, %d bytes", kind, len(text)), nil)
}

// Turns the privacy check on over capture: every item of every class in every form the scan knows, once while the world
// stands, and once everything has closed what the capture took after that. settings nil takes the defaults.
func (self *CaseClose) ScanPrivacy(name string, capture *PrivacyCapture, settings *CasePrivacySettings) {
	self.reporter.Helper()
	if settings == nil {
		settings = DefaultCasePrivacySettings()
	}
	var stateLock sync.Mutex
	// where the capture stood at the world's scan, nil while there was none
	var mark *PrivacyMark
	self.Probe(CaseCheckPrivacy, name, func(ctx context.Context) (*CaseReading, error) {
		reading := NewCaseReading()
		if settings.KeysHooked {
			reading.Looked("keys the test hook saw", capture.secretCount())
		}
		kindBodies := capture.canaryKindBodies()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for kind, texts := range self.kindPlants {
				for _, text := range texts {
					kindBodies[kind] = append(kindBodies[kind], []byte(text))
				}
			}
		}()
		switch {
		case settings.NoCanaryReason == "":
			reading.Looked("canaries planted", len(kindBodies))
		case len(kindBodies) == 0:
			reading.Note("no canary", settings.NoCanaryReason)
		default:
			reading.Findf("the case says that it plants no canary, and planted %d kinds", len(kindBodies))
		}
		for _, kind := range slices.Sorted(maps.Keys(kindBodies)) {
			if reason, unshown := settings.UnshownKindReasons[kind]; unshown {
				reading.Note("no device shows the "+kind, reason)
				continue
			}
			for _, body := range kindBodies[kind] {
				if !self.screens.showedText(string(body)) {
					reading.Findf("no device showed the canary %s, so the case never used it", kind)
				}
			}
		}
		report := capture.ScanReport()
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			mark = report.Mark
		}()
		for _, class := range settings.Classes {
			if class == PrivacyClassObject && report.ClassItemCounts[class] == 0 && self.settings.NoObjectsReason != "" {
				reading.Note("no "+string(class), self.settings.NoObjectsReason)
				continue
			}
			reading.Looked(string(class), report.ClassItemCounts[class])
		}
		reading.Note("read", fmt.Sprintf("%d MB, and %d MB more that were read before", report.ReadByteCount>>20, report.RepeatedByteCount>>20))
		for class, count := range report.ClassItemCounts {
			if !slices.Contains(settings.Classes, class) {
				reading.Note(string(class), fmt.Sprint(count))
			}
		}
		for _, finding := range report.Findings {
			reading.Findf("%s", finding)
		}
		return reading, nil
	})
	self.ProbeAfter(CaseCheckPrivacy, name+" as it closed", func(ctx context.Context) (*CaseReading, error) {
		report := func() *PrivacyScanReport {
			stateLock.Lock()
			defer stateLock.Unlock()
			return capture.ScanSince(mark)
		}()
		reading := NewCaseReading()
		reading.Looked("canaries and keys", capture.needleCount())
		// a world may close without a word to a server
		for class, count := range report.ClassItemCounts {
			reading.Note(string(class), fmt.Sprint(count))
		}
		for _, finding := range report.Findings {
			reading.Findf("%s", finding)
		}
		return reading, nil
	})
}

// Scans what read gives once everything has closed for capture's canaries and keys: the lines a service wrote as it
// stopped, a native process's output, a file it left for its next start.
func (self *CaseClose) ScanPrivacyAfter(name string, capture *PrivacyCapture, read func(ctx context.Context) ([]*PrivacyItem, error)) {
	self.reporter.Helper()
	self.ProbeAfter(CaseCheckPrivacy, name, func(ctx context.Context) (*CaseReading, error) {
		items, err := read(ctx)
		if err != nil {
			return nil, err
		}
		reading := NewCaseReading()
		// an empty log is a log nobody wrote to, or one that was not kept
		reading.Looked("items that hold something", len(slices.DeleteFunc(slices.Clone(items), func(item *PrivacyItem) bool {
			return item.Open == nil && len(item.Body) == 0
		})))
		for _, finding := range capture.FindIn(items) {
			reading.Findf("%s", finding)
		}
		return reading, nil
	})
}

// Scans what vendors were sent for the case's devices, once everything has closed, for capture's canaries and keys, and
// holds each push to a topic class and a version and nothing else (WakeSubmissionErrors). A push that never went, to a
// device the case says is not woken, is no finding: the receipt counts them.
func (self *CaseClose) ScanPushes(name string, capture *PrivacyCapture, vendors []*FakeWakeVendor) {
	self.reporter.Helper()
	self.ProbeAfter(CaseCheckPrivacy, name, func(ctx context.Context) (*CaseReading, error) {
		reading := NewCaseReading()
		reading.Looked("vendors", len(vendors))
		submissionCount := 0
		for _, vendor := range vendors {
			submissionCount += len(vendor.Submissions())
			for _, submission := range vendor.Submissions() {
				for _, err := range WakeSubmissionErrors(submission) {
					reading.Findf("%v", err)
				}
			}
			for _, finding := range capture.FindIn(wakeItems(vendor)) {
				reading.Findf("%s", finding)
			}
		}
		reading.Note("pushes", fmt.Sprint(submissionCount))
		return reading, nil
	})
}

// The stores a Community network's own devices hold (§22.7's CC5; owner decision 816). A device's stands on its disk while
// its daemon writes it, so each is read once: after the device has stopped, and before its folder goes. Safe for
// concurrent use.
type CaseHeldStores struct {
	capture *PrivacyCapture
	log     *CaseLog

	stateLock sync.Mutex
	// makes what Read finds a source of the privacy check, once; nil until the case turns the check on
	probe      func()
	storeNames []string
	itemCount  int
	findings   []*PrivacyFinding
}

// Takes the devices' stores from now on, looked through for capture's canaries and keys. A case makes it before its
// first device, since one may stop, and its folder go, long before the case turns the privacy check on over them
// (ScanHeldStores).
func (self *CaseClose) HeldStores(capture *PrivacyCapture) *CaseHeldStores {
	return &CaseHeldStores{capture: capture, log: self.log}
}

// Turns the privacy check on over what each device's Read found and will find. noneReason is for a case where no device
// holds a network's store, and stands on the receipt; a store that a device holds after all is read all the same.
// Without it, a case whose stores nobody read proves nothing, and fails.
func (self *CaseClose) ScanHeldStores(name string, held *CaseHeldStores, noneReason string) {
	self.reporter.Helper()
	probe := sync.OnceFunc(func() {
		self.ProbeAfter(CaseCheckPrivacy, name, held.read)
	})
	itemCount := func() int {
		held.stateLock.Lock()
		defer held.stateLock.Unlock()
		held.probe = probe
		return held.itemCount
	}()
	if noneReason != "" {
		self.LeaveSourceOut(CaseCheckPrivacy, name, noneReason)
	}
	if noneReason == "" || 0 < itemCount {
		probe()
	}
}

func (self *CaseHeldStores) read(ctx context.Context) (*CaseReading, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reading := NewCaseReading()
	reading.Looked(string(PrivacyClassStore), self.itemCount)
	if 0 < len(self.storeNames) {
		reading.Note("held by", strings.Join(self.storeNames, ", "))
	}
	for _, finding := range self.findings {
		reading.Findf("%s", finding)
	}
	return reading, nil
}

// Looks through every store under a stopped device's folder: each network's directory under a <state>/store/ (§5.4). The
// rest of the folder is the device's own, whose words may stand there.
func (self *CaseHeldStores) Read(deviceName string, folder string) {
	items, storeNames := []*PrivacyItem{}, []string{}
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() || filepath.Base(filepath.Dir(path)) != "store" || !caseStoreDirectory.MatchString(entry.Name()) {
			return nil
		}
		storeNames = append(storeNames, deviceName)
		items = append(items, newPrivacyTree(PrivacyClassStore, deviceName+"'s store", os.DirFS(path)).items()...)
		return fs.SkipDir
	})
	if err != nil {
		items = append(items, privacyUnreadItem(PrivacyClassStore, deviceName+"'s folder", fmt.Errorf("the folder could not be walked: %w", err)))
	}
	self.log.Add("privacy", "read stores", fmt.Sprintf("%s, %d", deviceName, len(storeNames)), err)
	findings, _, _ := self.capture.matchItems(items)
	probe := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.itemCount += len(items)
		self.storeNames = append(self.storeNames, storeNames...)
		self.findings = append(self.findings, findings...)
		return self.probe
	}()
	if 0 < len(items) && probe != nil {
		probe()
	}
}

// A network's directory under <state>/store/, as sidecar.StorageStoreDirectoryName names it.
var caseStoreDirectory = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(-[0-9a-f]{16})?$`)

// A Redis family no row of metadata_list.yml names by its key, and what stands for the row: exactly one of Row with
// Says, Earlier and Open.
type CaseRedisFamily struct {
	// The whole of a key.
	Pattern *regexp.Regexp
	// The live row that covers the family in words, and those words, which its store or sees must still say.
	Row  string
	Says string
	// What of the platform writes it, for a family the platform had apart from Sidecar, which the list does not cover.
	Earlier string
	// The question that asks for a row: a gap in the list, noted on every receipt whose stores hold it.
	Open string
}

// What stands for the family's row in guard's list, or the finding that nothing does.
func (self *CaseRedisFamily) problem(guard *SchemaGuard) string {
	settled := 0
	for _, set := range []bool{self.Row != "", self.Earlier != "", self.Open != ""} {
		if set {
			settled += 1
		}
	}
	if self.Pattern == nil || settled != 1 || (self.Row != "") != (self.Says != "") {
		return "needs a key pattern and one of a row with its words, an earlier writer and an open question"
	}
	if self.Row == "" {
		return ""
	}
	if problem := guard.rowTargetProblem(self.Row); problem != "" {
		return "maps to " + problem
	}
	if row := guard.list.Row(self.Row); !strings.Contains(row.Store, self.Says) && !strings.Contains(row.Sees, self.Says) {
		return fmt.Sprintf("quotes %q, and row %s no longer says that", self.Says, self.Row)
	}
	return ""
}

// Turns the metadata check on over the stores read gives while the world stands: every object and Redis key belongs to
// a family metadata_list.yml has a row for, or to one of families. communities are the networks among them that keep no
// hosted store, whose ids no content row may carry. The guard's other half, every field of every message and route the
// wire carries, reads the source and runs in Sidecar's rules (TestSchemaGuard).
func (self *CaseClose) GuardStores(name string, families []*CaseRedisFamily, read func(ctx context.Context) (*SchemaGuardStores, []*SchemaGuardCommunityNetwork, error)) {
	self.reporter.Helper()
	self.Probe(CaseCheckMetadata, name, func(ctx context.Context) (*CaseReading, error) {
		guard, err := LoadSchemaGuard()
		if err != nil {
			return nil, fmt.Errorf("the schema guard does not load: %w", err)
		}
		inspect := InspectContext(ctx)
		stores, communities, err := read(inspect)
		if err != nil {
			return nil, err
		}
		if stores == nil {
			return nil, errors.New("no store to read")
		}
		reading := NewCaseReading()
		objectCount := 0
		if stores.Blobs != nil {
			clusters, err := schemaGuardClusters(stores.Blobs)
			if err != nil {
				return nil, err
			}
			for _, cluster := range clusters {
				if err := schemaGuardListKeys(inspect, cluster, "", guard.settings.ListPageCount, func(key string) { objectCount += 1 }); err != nil {
					return nil, fmt.Errorf("cluster %s does not list: %w", cluster.ClusterId(), err)
				}
			}
			if objectCount == 0 && self.settings.NoObjectsReason != "" {
				reading.Note("no objects", self.settings.NoObjectsReason)
			} else {
				reading.Looked("objects", objectCount)
			}
		}
		reading.Looked("Redis keys", len(stores.RedisKeys))
		for _, family := range families {
			if problem := family.problem(guard); problem != "" {
				reading.Findf("the Redis family %v %s", family.Pattern, problem)
			}
		}
		listed := *stores
		listed.RedisKeys = slices.DeleteFunc(slices.Clone(stores.RedisKeys), func(key string) bool {
			index := slices.IndexFunc(families, func(family *CaseRedisFamily) bool {
				return family.Pattern != nil && family.Pattern.FindString(key) == key
			})
			if index < 0 {
				return false
			}
			if family := families[index]; family.Open != "" {
				reading.Note("no row yet for "+schemaGuardRedisFamily(key).Name, family.Open)
			}
			return true
		})
		findings := []string{}
		if listed.Blobs != nil || 0 < len(listed.RedisKeys) || len(stores.RedisKeys) == 0 {
			if findings, err = guard.CheckStores(inspect, &listed); err != nil {
				return nil, err
			}
		}
		if 0 < len(communities) {
			reading.Note("Community networks", fmt.Sprint(len(communities)))
			communityFindings, err := guard.CheckCommunityStores(inspect, stores, communities)
			if err != nil {
				return nil, err
			}
			findings = append(findings, communityFindings...)
		}
		for _, finding := range findings {
			reading.Findf("%s", finding)
		}
		return reading, nil
	})
}
