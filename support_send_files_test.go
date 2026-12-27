//go:build (darwin || linux) && !ios_extension && !sidecar_http && !ios && !android && !sdk_mobile_bind

package sidecar

// A message's files read from storage (support_send_files.go, AN-39) and Send over them: the check, the scan's read and
// the seal of one descriptor beneath an authorized root; their refusals of a place, a link, a file past its bound and a
// file changed between check and send; the stream typed as bytes in memory are; the same message as Send of the bytes;
// and three 10 MiB files held in a small working set, probed on the heap. These tests use only synthetic files, each in
// the test's own directory, and private stores.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSupportSendFileStreamsThreeMaximumFiles(t *testing.T) {
	root := openTestSupportSendRoot(t)
	settings := DefaultSupportSettings()
	names := []string{"one.txt", "two.txt", "three.txt"}
	block := bytes.Repeat([]byte{'x'}, 32*1024)
	want := sha256.New()
	for remaining := settings.FileMaxByteCount; 0 < remaining; {
		chunk := block[:min(remaining, int64(len(block)))]
		want.Write(chunk)
		remaining -= int64(len(chunk))
	}
	for _, name := range names {
		writeTestSupportSendFile(t, root, name, block, settings.FileMaxByteCount)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	files := make([]*supportSendFile, len(names))
	for index, name := range names {
		file := checkTestSupportSendFile(t, root, name, index, settings)
		if file.info.Size() != settings.FileMaxByteCount || !bytes.Equal(file.sha256[:], want.Sum(nil)) || file.fileType != supportFileTypeText {
			t.Fatalf("unexpected check of %d bytes, type %d", file.info.Size(), file.fileType)
		}
		files[index] = file
	}
	for _, file := range files {
		digest := sha256.New()
		stage := &testSupportSendFileStage{Writer: digest}
		if err := file.seal(stage); err != nil {
			t.Fatal(err)
		}
		if !stage.committed || !stage.closed || !bytes.Equal(digest.Sum(nil), want.Sum(nil)) {
			t.Fatal("the stage did not commit and close with the checked bytes")
		}
	}
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if uint64(settings.FileMaxByteCount) <= allocated {
		t.Fatalf("check and readback allocated %d bytes for three maximum-size files", allocated)
	}
	t.Logf("check and readback allocated %d bytes", allocated)
}

func TestSupportSendFileRefusesPathsAndLimits(t *testing.T) {
	root := openTestSupportSendRoot(t)
	settings := DefaultSupportSettings()
	settings.FileMaxByteCount = 4
	if err := root.Mkdir("logs", 0o700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join("logs", "small.txt")
	if err := root.WriteFile(name, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("big.txt", []byte("larger"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("binary.bin", []byte{0x01, 0x00, 0x02}, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkTestSupportSendFile(t, root, name, 0, settings).close()
	for _, path := range []string{
		"", ".", "logs", "missing.txt", "big.txt", "binary.bin", outside, filepath.Join(root.Name(), name),
		filepath.Join("..", filepath.Base(filepath.Dir(outside)), filepath.Base(outside)),
		"missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + name,
		strings.Repeat("./", settings.FilePathMaxByteCount/2+1) + name,
	} {
		_, err := checkSupportSendFile(root, path, 1, settings)
		requireTestSupportSendFileRefusal(t, err, 1, path)
	}
	_, err := checkSupportSendFile(root, name, settings.FileMaxCount, settings)
	requireTestSupportSendFileRefusal(t, err, settings.FileMaxCount, "past the count")

	for _, link := range []struct{ name, target, path string }{
		{name: "inside.txt", target: name, path: "inside.txt"},
		{name: "outside.txt", target: outside, path: "outside.txt"},
		{name: "directory", target: "logs", path: filepath.Join("directory", "small.txt")},
	} {
		if err := os.Symlink(link.target, filepath.Join(root.Name(), link.name)); err != nil {
			t.Fatal(err)
		}
		_, err := checkSupportSendFile(root, link.path, 1, settings)
		requireTestSupportSendFileRefusal(t, err, 1, link.path)
	}
	if err := root.Link(name, "hardlink.txt"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root.Name(), "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{name, "hardlink.txt", "pipe"} {
		_, err := checkSupportSendFile(root, path, 1, settings)
		requireTestSupportSendFileRefusal(t, err, 1, path)
	}
}

func TestSupportSendFileRefusesChangesBetweenReads(t *testing.T) {
	const name = "attachment.txt"
	const replacement = "replacement.txt"
	for _, test := range []struct {
		name   string
		change func(*testing.T, *os.Root)
	}{
		{name: "same size and time with changed bytes", change: func(t *testing.T, root *os.Root) {
			putTestSupportSendFile(t, root, name, "new bytes")
		}},
		{name: "same size, time and bytes with new identity", change: func(t *testing.T, root *os.Root) {
			putTestSupportSendFile(t, root, replacement, "old bytes")
			if err := root.Rename(replacement, name); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "removed", change: func(t *testing.T, root *os.Root) {
			if err := root.Remove(name); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		root := openTestSupportSendRoot(t)
		putTestSupportSendFile(t, root, name, "old bytes")
		file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
		test.change(t, root)
		stage := &testSupportSendFileStage{Writer: io.Discard}
		requireTestSupportSendFileRefusal(t, file.seal(stage), 0, test.name)
		if stage.committed || !stage.closed {
			t.Fatalf("%s: a refused readback must discard its stage", test.name)
		}
	}
}

func TestSupportSendFileRefusesAReplacementDuringReadback(t *testing.T) {
	const name = "attachment.txt"
	const replacement = "replacement.txt"
	root := openTestSupportSendRoot(t)
	putTestSupportSendFile(t, root, name, "old bytes")
	putTestSupportSendFile(t, root, replacement, "old bytes")
	file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
	stage := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func(data []byte) (int, error) {
		if err := root.Rename(replacement, name); err != nil {
			t.Fatal(err)
		}
		return len(data), nil
	})}
	requireTestSupportSendFileRefusal(t, file.seal(stage), 0, name)
	if stage.committed || !stage.closed {
		t.Fatal("a refused readback must discard its stage")
	}
}

func TestSupportSendFileRefusesGrowthAndShortWrites(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	if err := root.WriteFile(name, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultSupportSettings()
	settings.FileMaxByteCount = 4
	file := checkTestSupportSendFile(t, root, name, 0, settings)
	short := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func([]byte) (int, error) {
		return 0, nil
	})}
	if err := file.seal(short); !errors.Is(err, io.ErrShortWrite) || short.committed || !short.closed {
		t.Fatalf("short stage write: %v", err)
	}

	file = checkTestSupportSendFile(t, root, name, 0, settings)
	grew := false
	grow := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func(data []byte) (int, error) {
		if err := os.Truncate(filepath.Join(root.Name(), name), 5); err != nil {
			t.Fatal(err)
		}
		if int64(len(data)) != settings.FileMaxByteCount {
			t.Fatalf("readback offered %d bytes", len(data))
		}
		grew = true
		return len(data), nil
	})}
	requireTestSupportSendFileRefusal(t, file.seal(grow), 0, name)
	if !grew || grow.committed || !grow.closed {
		t.Fatal("a refused readback must discard its stage")
	}
}

func TestSupportSendFileSealConsumesItsDescriptorAndHoldsItThroughCommit(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	const data = "fixture"
	if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
	source := file.source.Load()
	if source == nil {
		t.Fatal("the check released its descriptor")
	}
	if _, err := source.Seek(2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	output := &bytes.Buffer{}
	stage := &testSupportSendFileStage{
		Writer: testSupportSendFileWrite(func(chunk []byte) (int, error) {
			file.close()
			other := &testSupportSendFileStage{Writer: io.Discard}
			requireTestSupportSendFileRefusal(t, file.seal(other), 0, "a second seal")
			if other.committed || !other.closed {
				t.Fatal("a second seal must discard its stage")
			}
			return output.Write(chunk)
		}),
		checkCommit: func() {
			if _, err := source.Stat(); err != nil {
				t.Fatalf("the descriptor closed before commit: %v", err)
			}
		},
	}
	if err := file.seal(stage); err != nil {
		t.Fatal(err)
	}
	if !stage.committed || !stage.closed || output.String() != data {
		t.Fatal("readback did not commit the entire checked file")
	}
	if _, err := source.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the descriptor after seal: %v", err)
	}
}

func TestSupportSendFileCloseDiscardsACheckedInput(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	if err := root.WriteFile(name, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
	source := file.source.Load()
	if source == nil {
		t.Fatal("the check released its descriptor")
	}
	file.close()
	file.close()
	if _, err := source.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the descriptor after close: %v", err)
	}
	stage := &testSupportSendFileStage{Writer: io.Discard}
	requireTestSupportSendFileRefusal(t, file.seal(stage), 0, name)
	if stage.committed || !stage.closed {
		t.Fatal("a closed input must discard its stage")
	}
	if _, err := file.readChecked(); err == nil {
		t.Fatal("a closed input read for the scan")
	}
}

// The check's stream types a file as supportFileType types its bytes, wherever the stream is cut.
func TestSupportSendFileTypesItsStreamAsBytesInMemory(t *testing.T) {
	samples := [][]byte{
		{}, []byte("a"), []byte("The VPN drops after sleep.\n\tTwice.\n"),
		[]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), []byte("\x89PNG\r\n\x1a"), []byte("\x89PNG"),
		{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10}, {0xFF, 0xD8, 0xFF}, {0xFF, 0xD8},
		[]byte("é€😀 and U+FFFD \xEF\xBF\xBD"), []byte("😀😀😀"), []byte("ab\xE2\x82"), []byte("\xE2\x82A"),
		[]byte("\xC0\x80"), []byte("a\x00b"), []byte("\x80"), []byte("\xF0\x9F\x98\x80\x80"), []byte("\xED\xA0\x80"),
		[]byte("\xF4\x90\x80\x80"), []byte("tail \xF0"),
	}
	for sampleIndex, sample := range samples {
		wantType, wantErr := supportFileType(&SupportFile{Name: "sample", Data: sample}, int64(len(sample)))
		for size := 1; size <= max(len(sample), 1); size += 1 {
			sniffer := &supportFileTypeSniffer{text: true}
			for start := 0; start < len(sample); start += size {
				if count, err := sniffer.Write(sample[start:min(start+size, len(sample))]); err != nil || count != min(size, len(sample)-start) {
					t.Fatalf("sample %d: a write answered %d, %v", sampleIndex, count, err)
				}
			}
			fileType, ok := sniffer.fileType()
			if ok != (wantErr == nil) || (ok && fileType != wantType) {
				t.Fatalf("sample %d cut every %d bytes typed %d, %v; supportFileType answers %d, %v", sampleIndex, size, fileType, ok, wantType, wantErr)
			}
		}
	}
}

// A person's message whose files come from storage is the message Send of the same bytes makes: its body but for the
// client_ref, its item and each attachment, byte for byte.
func TestSupportSendFromStorageIsTheMessageOfItsBytes(t *testing.T) {
	text := []byte("The log says it dropped at 02:14.\n")
	png := append(bytes.Clone(supportPngSignature), bytes.Repeat([]byte{0x5A, 0x00, 0xA5}, 700)...)
	jpeg := append(bytes.Clone(supportJpegSignature), bytes.Repeat([]byte{0x01, 0xFE}, 300)...)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "shots"), 0o700); err != nil {
		t.Fatal(err)
	}
	places := []string{"note.txt", filepath.Join("shots", "screen.png"), "photo.jpg"}
	names := []string{"note.txt", "screen.png", "photo.jpg"}
	for i, data := range [][]byte{text, png, jpeg} {
		if err := os.WriteFile(filepath.Join(dir, places[i]), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bytesStore, storageStore := newTestMemoryStore(), newTestMemoryStore()
	bytesClient := newTestSupportFileClient(t, bytesStore, &testSupportHost{})
	storageClient := newTestSupportFileClient(t, storageStore, &testSupportHost{})
	inline := &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Screens attached.", Kind: "bug"}
	for i, data := range [][]byte{text, png, jpeg} {
		inline.Files = append(inline.Files, &SupportFile{Name: names[i], Data: data})
	}
	fromStorage := &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Screens attached.", Kind: "bug", FileRoot: dir}
	for i, place := range places {
		fromStorage.FileSources = append(fromStorage.FileSources, &SupportFileSource{Name: names[i], Path: place})
	}
	inlineResult, err := bytesClient.Send(t.Context(), inline)
	if err != nil {
		t.Fatal(err)
	}
	storageResult, err := storageClient.Send(t.Context(), fromStorage)
	if err != nil {
		t.Fatal(err)
	}
	if inlineResult.Outcome != SupportOutcomeQueued || storageResult.Outcome != SupportOutcomeQueued {
		t.Fatalf("the sends answered %+v and %+v", inlineResult, storageResult)
	}
	inlineItem, err := bytesClient.readOutboxItem(inlineResult.ClientRef, bytesStore.Open)
	if err != nil {
		t.Fatal(err)
	}
	storageItem, err := storageClient.readOutboxItem(storageResult.ClientRef, storageStore.Open)
	if err != nil {
		t.Fatal(err)
	}
	inlineBody := bytes.ReplaceAll(inlineItem.Body, []byte(inlineResult.ClientRef), []byte("client-ref"))
	storageBody := bytes.ReplaceAll(storageItem.Body, []byte(storageResult.ClientRef), []byte("client-ref"))
	if !bytes.Equal(inlineBody, storageBody) || !bytes.Contains(storageBody, []byte(`"screen.png"`)) {
		t.Fatalf("the bodies differ:\n%s\n%s", inlineBody, storageBody)
	}
	if inlineItem.FileCount != 3 || storageItem.FileCount != 3 || !slices.Equal(inlineItem.FileTypes, storageItem.FileTypes) ||
		storageItem.FileTypes[0] != supportFileTypeText || storageItem.FileTypes[1] != supportFileTypePng ||
		storageItem.FileTypes[2] != supportFileTypeJpeg || inlineItem.Tier != storageItem.Tier || inlineItem.State != storageItem.State {
		t.Fatalf("the items differ: %+v and %+v", inlineItem, storageItem)
	}
	for i, data := range [][]byte{text, png, jpeg} {
		inlineData, err := bytesClient.readOutboxAttachment(inlineResult.ClientRef, i+1, bytesStore.Open)
		if err != nil {
			t.Fatal(err)
		}
		storageData, err := storageClient.readOutboxAttachment(storageResult.ClientRef, i+1, storageStore.Open)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(inlineData, data) || !bytes.Equal(storageData, data) {
			t.Fatalf("attachment %d is not the file's bytes", i+1)
		}
	}
	// the app's files stay where they were, the core's sealed copies in the outbox
	for i, data := range [][]byte{text, png, jpeg} {
		if kept, err := os.ReadFile(filepath.Join(dir, places[i])); err != nil || !bytes.Equal(kept, data) {
			t.Fatalf("the app's file %d changed: %v", i, err)
		}
	}
}

// Three files of FileMaxByteCount each go from storage into the outbox in a small working set: the live heap, read
// after a collection in the middle of each file's seal, never grows by half a file, where holding the files would grow
// it by one to three.
func TestSupportSendFromStorageHoldsThreeMaximumFilesInASmallWorkingSet(t *testing.T) {
	settings := DefaultSupportSettings()
	dir := t.TempDir()
	block := bytes.Repeat([]byte{0x3C, 0xC3, 0x5A, 0xA5}, 8*1024)
	want := sha256.New()
	args := &SupportSendArgs{Surface: SupportSurfacePerson, Text: "Three screens.", FileRoot: dir}
	for i := range settings.FileMaxCount {
		name := "screen-" + strconv.Itoa(i) + ".png"
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		for remaining := settings.FileMaxByteCount; 0 < remaining; {
			chunk := block[:min(remaining, int64(len(block)))]
			if remaining == settings.FileMaxByteCount {
				chunk = append(bytes.Clone(supportPngSignature), chunk[len(supportPngSignature):]...)
			}
			if _, err := file.Write(chunk); err != nil {
				file.Close()
				t.Fatal(err)
			}
			digest.Write(chunk)
			remaining -= int64(len(chunk))
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			want = digest
		}
		args.FileSources = append(args.FileSources, &SupportFileSource{Name: name, Path: name})
	}
	store := &testSupportProbeStore{testMemoryStore: newTestMemoryStore(), probeAt: settings.FileMaxByteCount / 2}
	client := newTestSupportFileClient(t, store, &testSupportHost{})
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	result, err := client.Send(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	probes, sums := store.results()
	if len(probes) != settings.FileMaxCount {
		t.Fatalf("%d probes for %d files", len(probes), settings.FileMaxCount)
	}
	for i, heap := range probes {
		grown := int64(heap) - int64(baseline.HeapAlloc)
		t.Logf("file %d's seal: the live heap grew %d bytes", i, grown)
		if settings.FileMaxByteCount/2 <= grown {
			t.Fatalf("file %d's seal: the live heap grew %d bytes, past half of one file", i, grown)
		}
	}
	for i := range settings.FileMaxCount {
		name := supportOutboxName(result.ClientRef, "."+strconv.Itoa(i+1))
		if sums[name] != hex.EncodeToString(want.Sum(nil)) {
			t.Fatalf("attachment %d's bytes are not the file's", i+1)
		}
	}
	item, err := client.readOutboxItem(result.ClientRef, store.Open)
	if err != nil || item.FileCount != settings.FileMaxCount || !bytes.Contains(item.Body, []byte(`"bytes":10485760`)) {
		t.Fatalf("the item: %+v, %v", item, err)
	}
}

// Every place a person's message may not read from is refused file_refused, naming the file, and nothing of the message
// is kept.
func TestSupportSendFromStorageRefusesEachPlaceAndKeepsNothing(t *testing.T) {
	settings := DefaultSupportSettings()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	for name, data := range map[string]string{"good.txt": "fine", "secondary.txt": "also fine", "binary.bin": "a\x00b"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "logs", "inner.txt"), []byte("inner"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("good.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "away.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("logs", filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "secondary.txt"), filepath.Join(dir, "second-link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	large, err := os.Create(filepath.Join(dir, "large.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := large.Truncate(settings.FileMaxByteCount + 1); err != nil {
		large.Close()
		t.Fatal(err)
	}
	large.Close()
	good := &SupportFileSource{Name: "good.txt", Path: "good.txt"}
	inline := &SupportFile{Name: "inline.txt", Data: []byte("inline")}
	store := newTestMemoryStore()
	client := newTestSupportFileClient(t, store, &testSupportHost{})
	for _, test := range []struct {
		name  string
		args  *SupportSendArgs
		index int
	}{
		{name: "a relative root", args: &SupportSendArgs{FileRoot: "relative", FileSources: []*SupportFileSource{good}}, index: 0},
		{name: "a missing root", args: &SupportSendArgs{FileRoot: filepath.Join(dir, "missing"), FileSources: []*SupportFileSource{good}}, index: 0},
		{name: "a file as the root", args: &SupportSendArgs{FileRoot: filepath.Join(dir, "good.txt"), FileSources: []*SupportFileSource{good}}, index: 0},
		{name: "a climb out", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "o.txt", Path: filepath.Join("..", filepath.Base(filepath.Dir(outside)), "outside.txt")}}}, index: 0},
		{name: "an absolute place", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "o.txt", Path: outside}}}, index: 0},
		{name: "a link", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "l.txt", Path: "link.txt"}}}, index: 0},
		{name: "a link out", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "a.txt", Path: "away.txt"}}}, index: 0},
		{name: "a linked directory", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "i.txt", Path: filepath.Join("linked", "inner.txt")}}}, index: 0},
		{name: "a missing file", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "m.txt", Path: "missing.txt"}}}, index: 0},
		{name: "a directory", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "d", Path: "logs"}}}, index: 0},
		{name: "a pipe", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "p", Path: "pipe"}}}, index: 0},
		{name: "a second link", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "s.txt", Path: "second-link.txt"}}}, index: 0},
		{name: "a file past its bound", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "large.txt", Path: "large.txt"}}}, index: 0},
		{name: "a type it does not take", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "b.bin", Path: "binary.bin"}}}, index: 0},
		{name: "a name with a separator", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Name: "a/b.txt", Path: "good.txt"}}}, index: 0},
		{name: "no name", args: &SupportSendArgs{FileSources: []*SupportFileSource{{Path: "good.txt"}}}, index: 0},
		{name: "no source", args: &SupportSendArgs{FileSources: []*SupportFileSource{nil}}, index: 0},
		{name: "the second file", args: &SupportSendArgs{FileSources: []*SupportFileSource{good, {Name: "m.txt", Path: "missing.txt"}}}, index: 1},
		{name: "after a file of bytes", args: &SupportSendArgs{Files: []*SupportFile{inline}, FileSources: []*SupportFileSource{{Name: "l.txt", Path: "link.txt"}}}, index: 1},
		{name: "past the count", args: &SupportSendArgs{Files: []*SupportFile{inline, inline}, FileSources: []*SupportFileSource{good, good}}, index: -1},
	} {
		args := test.args
		args.Surface, args.Text = SupportSurfacePerson, "A message with a file."
		if args.FileRoot == "" {
			args.FileRoot = dir
		}
		_, err := client.Send(t.Context(), args)
		requireTestSupportSendFileRefusal(t, err, test.index, test.name)
		requireTestSupportOutboxEmpty(t, store, test.name)
	}
	// an agent's files are read beneath its run's root, never from a root its message names
	agent := &SupportSendArgs{
		Surface: SupportSurfaceHarness, Sender: &SupportSender{AgentName: "release-bot", Where: "this device"},
		Run: testSupportCleanRun("call-1"), Text: "A file.", FileRoot: dir, FileSources: []*SupportFileSource{good},
	}
	_, err = client.Send(t.Context(), agent)
	requireTestSupportSendFileRefusal(t, err, 0, "an agent's file from storage")
	requireTestSupportOutboxEmpty(t, store, "an agent's file from storage")
}

// A file changed after Send's check, before its scan read it or before its seal, is refused file_refused, naming it,
// and nothing of the message is kept: not the item, and not the attachments written before it.
func TestSupportSendFromStorageRefusesAFileChangedBetweenCheckAndSend(t *testing.T) {
	stamp := time.Unix(1_700_000_000, 0)
	for _, test := range []struct {
		name   string
		change func(t *testing.T, dir string)
		// changed after the check, by the scan's matcher or by the store's create of attachment 2
		atScan bool
	}{
		{name: "bytes changed before the seal", change: func(t *testing.T, dir string) {
			writeTestSupportSendFileAt(t, filepath.Join(dir, "note.txt"), "The VPN drops, b.", stamp)
		}, atScan: false},
		{name: "replaced before the seal", change: func(t *testing.T, dir string) {
			writeTestSupportSendFileAt(t, filepath.Join(dir, "other.txt"), "The VPN drops, a.", stamp)
			if err := os.Rename(filepath.Join(dir, "other.txt"), filepath.Join(dir, "note.txt")); err != nil {
				t.Fatal(err)
			}
		}, atScan: false},
		{name: "removed before the seal", change: func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "note.txt")); err != nil {
				t.Fatal(err)
			}
		}, atScan: false},
		{name: "bytes changed before the scan", change: func(t *testing.T, dir string) {
			writeTestSupportSendFileAt(t, filepath.Join(dir, "note.txt"), "The VPN drops, b.", stamp)
		}, atScan: true},
	} {
		dir := t.TempDir()
		writeTestSupportSendFileAt(t, filepath.Join(dir, "note.txt"), "The VPN drops, a.", stamp)
		store := &testSupportProbeStore{testMemoryStore: newTestMemoryStore()}
		host := &testSupportChangingHost{testSupportHost: &testSupportHost{}}
		if test.atScan {
			host.beforeScan = func() { test.change(t, dir) }
		} else {
			store.beforeCreate = map[string]func(){".2": func() { test.change(t, dir) }}
		}
		client := newTestSupportFileClient(t, store, host)
		_, err := client.Send(t.Context(), &SupportSendArgs{
			Surface: SupportSurfacePerson, Text: "Notes attached.", FileRoot: dir,
			Files:       []*SupportFile{{Name: "inline.txt", Data: []byte("written first")}},
			FileSources: []*SupportFileSource{{Name: "note.txt", Path: "note.txt"}},
		})
		requireTestSupportSendFileRefusal(t, err, 1, test.name)
		requireTestSupportOutboxEmpty(t, store.testMemoryStore, test.name)
		if !test.atScan && !store.created(".1") {
			t.Fatalf("%s: the change came before attachment 1 was written", test.name)
		}
	}
}

// A text file from storage is scanned whole as a text of bytes is: a credential in it warns the person, naming the
// file, and once the person confirms, its bytes go as they are.
func TestSupportSendFromStorageScansATextFileWhole(t *testing.T) {
	dir := t.TempDir()
	data := append([]byte("config dump\nkey="), testSupportCredential...)
	if err := os.WriteFile(filepath.Join(dir, "config.txt"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	store := newTestMemoryStore()
	client := newTestSupportFileClient(t, store, &testSupportHost{})
	args := &SupportSendArgs{
		Surface: SupportSurfacePerson, Text: "My config.", FileRoot: dir,
		FileSources: []*SupportFileSource{{Name: "config.txt", Path: "config.txt"}},
	}
	_, err := client.Send(t.Context(), args)
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalSecretWarned || refusal.FileIndex != 0 ||
		refusal.SecretClass != SecretMatchCredential || refusal.SecretOffset != len("config dump\nkey=") {
		t.Fatalf("Send answered %v", err)
	}
	requireTestSupportOutboxEmpty(t, store, "a warned message")
	args.SecretConfirmed = true
	result, err := client.Send(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := client.readOutboxAttachment(result.ClientRef, 1, store.Open)
	if err != nil || !bytes.Equal(sent, data) {
		t.Fatalf("the confirmed file's attachment: %v", err)
	}
}

// SupportCheckFileSource answers an app's AddFile as Send's check would open the file; SupportReadFileSources reads the
// files a remote message carries, refusing past its bound before it reads any whole.
func TestSupportFileSourcesCheckAndReadAsSendDoes(t *testing.T) {
	settings := DefaultSupportSettings()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("first file"), 0o600); err != nil {
		t.Fatal(err)
	}
	png := append(bytes.Clone(supportPngSignature), 0x01, 0x02, 0x03)
	if err := os.WriteFile(filepath.Join(dir, "b.png"), png, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	first := &SupportFileSource{Name: "a.txt", Path: "a.txt"}
	second := &SupportFileSource{Name: "b.png", Path: "b.png"}
	if err := SupportCheckFileSource(dir, first, 0, settings); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		root   string
		source *SupportFileSource
	}{
		{name: "a link", root: dir, source: &SupportFileSource{Name: "l.txt", Path: "link.txt"}},
		{name: "a missing file", root: dir, source: &SupportFileSource{Name: "m.txt", Path: "missing.txt"}},
		{name: "a climb out", root: dir, source: &SupportFileSource{Name: "c.txt", Path: filepath.Join("..", "a.txt")}},
		{name: "an absolute place", root: dir, source: &SupportFileSource{Name: "a.txt", Path: filepath.Join(dir, "a.txt")}},
		{name: "a relative root", root: "relative", source: first},
		{name: "no name", root: dir, source: &SupportFileSource{Path: "a.txt"}},
	} {
		requireTestSupportSendFileRefusal(t, SupportCheckFileSource(test.root, test.source, 2, settings), 2, test.name)
	}
	requireTestSupportSendFileRefusal(t, SupportCheckFileSource(dir, first, settings.FileMaxCount, settings), settings.FileMaxCount, "past the count")

	files, err := SupportReadFileSources(dir, []*SupportFileSource{first, second}, 1, 1024, settings)
	if err != nil || len(files) != 2 || files[0].Name != "a.txt" || string(files[0].Data) != "first file" ||
		files[1].Name != "b.png" || !bytes.Equal(files[1].Data, png) {
		t.Fatalf("SupportReadFileSources answered %v, %v", files, err)
	}
	_, err = SupportReadFileSources(dir, []*SupportFileSource{first, second}, 1, int64(len("first file")+len(png)-1), settings)
	requireTestSupportSendFileRefusal(t, err, 2, "past the bound")
	_, err = SupportReadFileSources(dir, []*SupportFileSource{first, first, first}, 1, 1024, settings)
	requireTestSupportSendFileRefusal(t, err, -1, "past the count")
	_, err = SupportReadFileSources(dir, []*SupportFileSource{first, {Name: "l.txt", Path: "link.txt"}}, 0, 1024, settings)
	requireTestSupportSendFileRefusal(t, err, 1, "a link read")
}

// Opens a fresh fixture's root and keeps it open for the test.
func openTestSupportSendRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// Writes byteCount bytes of block, repeated, to name beneath root.
func writeTestSupportSendFile(t *testing.T, root *os.Root, name string, block []byte, byteCount int64) {
	t.Helper()
	file, err := root.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	for remaining := byteCount; 0 < remaining; {
		chunk := block[:min(remaining, int64(len(block)))]
		if _, err := file.Write(chunk); err != nil {
			file.Close()
			t.Fatal(err)
		}
		remaining -= int64(len(chunk))
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// Writes data to name beneath root, its times a fixed stamp, so a change keeps its size and time.
func putTestSupportSendFile(t *testing.T, root *os.Root, name string, data string) {
	t.Helper()
	stamp := time.Unix(1_700_000_000, 0)
	if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Chtimes(name, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

// Writes data to path, its times stamp.
func writeTestSupportSendFileAt(t *testing.T, path string, data string, stamp time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

// Holds an input for the test and closes it if the test does not consume it.
func checkTestSupportSendFile(t *testing.T, root *os.Root, name string, index int, settings *SupportSettings) *supportSendFile {
	t.Helper()
	file, err := checkSupportSendFile(root, name, index, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(file.close)
	return file
}

// A fixture's private store writer, with the commit and close observable.
type testSupportSendFileStage struct {
	io.Writer
	checkCommit func()
	committed   bool
	closed      bool
}

// Records a successful publish.
func (self *testSupportSendFileStage) Commit() error {
	if self.checkCommit != nil {
		self.checkCommit()
	}
	self.committed = true
	return nil
}

// Records the end of the staged write.
func (self *testSupportSendFileStage) Close() error {
	self.closed = true
	return nil
}

// One injected staging write.
type testSupportSendFileWrite func([]byte) (int, error)

// Runs the fixture's staging write.
func (self testSupportSendFileWrite) Write(data []byte) (int, error) {
	return self(data)
}

// Checks the public refusal's code and position without relying on filesystem diagnostics; what names the case.
func requireTestSupportSendFileRefusal(t *testing.T, err error, index int, what string) {
	t.Helper()
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalFileRefused || refusal.FileIndex != index {
		t.Fatalf("%s: file %d refusal: %v", what, index, err)
	}
}

// Fails unless store holds nothing of the outbox.
func requireTestSupportOutboxEmpty(t *testing.T, store *testMemoryStore, what string) {
	t.Helper()
	store.shared.stateLock.Lock()
	defer store.shared.stateLock.Unlock()
	for name := range store.shared.files {
		if strings.HasPrefix(name, store.prefix+supportOutboxPrefix) {
			t.Fatalf("%s: the outbox keeps %s", what, name)
		}
	}
}

// A support client for a person's messages, its switch on, over store and host, on a test clock; closed at the test's
// end. newTestSupportWorld's, with the store and host the test gives.
func newTestSupportFileClient(t *testing.T, store SidecarStore, host supportHost) *SupportClient {
	t.Helper()
	clock := newSupportLogTestClock()
	settings := DefaultSupportSettings()
	settings.ServiceEnabled = true
	sources := &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2}
	client, err := NewSupportClient(&SupportClientArgs{
		Host:       host,
		Settings:   settings,
		Log:        openTestSupportLog(t, t.TempDir(), settings, clock),
		Store:      func() (SidecarStore, error) { return store, nil },
		Clock:      clock,
		HttpClient: newTestSupportService(t).client(),
		Sources:    sources.all(),
		manual:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// The test host, its secret matcher running beforeScan first: Send reads the matcher after its check and before its
// scan, so a change there falls between the two.
type testSupportChangingHost struct {
	*testSupportHost
	beforeScan func()
}

// See supportHost.
func (self *testSupportChangingHost) SecretMatcher() (*SecretMatcher, error) {
	if self.beforeScan != nil {
		self.beforeScan()
	}
	return self.testSupportHost.SecretMatcher()
}

// A memory store that keeps an outbox attachment's SHA-256 rather than its bytes, so the test holds none of them, and
// reads the live heap after a collection once probeAt bytes of an attachment are written; beforeCreate runs before an
// attachment whose name ends so is created.
type testSupportProbeStore struct {
	*testMemoryStore
	probeAt      int64
	beforeCreate map[string]func()
	stateLock    sync.Mutex
	probes       []uint64
	sums         map[string]string
	createdNames []string
}

// See SidecarStore. An attachment's writer hashes; any other file is the memory store's.
func (self *testSupportProbeStore) Create(name string) (SidecarStoreWriter, error) {
	attachment := strings.HasPrefix(name, supportOutboxPrefix) && !strings.HasSuffix(name, ".json")
	if !attachment {
		return self.testMemoryStore.Create(name)
	}
	for suffix, run := range self.beforeCreate {
		if strings.HasSuffix(name, suffix) {
			run()
		}
	}
	self.stateLock.Lock()
	self.createdNames = append(self.createdNames, name)
	self.stateLock.Unlock()
	return &testSupportProbeWriter{store: self, name: name, digest: sha256.New()}, nil
}

// The live heap at each probe, and each committed attachment's SHA-256 by its name.
func (self *testSupportProbeStore) results() ([]uint64, map[string]string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sums := map[string]string{}
	for name, sum := range self.sums {
		sums[name] = sum
	}
	return append([]uint64{}, self.probes...), sums
}

// Whether an attachment whose name ends with suffix was created.
func (self *testSupportProbeStore) created(suffix string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, name := range self.createdNames {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// An attachment's writer in the probe store.
type testSupportProbeWriter struct {
	store   *testSupportProbeStore
	name    string
	digest  hash.Hash
	written int64
	probed  bool
}

// Hashes data, probing the live heap once the written bytes pass the store's probeAt.
func (self *testSupportProbeWriter) Write(data []byte) (int, error) {
	self.digest.Write(data)
	self.written += int64(len(data))
	if 0 < self.store.probeAt && !self.probed && self.store.probeAt <= self.written {
		self.probed = true
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		self.store.stateLock.Lock()
		self.store.probes = append(self.store.probes, stats.HeapAlloc)
		self.store.stateLock.Unlock()
	}
	return len(data), nil
}

// Keeps the attachment's SHA-256 under its name, and a marker the outbox's own reads find in the memory store.
func (self *testSupportProbeWriter) Commit() error {
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	if self.store.sums == nil {
		self.store.sums = map[string]string{}
	}
	self.store.sums[self.name] = hex.EncodeToString(self.digest.Sum(nil))
	self.store.testMemoryStore.shared.stateLock.Lock()
	defer self.store.testMemoryStore.shared.stateLock.Unlock()
	self.store.testMemoryStore.shared.files[self.store.testMemoryStore.prefix+self.name] = []byte("hashed")
	return nil
}

// Drops what Commit did not take.
func (self *testSupportProbeWriter) Close() error {
	return nil
}

// SupportCheckFile answers an app that has a file's bytes and no disk as Send's check answers the same bytes.
func TestSupportCheckFileAnswersAsSend(t *testing.T) {
	settings := DefaultSupportSettings()
	if err := SupportCheckFile(&SupportFile{Name: "steps.txt", Data: []byte("It stops here.")}, 0, settings); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		file  *SupportFile
		index int
	}{
		{name: "none", file: nil, index: 0},
		{name: "a name that is a place", file: &SupportFile{Name: "../steps.txt", Data: []byte("text")}, index: 1},
		{name: "no name", file: &SupportFile{Data: []byte("text")}, index: 0},
		{name: "another kind", file: &SupportFile{Name: "tool.exe", Data: []byte("MZ\x90\x00\x03\x00")}, index: 2},
		{name: "past its bytes", file: &SupportFile{Name: "steps.txt", Data: []byte(strings.Repeat("a", int(settings.FileMaxByteCount)+1))}, index: 0},
		{name: "past the count", file: &SupportFile{Name: "steps.txt", Data: []byte("text")}, index: settings.FileMaxCount},
	} {
		requireTestSupportSendFileRefusal(t, SupportCheckFile(test.file, test.index, settings), test.index, test.name)
	}
}
