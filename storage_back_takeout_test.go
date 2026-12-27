//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A takeout recognized, checked and split into its parts (storage_back_takeout.go).

import (
	"bytes"
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

const storageBackTestReadme = "A copy of what is in Sidecar.\nNetwork: Sam\nMade from 2026-11-20 08:15 UTC to 2026-11-20 08:20 UTC\n"

// What ur takeout writes of a few things: the files, and index.csv, which names some of them otherwise than Sidecar does.
func storageBackTestTakeout(t *testing.T, files map[string]string, originals map[string]string) map[string]string {
	t.Helper()
	all := map[string]string{storageBackReadmeName: storageBackTestReadme}
	names := []string{}
	for name, content := range files {
		all[name] = content
		folder, _, _ := strings.Cut(name, "/")
		all[folder+"/"+storageBackReadmeName] = "What is in this folder.\n"
		names = append(names, name)
	}
	slices.Sort(names)
	index := &bytes.Buffer{}
	writer := csv.NewWriter(index)
	writer.UseCRLF = true
	rows := [][]string{{"part", "file", "name in Sidecar", "bytes", "time", "ZIP file", "what isn't in the copy, and why"}}
	for _, name := range names {
		rows = append(rows, []string{"files", name, originals[name], strconv.Itoa(len(files[name])), "", "", ""})
	}
	if err := writer.WriteAll(rows); err != nil {
		t.Fatal(err)
	}
	all[storageBackIndexName] = index.String()
	return all
}

// files in a new folder under directory's name.
func writeStorageBackTestFiles(t *testing.T, directory string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		file := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// The takeout in picked, nil for none.
func openStorageBackTestTakeout(t *testing.T, picked StorageFolder) (*storageBackTakeout, error) {
	t.Helper()
	zips, err := openStorageBackZips(t.Context(), picked)
	if err != nil {
		return nil, err
	}
	if zips != nil {
		t.Cleanup(func() { zips.Close() })
	}
	takeout, err := openStorageBackTakeout(t.Context(), picked, zips)
	if err != nil || takeout == nil {
		return takeout, err
	}
	return takeout, takeout.check(t.Context(), func(int64) {})
}

// A takeout is one whether the person picks its folder, the folder that it is in or its archives, whose README and index
// lie beside them, and it is the same one each time.
func TestATakeoutIsFoundWhereverItIsPicked(t *testing.T) {
	files := storageBackTestTakeout(t, map[string]string{
		"Files/notes/a.txt": "first", "Files/notes/deep/b.txt": "second", "Files/plans (dev)/c.txt": "third",
		"Sessions/2026-11-20 a session.txt": "said", "Repositories/tool.bundle": "a bundle",
		"Repositories/tool.lfs/objects/" + strings.Repeat("ab", 32): "large",
		"Logins/logins.csv": "name,url\r\n", "Logins/in trash.csv": "name,url\r\n",
		"Mail/sam@example.com/Inbox/2026-11-20 08.15 hello 00112233aa.eml": "Subject: hello\r\n\r\nhello",
	}, nil)
	itself, parent, archives := t.TempDir(), t.TempDir(), t.TempDir()
	writeStorageBackTestFiles(t, itself, files)
	writeStorageBackTestFiles(t, filepath.Join(parent, "ur-takeout-sam-2026-11-20"), files)
	writeStorageBackTestFiles(t, archives, map[string]string{storageBackReadmeName: files[storageBackReadmeName], storageBackIndexName: files[storageBackIndexName]})
	entries := [2][]storageBackTestEntry{}
	for name, content := range files {
		if strings.Contains(name, "/") {
			half := len(entries[0]) % 2
			entries[half] = append(entries[half], storageBackTestEntry{name: name, content: content})
		}
	}
	for half := range entries {
		writeStorageBackTestZip(t, filepath.Join(archives, "ur-takeout-sam-2026-11-20-00"+strconv.Itoa(half+1)+".zip"), entries[half]...)
	}
	ids := map[Id]bool{}
	for label, directory := range map[string]string{"itself": itself, "in a folder": parent, "archives": archives} {
		func() {
			defer nameTestCase(t, label)()
			takeout, err := openStorageBackTestTakeout(t, storageBackTestFolder(t, directory))
			if err != nil || takeout == nil {
				t.Fatalf("no takeout: %v", err)
			}
			ids[takeout.id] = true
			if made := takeout.madeAtMs; made != 1795162500000 {
				t.Errorf("made at %d", made)
			}
			got := []string{}
			for _, part := range takeout.parts() {
				got = append(got, part.Key+" "+string(part.Way)+" "+strconv.FormatBool(part.Erased))
			}
			want := []string{
				"Files/notes files false", "Files/plans (dev) files false", "Logins/in trash.csv logins true", "Logins/logins.csv logins false",
				"Mail/sam@example.com mail false", "Repositories/tool.bundle git false", "Sessions files false",
			}
			if !slices.Equal(got, want) || takeout.unknown != 0 {
				t.Errorf("the parts: %q, %d unknown", got, takeout.unknown)
			}
			if objects := takeout.lfsObjects("Repositories/tool.bundle"); len(objects) != 1 {
				t.Errorf("the large files of a bundle: %v", objects)
			}
		}()
	}
	if len(ids) != 1 {
		t.Errorf("one takeout has %d ids", len(ids))
	}
}

// A folder of the person's own is no takeout, whatever its folders are called.
func TestAFolderOfTheirOwnIsNoTakeout(t *testing.T) {
	directory := t.TempDir()
	writeStorageBackTestFiles(t, directory, map[string]string{"Files/letter.txt": "dear", "Mail/list.txt": "a list"})
	if takeout, err := openStorageBackTestTakeout(t, storageBackTestFolder(t, directory)); err != nil || takeout != nil {
		t.Errorf("a takeout: %+v, %v", takeout, err)
	}
}

// A takeout that one of its archives, or one of its files, isn't picked with is refused, and so is a file of another size
// than its index says.
func TestATakeoutWithAFileMissingIsRefused(t *testing.T) {
	files := storageBackTestTakeout(t, map[string]string{"Files/notes/a.txt": "first", "Files/notes/b.txt": "second"}, nil)
	for label, change := range map[string]func(files map[string]string){
		"missing": func(files map[string]string) { delete(files, "Files/notes/b.txt") },
		"changed": func(files map[string]string) { files["Files/notes/b.txt"] = "sec" },
	} {
		func() {
			defer nameTestCase(t, label)()
			held := map[string]string{}
			for name, content := range files {
				held[name] = content
			}
			change(held)
			directory := t.TempDir()
			writeStorageBackTestFiles(t, directory, held)
			if _, err := openStorageBackTestTakeout(t, storageBackTestFolder(t, directory)); !errors.Is(err, ErrStorageExportInvalid) {
				t.Errorf("opens: %v", err)
			}
		}()
	}
}

// A repo's files come back under the names that they had in Sidecar, where the takeout had to change one, and no name that
// climbs out of the repo is taken from the index.
func TestATakeoutsFilesHaveTheirOwnNames(t *testing.T) {
	files := storageBackTestTakeout(t, map[string]string{
		"Files/a_b/what_.txt": "first", "Files/a_b/plain.txt": "second", "Files/a_b/bad.txt": "third", "Files/a_b/README.txt": "the person's own",
	}, map[string]string{"Files/a_b/what_.txt": "Files/a:b/what?.txt", "Files/a_b/bad.txt": "Files/a:b/../../bad.txt"})
	directory := t.TempDir()
	writeStorageBackTestFiles(t, directory, files)
	takeout, err := openStorageBackTestTakeout(t, storageBackTestFolder(t, directory))
	if err != nil {
		t.Fatal(err)
	}
	parts := takeout.parts()
	if len(parts) != 1 || parts[0].Name != "a:b" || parts[0].Folder != "Files/a_b" {
		t.Fatalf("the parts: %+v", parts)
	}
	tree := &storageBackFolderTree{takeout: takeout, folder: parts[0].Folder}
	read := map[string]string{}
	if err := tree.walk(t.Context(), func(file *storageBackFile) error {
		blob, marks, err := tree.open(t.Context(), file, newEvsTestStore(t))
		if err != nil {
			return err
		}
		defer blob.Close()
		content := &bytes.Buffer{}
		if _, err := content.ReadFrom(NewBlobReader(blob)); err != nil {
			return err
		}
		if !marks.tainted {
			t.Errorf("%s comes in as if it was from here", file.path)
		}
		read[file.path] = content.String()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"what?.txt": "first", "plain.txt": "second", "bad.txt": "third", "README.txt": "the person's own"}
	if len(read) != len(want) {
		t.Errorf("the files: %q", read)
	}
	for name, content := range want {
		if read[name] != content {
			t.Errorf("%s reads %q", name, read[name])
		}
	}
}

// A takeout's messages by their table and by their names, what is no message counted, and a text that the table quoted
// against a spreadsheet given back as it was.
func TestATakeoutsMessagesAndLoginsAreRead(t *testing.T) {
	const inbox = "Mail/sam@example.com/Inbox/2026-11-20 08.15 hello 00112233aa.eml"
	const spam = "Mail/sam@example.com/Spam/2026-11-21 09.00 win 00112233bb.eml"
	files := map[string]string{
		inbox: "Subject: =hello\r\n\r\nhello", spam: "Subject: win\r\n\r\nwin",
		"Mail/sam@example.com/Inbox/2026-11-20 08.15 renamed.eml":           "Subject: x\r\n\r\nx",
		"Mail/sam@example.com/Drafts/2026-11-20 08.15 draft 00112233cc.eml": "Subject: y\r\n\r\ny",
		"Mail/messages.csv": "file,address,folder,time,from,subject,labels,read,starred,bytes\r\n" +
			"sam@example.com/Inbox/2026-11-20 08.15 hello 00112233aa.eml,sam@example.com,Inbox,2026-11-20T08:15:30Z,ann@example.com,'=hello,work,false,true,25\r\n",
		"Logins/logins.csv": "name,url,username,password,note,otpauth,other urls,address,earlier passwords\r\n" +
			"Bank,https://bank.example,sam,secret,,,https://a.example\nhttps://b.example,,old\nolder\r\n,,,,,,,,\r\n",
	}
	files["Logins/logins.csv"] = strings.NewReplacer("https://a.example\nhttps://b.example", "\"https://a.example\nhttps://b.example\"", "old\nolder", "\"old\nolder\"").Replace(files["Logins/logins.csv"])
	directory := t.TempDir()
	writeStorageBackTestFiles(t, directory, files)
	folder := storageBackTestFolder(t, directory)
	sizes := map[string]int64{}
	for name, content := range files {
		sizes[name] = int64(len(content))
	}
	messages, unknown, err := storageBackMessages(t.Context(), folder, "Mail/sam@example.com", sizes)
	if err != nil || len(messages) != 2 || unknown != 2 {
		t.Fatalf("%d messages, %d unknown, %v", len(messages), unknown, err)
	}
	first, second := messages[0], messages[1]
	if first.row.GetSubject() != "=hello" || first.row.GetFrom() != "ann@example.com" || first.seen || !first.starred ||
		first.row.GetTime() != 1795162530000 || !slices.Contains(first.labels, "work") || !bytes.HasSuffix(first.row.GetId(), []byte{0, 0x11, 0x22, 0x33, 0xaa}) {
		t.Errorf("the first message: %+v", first)
	}
	if !second.seen || !slices.Contains(second.labels, MailLabelSpam) || !second.row.GetAuthResults().GetEvidenceUnavailable() ||
		second.row.GetTlsLabel() == protocol.MailTlsLabel_MAIL_TLS_LABEL_UNSPECIFIED {
		t.Errorf("the second message: %+v", second)
	}
	logins, err := storageBackLogins(folder, "Logins/logins.csv")
	if err != nil || len(logins) != 1 {
		t.Fatalf("%d logins, %v", len(logins), err)
	}
	if login := logins[0]; login.GetPassword() != "secret" || len(login.GetUrls()) != 3 || !slices.Equal(login.GetPasswordHistory(), []string{"old", "older"}) {
		t.Errorf("the login: %d addresses, %d earlier passwords", len(login.GetUrls()), len(login.GetPasswordHistory()))
	}
}
