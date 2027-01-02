package urbash

import (
	"bytes"
	"context"
	"io/fs"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// Mail of three addresses, two messages to a page, the newest first.
type fakeMail struct {
	readCount int
}

var fakeMessages = []*Message{
	{Id: "202612/m6", Thread: "t1", Time: time.Date(2026, 12, 21, 8, 30, 0, 0, time.UTC), From: "Ines Alder <ines@alder.example>", Subject: "Re: Lamps for Saturday?", ByteCount: 10},
	{Id: "202612/m5", Thread: "t3", Time: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC), From: "shop@lamp.example", Subject: "", ByteCount: 10},
	{Id: "202612/m4", Thread: "t2", Time: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), From: "bot@lamp.example", Subject: "Lamps for Saturday?", ByteCount: 10},
	{Id: "202612/m3", Thread: "t1", Time: time.Date(2026, 12, 19, 11, 5, 0, 0, time.UTC), From: "sam@plum.example", Subject: "RE: Lamps for Saturday?", ByteCount: 10},
	{Id: "202612/m2", Thread: "t1", Time: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC), From: "Ines Alder <ines@alder.example>", Subject: "Lamps for Saturday?", ByteCount: 10},
	{Id: "202511/m1", Thread: "t4", Time: time.Date(2025, 11, 2, 9, 0, 0, 0, time.UTC), From: "Zoë <zoe@x.example>", Subject: "Fwd: ../../Über/uns", ByteCount: 10},
}

func (self *fakeMail) Addresses(context.Context) ([]string, error) {
	return []string{"sam@plum.example", "help@plum.example", "help@alder.example"}, nil
}

func (self *fakeMail) Messages(_ context.Context, address string, cursor string) ([]*Message, string, error) {
	if address != "sam@plum.example" {
		return nil, "", nil
	}
	first, _ := strconv.Atoi(cursor)
	end := min(first+2, len(fakeMessages))
	if end == len(fakeMessages) {
		return fakeMessages[first:], "", nil
	}
	return fakeMessages[first:end], strconv.Itoa(end), nil
}

func (self *fakeMail) Read(_ context.Context, id string) ([]byte, error) {
	self.readCount += 1
	for _, message := range fakeMessages {
		if message.Id == id {
			return []byte("Id: " + id + "\nFrom: " + message.From + "\nSubject: " + message.Subject + "\n\nBring " + id + ".\n"), nil
		}
	}
	return nil, fs.ErrNotExist
}

// The mailbox is a repository of /evs: a folder for each user and thread, named by the thread's first message, and a file
// for each message, read only when it is opened. Nothing of it can be changed.
func TestMailIsAFolderForEachThread(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		reads  int
	}{
		{script: "ls /evs; ls /evs/mail; ls /evs/mail/sam", stdout: "mail\nnotes\npasswords\nplum\ntwin~91c0\ntwin~91c1\nhelp@alder.example\nhelp@plum.example\nsam\n" +
			"20251102-über-uns\n20261219-lamps-for-saturday\n20261219-lamps-for-saturday-2\n20261220-no-subject\n"},
		{script: "cd /evs/mail/sam/20261219-lamps-for-saturday; ls; grep -l m3 *; head -n 1 *ines*", stdout: "20261219-0900-ines-alder.eml\n20261219-1105-sam.eml\n20261221-0830-ines-alder.eml\n20261219-1105-sam.eml\n" +
			"==> 20261219-0900-ines-alder.eml <==\nId: 202612/m2\n\n==> 20261221-0830-ines-alder.eml <==\nId: 202612/m6\n", reads: 5},
		{script: "ls /evs/mail/sam@plum.example/20261220-no-subject; find /evs/mail/sam -newermt 2026-12-20 -type d | sort", stdout: "20261220-1000-shop.eml\n/evs/mail/sam\n/evs/mail/sam/20261219-lamps-for-saturday\n/evs/mail/sam/20261220-no-subject\n"},
		{script: "ls /evs/mail/none", stderr: "ls: cannot access '/evs/mail/none': No such file or directory\n"},
		{script: "cd /evs/mail/sam; rm -r 20261220-no-subject; echo x > a; mv 20261220-no-subject /tmp/x; mv /evs/notes/todo.md /evs/mail/sam/",
			stderr: "rm: cannot remove '20261220-no-subject': mail is read-only here; the mail command sends, moves and removes it\n" +
				"bash: line 1: a: mail is read-only here; the mail command sends, moves and removes it\n" +
				"mv: cannot move '20261220-no-subject' to '/tmp/x': mail is read-only here; the mail command sends, moves and removes it\n" +
				"mv: cannot move '/evs/notes/todo.md' to '/evs/mail/sam/todo.md': mail is read-only here; the mail command sends, moves and removes it\n"},
	} {
		mail, evs := &fakeMail{}, newFakeEvs()
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		_, err := Run(t.Context(), &Args{Evs: evs, Mail: mail, Zone: time.UTC, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Now: time.Now, Stdout: stdout, Stderr: stderr}, one.script)
		if err != nil || stdout.String() != one.stdout || stderr.String() != one.stderr || mail.readCount != one.reads || len(evs.pushes) != 0 {
			t.Errorf("%s\n got %q\nwant %q\nsaid %q\nwant %q\nread %d, want %d, pushed %q, %v", one.script, stdout, one.stdout, stderr, one.stderr, mail.readCount, one.reads, evs.pushes, err)
		}
	}
}

// A repository that a person called mail stays reachable beside the mailbox.
func TestARepositoryCalledMailKeepsItsPlace(t *testing.T) {
	evs := newFakeEvs()
	evs.repos = append(evs.repos, &Repo{Id: "aa11000000000000", Name: "mail"})
	evs.put("aa11000000000000", "stamps.md", "two\n")
	stdout := &bytes.Buffer{}
	if _, err := Run(t.Context(), &Args{Evs: evs, Mail: &fakeMail{}, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Now: time.Now, Stdout: stdout}, "ls /evs | head -n 2; cat /evs/mail~aa11/stamps.md; ls /evs/mail | wc -l"); err != nil || stdout.String() != "mail\nmail~aa11\ntwo\n3\n" {
		t.Errorf("%q, %v", stdout, err)
	}
}

// Both the thread day and the message time follow the network. The
// first message here is still on the previous day in Honolulu.
func TestMailNamesUseTheNetworksDay(t *testing.T) {
	zone, err := time.LoadLocation("Pacific/Honolulu")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	_, err = Run(t.Context(), &Args{
		Evs: newFakeEvs(), Mail: &fakeMail{}, Zone: zone, Now: time.Now,
		Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Stdout: stdout, Stderr: stderr,
	}, "head -n 1 /evs/mail/sam/20261218-lamps-for-saturday/20261218-2300-ines-alder.eml")
	if err != nil || stdout.String() != "Id: 202612/m2\n" || stderr.Len() != 0 {
		t.Fatalf("mail by the network's date: %q, %q, %v", stdout, stderr, err)
	}
}
