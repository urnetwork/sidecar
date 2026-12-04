//go:build (darwin || linux) && !sidecar_http && !sidecar_page && !ios_extension

// The local backend in a real process on this system's disk (FS-127, FI-31; §22.9's SIGKILL row at the backend): while
// the process has the store open no other can open it, and once it is killed mid-write the store opens at once, holding
// every write the process saw answered and each other write whole or not at all.

package sidecar_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The directory the writing process is given. Set only in that process.
const storageKillDirectoryEnv = "SIDECAR_STORAGE_KILL_DIRECTORY"

// Each writer's head, which it replaces for as long as the process lives.
func storageKillHead(writer int) string {
	return fmt.Sprintf("head/%d/ref", writer)
}

const storageKillWriterCount = 4

// The writing process: every writer raises its head by one version a write, with a page of its own for each, and says
// so once both have answered.
func writeUntilKilled(t *testing.T, directory string) {
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	failed := make(chan error)
	for writer := range storageKillWriterCount {
		go func() {
			etag, err := cluster.PutIfNoneMatch(ctx, storageKillHead(writer), []byte("0"), nil)
			for version := 1; err == nil; version += 1 {
				page := fmt.Sprintf("log/%d/ref/%020d", writer, version)
				if _, err = cluster.PutIfNoneMatch(ctx, page, []byte(strings.Repeat(fmt.Sprintln(version), 1000)), nil); err != nil {
					break
				}
				if etag, err = cluster.PutIfMatch(ctx, storageKillHead(writer), etag, []byte(fmt.Sprint(version)), nil); err != nil {
					break
				}
				// one write of one line, so a kill leaves no other line cut
				os.Stdout.WriteString(fmt.Sprintf("answered %d %d\n", writer, version))
			}
			failed <- err
		}()
	}
	t.Fatal(<-failed)
}

func TestStorageBackendSurvivesASigkill(t *testing.T) {
	if directory := os.Getenv(storageKillDirectoryEnv); directory != "" {
		writeUntilKilled(t, directory)
		return
	}
	directory := t.TempDir()
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	for round := range 3 {
		os.RemoveAll(directory + "/" + storageTestDirectory)
		command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestStorageBackendSurvivesASigkill$")
		command.Env = append(os.Environ(), storageKillDirectoryEnv+"="+directory)
		output, err := command.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		// the newest version each writer was answered
		answered := map[int]int{}
		lines := bufio.NewScanner(output)
		lineCount := 0
		isRefused := false
		for lines.Scan() {
			var writer, version int
			if _, err := fmt.Sscanf(lines.Text(), "answered %d %d", &writer, &version); err != nil {
				t.Fatalf("the writing process: %s", lines.Text())
			}
			answered[writer] = version
			lineCount += 1
			if !isRefused {
				// it holds the store while it runs
				if _, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, nil, nil); !errors.Is(err, sidecar.ErrStorageHeld) {
					t.Errorf("a second process: %v", err)
				}
				isRefused = true
			}
			// a different moment of the writers' work each round
			if lineCount == 10+round*7 {
				command.Process.Kill()
			}
		}
		command.Wait()
		if lineCount < 10 {
			t.Fatalf("round %d: the writing process answered %d writes", round, lineCount)
		}

		backend, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, nil, nil)
		if err != nil {
			t.Fatalf("round %d: the store of a killed process: %v", round, err)
		}
		cluster := storageTestCluster(t, backend)
		for writer, version := range answered {
			head, err := readStorageTestObject(t.Context(), cluster, storageKillHead(writer))
			// the head may hold the one write that landed and was not answered
			if err != nil || head != fmt.Sprint(version) && head != fmt.Sprint(version+1) {
				t.Errorf("round %d: writer %d's head holds %q, %v, answered %d", round, writer, head, err, version)
			}
		}
		// every object is whole, and no head is past its closure: a page stands for each version up to it
		for _, key := range storageTestKeys(t, cluster, "") {
			if _, err := readStorageTestObject(t.Context(), cluster, key); err != nil {
				t.Errorf("round %d: %s: %v", round, key, err)
			}
		}
		for writer := range answered {
			head, err := readStorageTestObject(t.Context(), cluster, storageKillHead(writer))
			if err != nil {
				t.Fatal(err)
			}
			var version int
			fmt.Sscan(head, &version)
			for page := 1; page <= version; page += 1 {
				want := strings.Repeat(fmt.Sprintln(page), 1000)
				wantStorageTestObject(t, cluster, fmt.Sprintf("log/%d/ref/%020d", writer, page), want)
			}
		}
		if err := backend.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
