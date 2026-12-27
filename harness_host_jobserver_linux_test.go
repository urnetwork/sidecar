//go:build linux && !android && !ios_extension && !sidecar_http

// A temporary directory stands in for the already-open container root.
// No shell or subprocess participates in this protocol test.
package sidecar

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Every request receives its own descriptor as a running enclave does.
type testHarnessJobRoot string

// Confine the jobserver to the test's synthetic root.
func (self testHarnessJobRoot) RootHandle() (*os.File, error) { return os.Open(string(self)) }

// A direct command and a build-system child borrow from the same two
// tokens. A third direct admission sees no room until the child returns one.
func TestHarnessHostsSharedJobserver(t *testing.T) {
	root := testHarnessJobRoot(t.TempDir())
	tokens := &harnessJobTokens{}
	defer tokens.close()
	pipe, ok, err := tokens.acquire(root, 2)
	if err != nil || !ok {
		t.Fatalf("first token %v, %v", ok, err)
	}
	env := harnessBuildEnvironment(pipe)
	if !slices.Contains(env, "MAKEFLAGS= -j --jobserver-auth=fifo:"+pipe) || !slices.Contains(env, "GOMAXPROCS=1") || !slices.Contains(env, "UR_AGENT=1") {
		t.Fatal(env)
	}
	path := filepath.Join(string(root), pipe)
	child, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(child)
	var token [1]byte
	if n, err := unix.Read(child, token[:]); err != nil || n != 1 {
		t.Fatalf("child token %d, %v", n, err)
	}
	if _, ok, err := tokens.acquire(root, 2); err != nil || ok {
		t.Fatalf("overbooked %v, %v", ok, err)
	}
	if n, err := unix.Write(child, token[:]); err != nil || n != 1 {
		t.Fatalf("child return %d, %v", n, err)
	}
	if same, ok, err := tokens.acquire(root, 2); err != nil || !ok || same != pipe {
		t.Fatalf("second token %s, %v, %v", same, ok, err)
	}
	for range 2 {
		if err := tokens.release(); err != nil {
			t.Fatal(err)
		}
	}
	tokens.close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("jobserver left a FIFO: %v", err)
	}
}

// DUE-18. The memory brake kills a shard with the tokens its make borrowed.
// The host has all its tokens again once its last shell ended.
func TestHarnessHostsJobserverKilledBuild(t *testing.T) {
	root := testHarnessJobRoot(t.TempDir())
	tokens := &harnessJobTokens{}
	defer tokens.close()
	pipe, ok, err := tokens.acquire(root, 4)
	if err != nil || !ok {
		t.Fatalf("first token %v, %v", ok, err)
	}
	child, err := unix.Open(filepath.Join(string(root), pipe), unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(child)
	var borrowed [3]byte
	if n, err := unix.Read(child, borrowed[:]); err != nil || n != len(borrowed) {
		t.Fatalf("the build borrowed %d, %v", n, err)
	}
	if err := tokens.release(); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if _, ok, err := tokens.acquire(root, 4); err != nil || !ok {
			t.Fatalf("token %d of 4 after the kill: %v, %v", i+1, ok, err)
		}
	}
	if _, ok, err := tokens.acquire(root, 4); err != nil || ok {
		t.Fatalf("a fifth token on four cores: %v, %v", ok, err)
	}
	for range 4 {
		if err := tokens.release(); err != nil {
			t.Fatal(err)
		}
	}
}
