//go:build !js

// A person's own git at FakeGitHost (git_host_reach.go): the machine's client with a home of its own, the host's proxy
// and authority, one token, and the account's name on its commits at the fake's clock. What runs git for a person, a
// harness or a terminal, takes the same environment (Env).

package computetest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Whose client it is (NewClient).
type FakeGitClientArgs struct {
	// Its home, a folder of the test's own. Required.
	Home string
	// The account its commits carry; empty leaves git with no name, which refuses to commit.
	Login string
	// What it signs in with; empty reaches what anyone may.
	Token string
}

// See the file header. Safe for concurrent use where its commands touch different folders.
type FakeGitClient struct {
	host *FakeGitHost
	args FakeGitClientArgs
	env  []string
}

// A client on this machine.
func (self *FakeGitHost) NewClient(args *FakeGitClientArgs) (*FakeGitClient, error) {
	if args == nil || args.Home == "" {
		return nil, fmt.Errorf("%w: a client's home", ErrFakeGitArgs)
	}
	if args.Login != "" {
		if _, err := self.person(args.Login); err != nil {
			return nil, err
		}
	}
	return &FakeGitClient{host: self, args: *args, env: self.ClientEnv(args.Token)}, nil
}

// The environment its commands run in: PATH, its home, the host's reach and the account's name and time.
func (self *FakeGitClient) Env() []string {
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + self.args.Home, "LC_ALL=C"}, self.env...)
	if self.args.Login == "" {
		return env
	}
	return append(env, self.host.committerEnv(self.args.Login, self.host.now())...)
}

// Runs git in dir, under its home unless absolute, and answers all it printed, with an error where it ended other than 0.
func (self *FakeGitClient) Git(ctx context.Context, dir string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, self.host.gitPath, args...)
	command.Dir = self.path(dir)
	command.Env = self.Env()
	out, err := command.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w %s: %w: %s", ErrFakeGitProgram, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func (self *FakeGitClient) path(dir string) string {
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(self.args.Home, dir)
}

// Clones a repository into dir and answers its folder.
func (self *FakeGitClient) Clone(ctx context.Context, fullName string, dir string) (string, error) {
	_, err := self.Git(ctx, "", "clone", "--quiet", self.host.CloneUrl(fullName), self.path(dir))
	return self.path(dir), err
}

// Writes files in the clone at dir, commits all that changed there, and answers the commit.
func (self *FakeGitClient) Commit(ctx context.Context, dir string, message string, files map[string]string) (string, error) {
	for name, body := range files {
		file := filepath.Join(self.path(dir), filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(body), 0o644)); err != nil {
			return "", err
		}
	}
	for _, args := range [][]string{{"add", "--all"}, {"commit", "--quiet", "--message=" + message}} {
		if _, err := self.Git(ctx, dir, args...); err != nil {
			return "", err
		}
	}
	return self.Git(ctx, dir, "rev-parse", "HEAD")
}
