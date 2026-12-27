//go:build linux

// A made-up person: an account on the closed container's own server, and the computers with ur that they have.

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar"
)

// Where the closed container's server stands (server/sidecare2e, TestAloneWorld).
type world struct {
	ApiUrl     string `json:"api_url"`
	CaFile     string `json:"ca_file"`
	ControlUrl string `json:"control_url"`
	TrustFile  string `json:"trust_file"`
}

type person struct {
	world     *world
	site      *http.Client
	address   string
	password  string
	networkId string
}

func newPerson(at *world) (*person, error) {
	pem, err := os.ReadFile(at.CaFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("the server's certificate can't be read")
	}
	return &person{world: at, address: "dana" + randomText(12) + "@signup.example", password: "Da3!" + randomText(26),
		site: &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}}, nil
}

// One call of the site's own.
func (self *person) call(ctx context.Context, path string, credential string, args any, result any) error {
	body, err := json.Marshal(args)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.world.ApiUrl+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if credential != "" {
		request.Header.Set("Authorization", "Bearer "+credential)
	}
	return send(self.site, request, result)
}

// What reaches a person outside their devices: a mailed code, a payment's arrival, a place in the beta.
func (self *person) outside(ctx context.Context, path string, values url.Values) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.world.ControlUrl+path+"?"+values.Encode(), nil)
	if err != nil {
		return "", err
	}
	said := ""
	return said, send(http.DefaultClient, request, &said)
}

func send(client *http.Client, request *http.Request, result any) error {
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	said, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s %s (%v)", request.URL.Path, response.Status, tail(string(said), 400), err)
	}
	if text, ok := result.(*string); ok {
		*text = string(said)
		return nil
	}
	return json.Unmarshal(said, result)
}

// Signs up, gets into the beta, and has the plan that keeps the storage with the server, where a second device finds it.
func (self *person) signUp(ctx context.Context) error {
	name, _, _ := strings.Cut(self.address, "@")
	made := struct {
		Network struct {
			NetworkId string `json:"network_id"`
			ByJwt     string `json:"by_jwt"`
		} `json:"network"`
	}{}
	if err := self.call(ctx, "/auth/network-create", "", map[string]any{"user_name": "Dana", "network_name": name, "user_auth": self.address,
		"password": self.password, "terms": true, "verify_use_numeric": true}, &made); err != nil {
		return err
	}
	if self.networkId = made.Network.NetworkId; self.networkId == "" {
		return errors.New("the sign-up made no network")
	}
	code := ""
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.world.ControlUrl+"/code?"+url.Values{"address": {self.address}}.Encode(), nil)
	if err != nil {
		return err
	}
	if err := send(http.DefaultClient, request, &code); err != nil {
		return err
	}
	if err := self.call(ctx, "/auth/verify", "", map[string]any{"user_auth": self.address, "verify_code": code}, &made); err != nil {
		return err
	}
	if err := self.call(ctx, "/auth/login-with-password", "", map[string]any{"user_auth": self.address, "password": self.password, "verify_otp_numeric": true}, &made); err != nil {
		return err
	}
	asked := struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}{}
	if err := self.call(ctx, "/early-access/request", made.Network.ByJwt, map[string]any{"program": "sidecar"}, &asked); err != nil {
		return err
	}
	if asked.Error != nil {
		return fmt.Errorf("the beta says %s", asked.Error.Code)
	}
	if _, err := self.outside(ctx, "/beta/admit", url.Values{"network_id": {self.networkId}}); err != nil {
		return err
	}
	_, err = self.outside(ctx, "/pay", url.Values{"network_id": {self.networkId}, "plan": {"compute"}})
	return err
}

// One of the person's computers, with a ur of its own and a home that began empty.
type computer struct {
	name        string
	home        string
	environment []string
	ur          string
	socketPath  string
	daemon      *exec.Cmd
	ended       chan struct{}
	unlock      string
}

// A copy of the ur at program is what this computer runs, so that it can be another one later at the same place. The computer with
// the harness has the places that a login gives a person and nothing set beside them, since Codex starts ur's MCP server without
// most of its own environment. The other one stands beside it under the same Linux user, so it has places of its own.
func newComputer(name string, directory string, program string, trust string, unlock string, beside bool) (*computer, error) {
	home := filepath.Join(directory, name)
	for _, folder := range []string{home, filepath.Join(home, "bin"), filepath.Join(home, "tmp")} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			return nil, err
		}
	}
	instance, err := sidecar.SidecarInstanceName("")
	if err != nil {
		return nil, err
	}
	runtime := fmt.Sprintf("/run/user/%d", os.Getuid())
	if beside {
		runtime = home
	}
	made := &computer{name: name, home: home, ur: filepath.Join(home, "bin", "ur"), unlock: unlock, socketPath: filepath.Join(runtime, "ur", instance+".sock"),
		environment: []string{"HOME=" + home, "TMPDIR=" + filepath.Join(home, "tmp"), "PATH=" + filepath.Join(home, "bin") + ":/usr/bin:/bin", "LANG=C.UTF-8", "TERM=xterm-256color",
			"XDG_RUNTIME_DIR=" + runtime, "URNETWORK_CONNECT_EXTRA_ROOT_CA_FILE=" + trust, "SSL_CERT_FILE=" + trust}}
	return made, made.install(program)
}

func (self *computer) install(program string) error {
	content, err := os.ReadFile(program)
	if err != nil {
		return err
	}
	if err := os.WriteFile(self.ur+".new", content, 0o700); err != nil {
		return err
	}
	return os.Rename(self.ur+".new", self.ur)
}

func (self *computer) start(ctx context.Context) error {
	log, err := os.OpenFile(filepath.Join(self.home, "daemon.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	self.daemon = exec.Command(self.ur, "daemon")
	self.daemon.Dir, self.daemon.Env, self.daemon.Stdout, self.daemon.Stderr = self.home, self.environment, log, log
	if err := self.daemon.Start(); err != nil {
		return err
	}
	self.ended = make(chan struct{})
	go func(daemon *exec.Cmd, ended chan struct{}) { daemon.Wait(); close(ended) }(self.daemon, self.ended)
	return self.awaitStatus(ctx, "a daemon that answers", func(*urStatus) bool { return true })
}

func (self *computer) stop() {
	if self.daemon == nil {
		return
	}
	self.daemon.Process.Signal(syscall.SIGTERM)
	select {
	case <-self.ended:
	case <-time.After(20 * time.Second):
		self.daemon.Process.Kill()
		<-self.ended
	}
	self.daemon = nil
}

// The processes that run with this computer's home, whoever started them.
func (self *computer) processes() []int {
	found := []int{}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		environment, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if err == nil && slices.Contains(strings.Split(string(environment), "\x00"), "HOME="+self.home) {
			found = append(found, pid)
		}
	}
	return found
}

// Ends the daemon, and what a harness left running behind its window.
func (self *computer) close() {
	self.stop()
	for _, pid := range self.processes() {
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

// One ur command, answered at its terminal.
func (self *computer) run(ctx context.Context, answers []typed, args ...string) (string, error) {
	return answer(ctx, self.home, self.environment, answers, self.ur, args...)
}

type urStatus struct {
	Networks []struct {
		NetworkId string `json:"network_id"`
		State     string `json:"state"`
		Reason    string `json:"reason"`
		ConfigPin uint64 `json:"config_pin"`
		SidecarId string `json:"sidecar_id"`
	} `json:"networks"`
}

func (self *computer) status(ctx context.Context) (*urStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client, err := sidecar.DialDaemon(ctx, self.socketPath, &sidecar.DaemonHello{
		UrLocal: 1, Version: sidecar.Version, Mode: sidecar.DaemonModeControl, Pid: int64(os.Getpid()), Cwd: self.home,
	})
	if err != nil {
		return nil, err
	}
	defer client.Close()
	status := &urStatus{}
	return status, client.Call(ctx, "status", struct{}{}, false, status)
}

func (self *computer) awaitStatus(ctx context.Context, what string, is func(status *urStatus) bool) error {
	for end := time.Now().Add(waitTimeout); ; time.Sleep(200 * time.Millisecond) {
		status, err := self.status(ctx)
		if err == nil && is(status) {
			return nil
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			log, _ := os.ReadFile(filepath.Join(self.home, "daemon.log"))
			return fmt.Errorf("the %s waited for %s, still at %+v (%v): %s", self.name, what, status, err, tail(string(log), 1500))
		}
	}
}

func (self *computer) awaitOnline(ctx context.Context) error {
	return self.awaitStatus(ctx, "its network", func(status *urStatus) bool {
		return len(status.Networks) == 1 && status.Networks[0].State == "online" && 0 < status.Networks[0].ConfigPin
	})
}

var urKey = regexp.MustCompile(`(?m)Use it with ur connect --token on the device:\n(\S+)$`)

// Starts ur on this computer and connects it.
func (self *computer) join(ctx context.Context, owner *person) error {
	if err := self.start(ctx); err != nil {
		return err
	}
	return self.connect(ctx, owner)
}

// Connects this computer with a key that the person makes at its terminal.
func (self *computer) connect(ctx context.Context, owner *person) error {
	shown, err := self.run(ctx, []typed{{question: "or a seed phrase: ", answer: owner.address}, {question: "Password: ", answer: owner.password}, {question: "[y/N] ", answer: "y"}},
		"admin", "auth-keys", "create", "--expires=5m", "--network="+owner.networkId)
	if err != nil {
		return err
	}
	key := urKey.FindStringSubmatch(shown)
	if key == nil {
		return fmt.Errorf("ur makes no key: %s", tail(shown, 800))
	}
	path := filepath.Join(self.home, "key")
	if err := os.WriteFile(path, []byte(key[1]), 0o600); err != nil {
		return err
	}
	defer os.Remove(path)
	_, err = self.run(ctx, nil, "connect", "--token-file="+path)
	return err
}

// Lets another of the person's computers in, once both show the same number.
func (self *computer) letIn(ctx context.Context, other *computer) error {
	number, id := "", ""
	for end := time.Now().Add(waitTimeout); number == ""; time.Sleep(time.Second) {
		shown, err := other.run(ctx, nil, "status")
		if _, rest, found := strings.Cut(shown, "Its safety number:\n"); found {
			number = digits(rest)
		}
		if number == "" && (ctx.Err() != nil || !time.Now().Before(end)) {
			return fmt.Errorf("the %s doesn't say that it waits (%v): %s", other.name, err, tail(shown, 800))
		}
	}
	status, err := other.status(ctx)
	if err != nil {
		return err
	}
	if len(status.Networks) == 1 {
		id = status.Networks[0].SidecarId
	}
	shown, err := self.run(ctx, []typed{{question: "[y/N] ", answer: "y"}, {question: "Password: ", answer: self.unlock}}, "approve", "device", id)
	if err != nil {
		return err
	}
	_, rest, _ := strings.Cut(shown, "Approve only if every digit matches:\n")
	if digits(rest) != number || len(number) != 60 {
		return errors.New("the two computers show different numbers")
	}
	return other.awaitOnline(ctx)
}

// The sixty digits of a safety number at the start of text.
func digits(text string) string {
	found := ""
	for _, letter := range text {
		if '0' <= letter && letter <= '9' {
			found += string(letter)
		}
		if len(found) == 60 {
			break
		}
	}
	return found
}
