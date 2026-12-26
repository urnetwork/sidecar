// ur git-host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): a person's git hosts outside URnetwork, the SSH keys their
// agents' git uses there, the repositories an agent may read, and the name on their commits, over the daemon's
// git_hosts methods (the root's git_host_daemon_methods.go, registered by cmd_git_host_methods.go).
//
//	ur git-host                          everything set up, and what is missing
//	ur git-host name <name> <email>      the name on the agents' commits
//	ur git-host key add                  makes a key for all the person's devices, or takes one of theirs from a file,
//	                                     and prints its public line with where to add it
//	ur git-host key rm <key>             takes a key from all of them
//	ur git-host add <host>               shows the key a host shows now, and pins it once the person compared it
//	ur git-host rm <host>                forgets a host
//	ur git-host allow <address>          lets agents read a repository without asking
//	ur git-host disallow <repository>    takes it off that list
//
// Every change is asked on /dev/tty, never stdin, which an agent could fill, and the daemon refuses all but the first to
// a caller below an agent's program. A private key is read from its file and its passphrase from the terminal; neither is
// ever an argument, printed or kept by ur. What the daemon answers reaches the terminal through HarnessSanitizeLine, since
// a name may come from another device. The sentences are the apps' own (localizations' git_ keys).

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The person answered other than yes.
var errUrGitHostNotChanged = errors.New("not changed")

func init() {
	registerUrCommand(&urCommand{
		name: "git-host",
		usage: "  ur git-host [--network=<net>]\n" +
			"  ur git-host name <name> <email> [--network=<net>]\n" +
			"  ur git-host key add [--name=<name>] [--from=<file>] [--replaces=<key>] [--network=<net>]\n" +
			"  ur git-host key rm <key> [--network=<net>]\n" +
			"  ur git-host add <host> [--own-connection] [--network=<net>]\n" +
			"  ur git-host rm <host> [--network=<net>]\n" +
			"  ur git-host allow <address> [--key=<key>] [--cloud | --no-cloud] [--network=<net>]\n" +
			"  ur git-host disallow <repository> [--network=<net>]",
		summary: "git hosts outside URnetwork: SSH keys, hosts, and the repositories your agents may read",
		run:     runUrGitHost,
	})
}

// A refusal of the daemon's in its own sentence, with what the person runs next where there is such a thing.
type urGitHostRefusalError struct {
	refusal *sidecar.GitHostRefusal
}

func (self *urGitHostRefusalError) Error() string {
	text := sidecar.HarnessSanitizeLine(self.refusal.Message)
	switch self.refusal.Code {
	case sidecar.GitHostCodeHostUnknown:
		text += " ur git-host add <host> shows it."
	case sidecar.GitHostCodeNoKey:
		text += " ur git-host key add makes one."
	case sidecar.GitHostCodeWhichKey:
		text += " Name it with --key=<key>. ur git-host lists them."
	case sidecar.GitHostCodeOwnConnection:
		text += " ur git-host add <host> --own-connection does."
	case sidecar.GitHostCodeHostChanged:
		text += " ur git-host rm <host> removes it."
	case sidecar.GitHostCodeNotEnrolled:
		text += " ur login sets it up."
	}
	return text
}

// One git_hosts call. A refusal is an error of its own sentence.
func callUrGitHosts(ctx context.Context, cli *urCli, method string, params any, confirmed bool) (*sidecar.DaemonGitHostsReply, error) {
	reply := &sidecar.DaemonGitHostsReply{}
	if err := cli.callDaemon(ctx, method, params, confirmed, reply); err != nil {
		return nil, err
	}
	if reply.Refusal != nil {
		return nil, &urGitHostRefusalError{refusal: reply.Refusal}
	}
	return reply, nil
}

// Asks question on the terminal. errUrGitHostNotChanged for any answer but yes.
func confirmUrGitHost(cli *urCli, question string) error {
	confirmed, err := confirmOnTty(cli, question)
	if err == nil && !confirmed {
		err = errUrGitHostNotChanged
	}
	return err
}

func runUrGitHost(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	key, add, remove := urOptionBool(options, "key"), urOptionBool(options, "add"), urOptionBool(options, "rm")
	switch {
	case urOptionBool(options, "name"):
		return runUrGitHostName(ctx, cli, &sidecar.DaemonGitHostsNameParams{Network: network, Name: urOptionString(options, "<name>"), Email: urOptionString(options, "<email>")})
	case key && add:
		return runUrGitHostKeyAdd(ctx, cli, network, options)
	case key && remove:
		return runUrGitHostKeyRemove(ctx, cli, network, urOptionString(options, "<key>"))
	case add:
		return runUrGitHostAdd(ctx, cli, network, urOptionString(options, "<host>"), urOptionBool(options, "--own-connection"))
	case remove:
		return runUrGitHostRemove(ctx, cli, network, urOptionString(options, "<host>"))
	case urOptionBool(options, "allow"):
		return runUrGitHostAllow(ctx, cli, network, urOptionString(options, "<address>"), urOptionString(options, "--key"),
			urOptionBool(options, "--cloud"), urOptionBool(options, "--no-cloud"))
	case urOptionBool(options, "disallow"):
		return runUrGitHostDisallow(ctx, cli, network, urOptionString(options, "<repository>"))
	}
	view, err := showUrGitHosts(ctx, cli, network)
	if err != nil {
		return err
	}
	printUrGitHosts(cli.stdout, view)
	return nil
}

func showUrGitHosts(ctx context.Context, cli *urCli, network string) (*sidecar.GitHostSetupView, error) {
	reply, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsShow, &sidecar.DaemonGitHostsParams{Network: network}, false)
	if err != nil {
		return nil, err
	}
	if reply.View == nil {
		return nil, errors.New("the daemon answered no git hosts")
	}
	return reply.View, nil
}

func printUrGitHosts(out io.Writer, view *sidecar.GitHostSetupView) {
	line := sidecar.HarnessSanitizeLine
	if view.Off != nil {
		fmt.Fprintf(out, "%s\n\n", line(view.Off.Message))
	}
	if view.Person != nil {
		fmt.Fprintf(out, "Name on your agents' commits: %s <%s>\n", line(view.Person.Name), line(view.Person.Email))
	} else {
		fmt.Fprintln(out, "Name on your agents' commits: not set. ur git-host name <name> <email> sets it")
	}
	fmt.Fprintln(out, "\nSSH keys. One key works on all your devices, and agents never see it.")
	for _, key := range view.Keys {
		printUrGitHostKey(out, key)
	}
	if len(view.Keys) == 0 {
		fmt.Fprintln(out, "  none. ur git-host key add makes one")
	}
	fmt.Fprintln(out, "\nHosts. After you compare a host's key once, a host that shows another key is refused.")
	for _, host := range view.Hosts {
		state := "comes with URnetwork"
		if !host.Known {
			state = "confirmed " + urGitHostTime(host.ConfirmedMs)
		}
		fmt.Fprintf(out, "  %s  %s\n", line(host.Host), state)
		if !host.Known {
			for _, pin := range host.Pins {
				fmt.Fprintf(out, "    %s %s\n", line(pin.Type), line(pin.Fingerprint))
			}
		}
		if host.OwnConnection {
			fmt.Fprintln(out, "    reached by this device's own connection")
		}
	}
	fmt.Fprintln(out, "\nRepositories. Your agents can read these without asking. Each push still asks you.")
	for _, repository := range view.Repositories {
		fmt.Fprintf(out, "  %s  %s  key %s\n", line(repository.Repository), line(repository.Address), urGitHostKeyLabel(view, repository.KeyId))
		if repository.CloudComputers {
			fmt.Fprintln(out, "    agents on your cloud computers can use it too")
		}
	}
	if len(view.Repositories) == 0 {
		fmt.Fprintln(out, "  none. An agent asks you before it uses one")
	}
	if 0 < view.UnreadCount {
		fmt.Fprintf(out, "\n%d entries can't be read by this version. Update ur.\n", view.UnreadCount)
		for _, keyId := range view.UnreadKeyIds {
			fmt.Fprintf(out, "  the key %s is one of them. ur git-host key rm %s removes it\n", keyId, keyId)
		}
	}
}

func printUrGitHostKey(out io.Writer, key *sidecar.GitHostKeyView) {
	line := sidecar.HarnessSanitizeLine
	fmt.Fprintf(out, "  %s  %s\n    %s\n", key.KeyId, line(key.Name), line(key.Public))
	fmt.Fprintf(out, "    %s, added %s\n", line(key.Fingerprint), urGitHostTime(key.SavedMs))
	if key.Brought {
		fmt.Fprintln(out, "    You brought this key, so it may be in use elsewhere too.")
	}
	if !key.Here {
		fmt.Fprintln(out, "    This device has no copy yet. Another of your devices gives it one once it's connected.")
	}
	for _, device := range key.FormerDevices {
		name := "A device that isn't yours any more"
		if device.Name != "" {
			name = line(device.Name)
		}
		fmt.Fprintf(out, "    %s had this key. ur git-host key add --replaces=%s makes a new one. Then remove the old one at each host.\n", name, key.KeyId)
	}
	if 0 < len(key.Repositories) {
		fmt.Fprintf(out, "    opens %s\n", line(strings.Join(key.Repositories, ", ")))
	}
}

func urGitHostTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.DateOnly)
}

// A key's name for a list, its id where it has none or isn't there.
func urGitHostKeyLabel(view *sidecar.GitHostSetupView, keyId sidecar.Id) string {
	for _, key := range view.Keys {
		if key.KeyId == keyId && key.Name != "" {
			return sidecar.HarnessSanitizeLine(key.Name)
		}
	}
	return keyId.String()
}

// The key a person named by its id, or by its name where one key alone has it. An unread one goes by its id.
func urGitHostKeyOf(view *sidecar.GitHostSetupView, text string) (sidecar.Id, *sidecar.GitHostKeyView, error) {
	if id, err := sidecar.ParseId(text); err == nil {
		for _, key := range view.Keys {
			if key.KeyId == id {
				return id, key, nil
			}
		}
		if slices.Contains(view.UnreadKeyIds, id) {
			return id, nil, nil
		}
		return sidecar.Id{}, nil, fmt.Errorf("you have no SSH key %s. ur git-host lists them", id)
	}
	found := []*sidecar.GitHostKeyView{}
	for _, key := range view.Keys {
		if key.Name == text {
			found = append(found, key)
		}
	}
	switch len(found) {
	case 0:
		return sidecar.Id{}, nil, fmt.Errorf("you have no SSH key named %q. ur git-host lists them", text)
	case 1:
		return found[0].KeyId, found[0], nil
	}
	return sidecar.Id{}, nil, fmt.Errorf("%d of your SSH keys are named %q. Name one by its id: ur git-host lists them", len(found), text)
}

func runUrGitHostName(ctx context.Context, cli *urCli, params *sidecar.DaemonGitHostsNameParams) error {
	name, email := sidecar.HarnessSanitizeLine(params.Name), sidecar.HarnessSanitizeLine(params.Email)
	if err := confirmUrGitHost(cli, fmt.Sprintf("Put %s <%s> on your agents' commits? Everyone who can read a repository sees it.", name, email)); err != nil {
		return err
	}
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsNameSet, params, true); err != nil {
		return err
	}
	cli.printf("Name on your agents' commits: %s <%s>\n", name, email)
	return nil
}

func runUrGitHostKeyAdd(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	params := &sidecar.DaemonGitHostsKeySaveParams{Network: network, Name: urOptionString(options, "--name")}
	defer func() {
		clear(params.Private)
		clear(params.Passphrase)
	}()
	replaced := (*sidecar.GitHostKeyView)(nil)
	if text := urOptionString(options, "--replaces"); text != "" {
		view, err := showUrGitHosts(ctx, cli, network)
		if err != nil {
			return err
		}
		keyId, key, err := urGitHostKeyOf(view, text)
		if err != nil {
			return err
		}
		params.Replaces, replaced = &keyId, key
	}
	question := "Make a new SSH key for all your devices?"
	if path := urOptionString(options, "--from"); path != "" {
		private, err := readUrGitHostKeyFile(path)
		if err != nil {
			return err
		}
		params.Private = private
		question = fmt.Sprintf("Take the SSH key in %s for all your devices?", sidecar.HarnessSanitizeLine(path))
	}
	if replaced != nil {
		question += fmt.Sprintf(" It opens what %s opens now.", sidecar.HarnessSanitizeLine(urGitHostKeyName(replaced)))
	}
	if err := confirmUrGitHost(cli, question); err != nil {
		return err
	}
	reply, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsKeySave, params, true)
	refusal := (*urGitHostRefusalError)(nil)
	if errors.As(err, &refusal) && refusal.refusal.Code == sidecar.GitHostCodeKeyPassphrase {
		if params.Passphrase, err = readPassFromTty(cli, "The key's passphrase, which isn't kept: "); err != nil {
			return err
		}
		reply, err = callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsKeySave, params, true)
	}
	if err != nil {
		return err
	}
	if reply.Key == nil {
		return errors.New("the daemon answered no key. ur git-host shows what stands")
	}
	cli.printf("Your key %s. This is its public half, which is no secret:\n\n%s\n\nAdd it at your git host, on the SSH keys page of your account:\n", reply.Key.KeyId, sidecar.HarnessSanitizeLine(reply.Key.Public))
	if reply.View != nil {
		for _, host := range reply.View.Hosts {
			if host.KeysPage != "" {
				cli.printf("  %s  %s\n", sidecar.HarnessSanitizeLine(host.Host), sidecar.HarnessSanitizeLine(host.KeysPage))
			}
		}
	}
	if params.Replaces != nil {
		cli.printf("Then remove the old key there. It works until you do.\n")
	}
	return nil
}

func urGitHostKeyName(key *sidecar.GitHostKeyView) string {
	if key.Name != "" {
		return key.Name
	}
	return key.KeyId.String()
}

// A private key's file, whole. One larger than any key is refused before it is read.
func readUrGitHostKeyFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	byteCount := int64(sidecar.DefaultGitHostSettings().KeyByteCount)
	private, err := io.ReadAll(io.LimitReader(file, byteCount+1))
	if err != nil {
		clear(private)
		return nil, err
	}
	if byteCount < int64(len(private)) {
		clear(private)
		return nil, fmt.Errorf("%s is no SSH key: it's larger than %d bytes", path, byteCount)
	}
	return private, nil
}

func runUrGitHostKeyRemove(ctx context.Context, cli *urCli, network string, text string) error {
	view, err := showUrGitHosts(ctx, cli, network)
	if err != nil {
		return err
	}
	keyId, key, err := urGitHostKeyOf(view, text)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Remove the SSH key %s from all your devices?", keyId)
	if key != nil {
		question = fmt.Sprintf("Remove the SSH key %s from all your devices?", sidecar.HarnessSanitizeLine(urGitHostKeyName(key)))
		if 0 < len(key.Repositories) {
			question += fmt.Sprintf(" It opens %s, which an agent then asks you about again.", sidecar.HarnessSanitizeLine(strings.Join(key.Repositories, ", ")))
		}
	}
	if err := confirmUrGitHost(cli, question); err != nil {
		return err
	}
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsKeyRemove, &sidecar.DaemonGitHostsKeyRemoveParams{Network: network, KeyId: keyId}, true); err != nil {
		return err
	}
	cli.printf("Key removed. Remove its public half at each host too.\n")
	return nil
}

// Shows the key a host shows, and pins that one and no other once the person compared it.
func runUrGitHostAdd(ctx context.Context, cli *urCli, network string, host string, ownConnection bool) error {
	params := &sidecar.DaemonGitHostsHostParams{Network: network, Host: host, OwnConnection: ownConnection}
	if ownConnection {
		if err := confirmUrGitHost(cli, fmt.Sprintf("Connect to %s directly? The host may then see this device's own internet address.", sidecar.HarnessSanitizeLine(host))); err != nil {
			return err
		}
	}
	reply, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsHostCheck, params, ownConnection)
	if err != nil {
		return err
	}
	check := reply.Check
	if check == nil {
		return errors.New("the daemon didn't answer what the host shows")
	}
	name := sidecar.HarnessSanitizeLine(check.Host)
	switch {
	case check.State == sidecar.GitHostCheckKnown:
		cli.printf("%s comes with URnetwork, so there is nothing to confirm.\n", name)
		return nil
	case check.State == sidecar.GitHostCheckChanged:
		return &urGitHostRefusalError{refusal: &sidecar.GitHostRefusal{Code: sidecar.GitHostCodeHostChanged,
			Message: "This host shows another key than the one you confirmed. Ask who runs it before you remove the old one."}}
	case check.Shown == nil || check.State != sidecar.GitHostCheckNew && check.State != sidecar.GitHostCheckConfirmed:
		return errors.New("the daemon didn't answer what the host shows")
	case check.State == sidecar.GitHostCheckConfirmed && !ownConnection:
		cli.printf("%s shows the key you confirmed.\n", name)
		return nil
	case check.State == sidecar.GitHostCheckNew:
		question := fmt.Sprintf("%s shows this key for the first time:\n  %s %s\nCompare it with the one on the host's own page, or ask who runs the host.\nDoes it match?",
			name, sidecar.HarnessSanitizeLine(check.Shown.Type), sidecar.HarnessSanitizeLine(check.Shown.Fingerprint))
		if err := confirmUrGitHost(cli, question); err != nil {
			return err
		}
	}
	params.Pin = check.Shown
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsHostConfirm, params, true); err != nil {
		return err
	}
	cli.printf("Added %s\n", name)
	return nil
}

func runUrGitHostRemove(ctx context.Context, cli *urCli, network string, host string) error {
	name := sidecar.HarnessSanitizeLine(host)
	if err := confirmUrGitHost(cli, fmt.Sprintf("Remove the host %s? You compare its key again when you add it back.", name)); err != nil {
		return err
	}
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsHostRemove, &sidecar.DaemonGitHostsHostParams{Network: network, Host: host}, true); err != nil {
		return err
	}
	cli.printf("Removed %s\n", name)
	return nil
}

// cloud lets the person's agents on their cloud computers use it too, and noCloud takes that back. With neither it stays as
// it is.
func runUrGitHostAllow(ctx context.Context, cli *urCli, network string, address string, keyText string, cloud bool, noCloud bool) error {
	params := &sidecar.DaemonGitHostsRepositoryParams{Network: network, Address: address}
	agents := "your agents"
	switch {
	case cloud:
		params.CloudComputers, agents = &cloud, "your agents, also those on your cloud computers,"
	case noCloud:
		params.CloudComputers, agents = &cloud, "your agents on this and your other devices, but none on your cloud computers,"
	}
	if keyText != "" {
		view, err := showUrGitHosts(ctx, cli, network)
		if err != nil {
			return err
		}
		keyId, _, err := urGitHostKeyOf(view, keyText)
		if err != nil {
			return err
		}
		params.KeyId = &keyId
	}
	name := sidecar.HarnessSanitizeLine(address)
	if err := confirmUrGitHost(cli, fmt.Sprintf("Let %s read %s without asking? Each push still asks you.", agents, name)); err != nil {
		return err
	}
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsRepositoryAllow, params, true); err != nil {
		return err
	}
	cli.printf("Added %s\n", name)
	return nil
}

func runUrGitHostDisallow(ctx context.Context, cli *urCli, network string, repository string) error {
	name := sidecar.HarnessSanitizeLine(repository)
	if err := confirmUrGitHost(cli, fmt.Sprintf("Take %s off the list? It stays at its host. An agent asks you again before it uses it.", name)); err != nil {
		return err
	}
	if _, err := callUrGitHosts(ctx, cli, sidecar.DaemonMethodGitHostsRepositoryRemove, &sidecar.DaemonGitHostsRepositoryParams{Network: network, Repository: repository}, true); err != nil {
		return err
	}
	cli.printf("Removed %s. A copy in an open session stays there until you close or delete the session.\n", name)
	return nil
}
