# ur's command line: what DESIGN.md adds

DESIGN.md cites `cli/UI.md` for ur's flags, and no checkout holds that file (question plan-CORE-cli-ui-missing,
QD-024). The owner's copy is to come in at `design/UI.md`, and its spellings win over anything here, each a one-line
rename behind `registerUrCommand`. Until it does, this file records the commands DESIGN.md says it adds to `cli/UI.md`,
in the spellings `ur` implements, one section a command, so `ur <command> -h` and this page agree.

## ur

Run `ur` on a foreground terminal to open the console on the signed-in daemon.
`ur harness` opens it too. Use `--agent <name>` or `--model <name>` with
`ur harness` to choose one. Use `ur --plain` for a line at a time, or
`ur --help` for commands. Bare `ur` with piped input speaks MCP.

The session starts with **Get more from your AI**. Type `/guide` to see it
again. Set `console.guide` to `short` in your Harness settings for a one-line
welcome. The prompt sits above a hint and the pills. A newer verified release
can put `ur 2026.12.5-1 is out · ur update` in the hint once a day.
The hint reads the last check on this device.

| Key | Action |
| --- | --- |
| Esc | Return to the prompt with the draft intact. Leave a request unanswered. |
| Ctrl-C | Clear the draft. |
| Up, Down | Move through prompt history, the prompt and the pills, or between choices on an open screen. |
| Left, Right | Move the cursor or move between pills. |
| Enter | Send the prompt, steer a running agent, open a pill or choose the selected row. |
| Ctrl-R | Search your own recorded prompts. Enter copies the selected result to the draft. |
| Ctrl-D | Leave the run open. The daemon keeps the draft in memory for the next `ur`. |
| PgUp, PgDn | Scroll the session. |
| Tab | Complete a unique slash command, @name or local path. |
| Alt-Enter | Insert a new line. |
| Ctrl-G | Edit the draft full screen. Esc returns to the session. |

**Session** shows runs and switches between open agents. **Model** lists
models. Choose one to see the switching cost, then choose it again to
confirm. **Harness** shows the active run and the enclave command.
**Agents** shows the member's agents. **Balance** shows held and available
credit. **Needs you** brings back a pending question, disclosure or approval.
Requests restricted to another device say where to answer them. While work
is running, choose **Stop** and press Enter on the turn to stop it.
No keyboard shortcut stops a run.

## ur socket (§9.9)

Sockets live in the daemon, which stays up while it holds any (§5.8). Each command returns once the daemon holds what
it asked for.

```text
ur socket                               every socket the daemon holds, listens and dial forwards
ur socket listen <addr> <target> [--expires=<d>]
                                        listen on <addr>, forwarding each stream to <target>
ur socket dial <addr> [--listen=<local>]
ur socket ls [<net>]                    the network's names, unsealed on this device
ur socket listeners <addr>              who listens on <addr> in its network now, each entry verified
ur socket drain <addr>                  drain the daemon's sockets on <addr>
```

- `<addr>` is `[<net>:]<name>` (§9.4). With no `<net>` it is the call's network: `.ur`'s, else the only one hosted.
- `listen`'s `<target>` is `[<ip>:]<port>`, 127.0.0.1 unless an address is given. While the target refuses, the listen
  keeps its lease and takes no tickets (`serving=false`), and the daemon dials the target again until it answers.
- An outward name, `tls/` or `smtp/`, passes §5.4's gate first. While a person's decision is awaited, `listen` prints
  `ur approve <id>` for another approval-capable device and exits 1; the listen runs once it is run again after the
  approval.
- `--expires` is how long an outward name's grant lasts, a duration such as `36h` or whole days as `7d`, held to the
  requests rule's `maxExpiry`, which refuses a longer one, as `ur bridge public-tls --expires` is; omitted, the rule's
  `expiresDefault`, 1 h unless the document says otherwise (owner decision 687). Run the listen again after the
  approval with the same `--expires`, since another lifetime is another request. A name whose listen asks no grant,
  and a standing grant's, ask nothing of it: the first refuses it, the second passes whatever it asks.
- Once an outward name listens, its line ends `until <time>`, its grant's end in RFC 3339, after which the service
  ends the listen; `ur socket` shows it again. A listen a standing grant passed has no end of its own, and `listen`
  says so.
- `dial --listen=[<ip>:]<port>` is a local forward on every interface (0.0.0.0 and ::) unless `<ip>` is given, carrying
  raw bytes with no TLS-only rule (D-TRUST-8; owner decisions 84, 130). `ur status` lists it, LAN-exposed when it is.
- `dial` with no `--listen` relays stdin and stdout to one stream, for `ssh -o ProxyCommand='ur socket dial %h'`.
  Nothing of ur's own reaches stdout; a refusal goes to stderr. stdin's end closes the stream's half, and the far
  side's end ends the relay.
- `ls` pages `GET /socket/list` and opens each seal with the network's K_sock on this device. A seal that does not
  open is counted and never shown.
- `listeners` pages `POST /socket/listeners` (D-SOCK-21, D-SOCK-22): every client of the network listening on the
  name now, one line each with its sidecar, its client, an `evs/store` holder's mark (`network` or `island`) and store
  Genesis hash, its protocol and whether it serves. A blinded name goes as its token path, never in the clear. An entry
  is shown only once its claim verifies under its listener's binding, which api's identity lookup holds; the rest are
  counted and never shown. A `ur/` name or another network's `<net>` is refused. A listing is a hint: admission still
  compares safety numbers, and the store's Signed Genesis to the hash shown.
- `drain` drains each listen as §9.9's `Drain` does, ending at zero streams in flight or after 30 s, and stops a dial
  forward taking new local connections.

## ur share (§9.9, D-SOCK-16)

A link that `ur share get` redeems at most `--count` times before it expires, served while the sharing device's daemon
runs, which stays up while a share lives (§5.8). `ur status` says so.

```text
ur share                                every live share, its uses left and its expiry; never a link
ur share add <path> [--count=<n>] [--expires=<d>] [--network=<name>]
ur share get <link> <out>
ur share get - <out>                    the same, the link read from stdin
ur share rm <token> [--network=<name>]
```

- `add` hashes the file, prints the link `<net>:share/<token>#<k>`, once, and then its uses and expiry. The fragment
  `k` carries the secret: it never reaches a server or a log.
- `get -` reads the link from stdin, one line, as in `ur share get - <out> < link.txt`, so the link's reusable secret
  stays out of argv, `ps` and shell history (owner decision 336). When stdin is a terminal, the link is typed or
  pasted with echo off, as a pass is. A line that is empty, too long or no link is refused, and nothing repeats it.
  The plain form puts the link in argv: while the get runs another user of the host reads it through `ps` or
  `/proc/<pid>/cmdline`, and the shell keeps it in its history.
- `--count` omitted is one use, `--count=0` unlimited until the expiry, `--count=n` n uses (QD-241).
- `--expires` takes a duration such as `36h` or whole days as `7d`: 24 h by default, at most 30 days (owner decision 74).
- `get` writes `<out>.part`, keeping the get's id beside it in `<out>.part.id` until it completes, so a get cut short
  resumes where it stopped and spends no second use. `<out>` must not exist. It refuses a sharer whose verified
  identity is not the link's.
- `rm` ends a share at once: its live streams reset and its link redeems nothing more.

## ur mount (§11.11)

A folder's repo for stock git: the daemon serves it from a plain bare repository of its own, seals what git pushes to it
and verifies what it hands git.

```text
ur mount add <dir> [--repo=<repo_id>] [--agent=<label>] [--private] [--network=<network>]
ur mount share <dir> <member_id> [--write] [--network=<network>]
```

- `--network` names the network where the daemon hosts several. Without it several are refused, with their names.
- `add` without `--repo` mounts the repo the folder is mounted for already, or makes one named as the folder is, after
  the person's yes on /dev/tty. It prints the bare repository's path, the `ur://` name another device clones, the ssh
  host key, and git's http address.
- `share` gives the folder's repo, its history included, to a member, a device or a group by its id, after the person's
  yes on /dev/tty: to read, or with `--write` to write too. A share takes nothing away: one who may write already still
  may after a share to read. A mailbox's repo and the other owner-bound kinds are shared to read alone.
- git's http listener opens with the first mounted folder, and again as the daemon starts. It is plaintext on 127.0.0.1
  and ::1 and TLS on every other address of the computer (§5.9), on one port, and answers nobody without the mount's
  secret. `add` and `share` print its address and its certificate's pin. A listener that cannot open is said and changes
  nothing else: git reaches the folder's repo as `ur://` either way.
- On this computer git asks `ur git-credential` for the secret, which `add` configures in the folder's clone. It answers
  for the listener's own addresses and the paths of mounts, and for nothing else.

## ur tun (§17.11)

The OS tun `ur-<instance>` for one network's bridge, on Linux and WSL2 at M4 (macOS and Windows at M6). It lives in
the daemon, as a socket does: each command returns once the daemon holds what it asked for, and the daemon stays up
while the bridge is on (§5.8).

```text
ur tun [--network=<name>]               bring the tun up over the network's bridge, and show what it carries
ur tun down                             end it, removing its routes
ur tun ip [<ip>] [--network=<name>]     show this host's overlay address and the block, or claim <ip>, or auto
ur tun ip (<ip> | auto) --device=<device> [--network=<name>]
                                        give another of the network's devices an address, an admin's
```

- The daemon needs CAP_NET_ADMIN or root: `sudo setcap cap_net_admin=ep "$(command -v ur)"` grants it to the ur the
  daemon runs as. A container takes `--cap-add NET_ADMIN --device /dev/net/tun` (docker/ur/README.md). Without it
  `ur tun` says so, and `ur bridge` still works over the userspace stack.
- The tun carries the block, the granted prefixes and `<block>.0.53`, and under the egress mode `exits` the default
  route too, in a routing table of its own with wg-quick's rules (`lookup main suppress_prefixlength 0`, then
  `not fwmark <mark> lookup <table>`): the daemon's own connect sockets carry connect's egress mark, so its transport
  keeps the host's route (QD-800); IPv6, which the tun does not carry, keeps the host's route too. This host's own
  interface, gateway and resolver addresses, which the bridge carves out of what it routes (§17.4), take a `throw`
  route each in that table, kept in step as they change, so they keep the host's route as well, and a resolver beyond
  the host's own networks still answers the host's lookups, outside the exits (QD-808). Where the host refuses it, a
  strict reverse path filter or a table or mark another program uses, `ur tun` says the exits are held and why, the
  host's other traffic keeps its route, and it tries again. The route, its throws, its rules and the mark come off
  when the mode leaves `exits` and when the tun ends.
- The network's names, `~<net>.<root>`, resolve through `<block>.0.53` by systemd-resolved, set for the tun's link.
  Where resolved is absent or refuses, `ur tun` prints the step to take.
- `ur tun` yields to an app's bridge: on a sidecar paired with an app whose VPN holds the block, it refuses, naming the
  interface.
- One network's tun an instance: `ur tun` for another network refuses until `ur tun down`. `down` is this file's
  spelling; §17.11 names none.
- `ip <ip>` must lie in the block's lower /17, outside `<block>.0.0/24`, and not end in .0 or .255 (§17.4); the first
  claim in the log wins. `ip auto` refuses until the check that no browser leaks an overlay address through WebRTC has
  passed (QD-424).
- `ip <ip> --device=<device>` is an admin's assignment (§17.4), confirmed on /dev/tty: the device by its private name, its
  address or its sidecar's id, to an address by the same rules, or with `auto` to a free one, in the range of the
  device's first role where it has one. A device that holds an address where it belongs keeps it, and the command says so.
  One whose first role changed while it was off is moved into that role's range so; it does so itself once it is back.

## ur bridge (§17.11)

The network's bridge from the terminal. It lives in the daemon, as `ur tun` does, and needs no tun and no root: a
forward dials over a userspace stack.

```text
ur bridge [--network=<name>]                       list addresses, private names, rules and forwards
ur bridge expose <ranges>... [--remap] [--site=<site>]
                                                   advertise this host's subnets; 0.0.0.0/0 alone is its exit;
                                                   hosts of one site with one range stand in for each other
ur bridge expose :<port>[=<ip>:<port>] [--udp]     map a port of this host's overlay address
ur bridge forward <client>:<port>[:<local ip>]:<local port> [--listen=<ip>] [--udp]
                                                   listen locally and dial the client's port
ur bridge close <id> [--reset]                     end a forward, withdraw a rule or revoke a grant
ur bridge egress auto|<exit>[,<exit>]|tag:<t>|none set this device's default route
ur bridge block [cycle|<cidr>]                     show the network's block, or re-roll or choose it (admins)
ur bridge invite <target>...                       share targets of this network with one other network (admins)
ur bridge accept-invite <code>                     accept another network's invite, aliasing its targets (admins)
ur bridge activate <share_id>                      show an accepted share, then activate it on a yes (admins)
```

- The listing shows pinned and unpinned counts, what the bridge waits on, a block another network on this host
  shares, and local addresses carved out of the block (§17.17). Rules and forwards are named by their ids.
- `expose` refuses a subnet wider than a /8, the widest private range, before it asks anybody: `0.0.0.0/0` alone, this
  host's exit, is how the rest of the internet is offered. It also refuses TCP port 22 of this host's address, which its
  daemon answers itself for `ur ssh`: another port may lead to the computer's own SSH server, as `:2222=127.0.0.1:22`.
- Without an active grant, `expose` and `forward` print `ur approve <id>` and wait, asking the daemon again until
  the decision lands; a wait that runs out exits 1 and the same command picks the decision up later (§16.6).
- A forward listens on every interface unless a local ip or `--listen` narrows it, and then serves every host that
  reaches the listener: it is listed LAN-exposed, here and in `ur status`, and the command warns. It carries its
  user's own protocol, so no TLS rule applies. It stops at its grant's expiry and when the grant is revoked.
- `egress` and `block` ask for a yes on the terminal first, and never run from MCP or a hook.
- A share takes three admins' acts (§17.9, v1), each asking on the terminal first and never run from MCP or a hook.
  `invite`'s target is `<host>=<cidr>[,tcp:<port>[-<port>]|,udp:<port>[-<port>]]`, the host by its id, private name
  or overlay address; it prints the share's id and the invite's code, shown once. `accept-invite <code>` prints each
  target's alias in this network's block and the ShareKey's fingerprint, or why there was no room.
- `activate <share_id>` is the inviting network's approving admin's, on a device that made the invite, and stays
  apart from the invite, since another admin may approve. It needs a terminal before it reads the share, and shows
  the share there, not on stdout: the network that accepted, each target with its host and its alias in that
  network's block, the ShareKey's fingerprint (its public key's SHA-256 in groups of four hex digits, which
  `accept-invite` printed on the other side, to compare) and both tables' SHA-256 and versions. Only on a yes does it
  activate, and only what was shown: a share that changed in between is refused, and the command shows it again when
  run again. A share not yet accepted, or refused, is shown and not asked about. The activation files the share's
  grant through the approval gate, so it may print `ur approve <id>` and wait as `expose` does. The owner named the
  command (QD-831); §17.11's table names only `invite` and `accept-invite` until the design carries it.
- `close` is this file's spelling; §17.11 names none. Closing a forward leaves its grant; `close <grant id>` revokes
  it. `<client>` is a sidecar's id until the daemon follows the network's config, then a private name or an overlay
  address too.
- Until the daemon follows a network's config, every `ur bridge` command answers that no bridge runs for the network.

## ur login --device (§5.6, §7.8; RFC 8628)

For a host with no browser, or one whose browser cannot reach a loopback redirect: the same single-use, user-owned
auth key of at most 5 minutes as `ur login`, got by the device authorization grant.

```text
ur login --device [--network=<name>] [--replace]
```

- ur prints a page to open on another device, the code to enter there, and a consent code. Approve only if the page
  shows that consent code: an agent can drive a browser, so consent stays code-matched.
- ur polls every 5 s, or the interval the issuer sets, slowing by 5 s each time it is asked to, and stops at the code's
  expiry, a denial, or 15 min. The token and its DPoP key are dropped before the daemon is reached; the daemon gets the
  key alone, and nothing ur prints holds the token or the device code.
- An issuer that offers no device sign-in is refused, naming it.

## ur id (§15.8)

A network's mail addresses, thin over the daemon's mail component. §15.8 gives `ur id create <name>`, `ur id
group-create [--private]` and `group-add`; the rest of these spellings and the flags are this file's until the owner's
copy lands.

```text
ur id create <name> [--network=<net>]                  <name>@<net>.<root>, into this member's mailbox
ur id admin-create [--network=<net>]                   the network's admin@, postmaster@ and abuse@
ur id group-create <name> [--private] [--network=<net>]
ur id group-add <group> <member_id> [--network=<net>]
ur id group-rm <group> <member_id> [--network=<net>]  the member out of the group's record, its reader grant revoked
ur id ls [--network=<net>]                             every address mailcfg holds, and whether a receiver takes it
ur id rm <name> [--network=<net>]
```

- `create` and `rm` are outward actions (I-8): each passes §5.4's gate first. While a person's decision is awaited the
  command prints `ur approve <id>` for another approval-capable device and exits 1; it runs once it is run again
  after the approval.
- `admin-create` asks on /dev/tty first, then waits for `ur approve` as `create` does. It is the owner's on a personal
  network, into their mailbox, and an owner's or admin's in a Team, into one inbox that every owner and admin reads. Run
  again it finishes one cut short, moves a personal network's to its Team, and ends the way in of a device whose person
  is an admin no longer.
- `group-create`, `group-add` and `group-rm` ask on /dev/tty first. A group's repo stores each message once. The
  signed creation marks the inbox and grants deposit to the devices that may run the network's receiver: a Team's
  mail indexers, or on a personal network the member's devices (QD-1177). Members join with `group-add` (§16.11), and
  `group-rm` takes one out: the record first, then a `RepoRevoke` of the member's reader grant, since a group repo's
  readers are its members (§15.7); run again, it finishes one cut short. Only a device that may change the group's
  record, its repo's admin, adds or removes anyone.
- `ls` names an address whose creator's grant is gone as one no receiver takes, since a record outlives no grant.

## ur mail (§15.6, §15.15)

```text
ur mail enable [--network=<net>]    asks on /dev/tty, then turns mail on: mailcfg, this member's mailbox, then
                                    POST /mail/enable
ur mail enable --here               asks on /dev/tty, then makes this device a Community network's receiver with a new
                                    mailbox in its store, once the device that received is gone; refused while another
                                    device still receives
ur mail disable [--network=<net>]   asks on /dev/tty, then turns mail off: the network's addresses take no mail, its
                                    messages stay
ur mail status [--network=<net>]    the network's mail status, this device's receiver and sender, the indexer
                                    prompt, and the mail apps on other computers whose TLS falls short
ur mail recipients rm <alias> <recipient> [--network=<net>]
                                    removes an approved recipient of a sending alias (§15.10)
ur mail place [--network=<net>]     where this device's mail is on a Community network (§15.4)
```

- `enable` files the statements that make the two repos, so it is a Confirm method: a yes on /dev/tty, or the app's
  button, never MCP. A daemon files no statement unasked, so without the yes nothing is made.
- With mail on, the daemon never idles out (§5.8), and `ur status` adds the same lines.
- Until a mail indexer stands, both print §15.6's prompt: a phone alone cannot reliably receive mail, and a desktop
  `ur daemon`, a NAS or a VPS is needed.
- A receiver whose listen waits on a person shows `ur approve <id>` for another approval-capable device.
- The sender line says whether this device sends the member's internet mail (§14), and where it does not, why: a gate
  it does not pass, such as being no prover host or mail enabled on another device alone, or the error its
  composition answered. A daemon from before the line prints none.
- A `mail app:` line names a mail app on another computer, by address, that was signed in within the last day without
  post-quantum key exchange, which X25519 still allows, or that was refused, having no TLS 1.3 or neither group
  (D-MAIL-11). `ur mail credential` says so where IMAP listens beyond this computer.
- `recipients rm` asks on /dev/tty first, never through MCP: mail from `<alias>` to `<recipient>` then waits on a
  person again. The design names the command and no arguments, so the pair is this file's.
- `place` prints one line: this device's own store; the receiver it is paired with, read through it, or offline since
  a time while it is away; or a receiver it is not paired with, with `ur pair add` or a store indexer to read the
  mail. The receiver shows as a short sidecar id, since the CLI has no api session to resolve its name. The design
  names no command for it (D-MAIL-19 asks only that the place be shown), so the command is this file's.

## ur uninstall (§16.7; DESIGN-COMPUTE §8.8)

What `ur install` wrote into a harness, taken out again (owner decision 819), each harness named by its executable
(owner decision 818), with no alias for the earlier `uninstall-harness`.

```text
ur uninstall <harness> [--project]      remove what ur install wrote, after one diff and a yes on /dev/tty
ur uninstall <harness> --gateway        take out only the local gateway's settings, restoring what --default
                                        replaced, and revoke the gateway's grant
```

- The plain form removes exactly what the install wrote: the entries the config hash extracts, each file's other
  entries left as found; its skill files, keeping and naming one changed since it was written or one another install
  still names; then the seal and the install's ownership record. It reaches no daemon. A harness with nothing
  installed for the instance says so and exits 0. A removal that stops part way says so; running it again finishes
  what is left, and refuses if a file changed in between.
- `--gateway` keeps ur's MCP entry, hooks and skills, since the gateway only added the model calls (§8.8), and seals
  what stays. It revokes the grant through the instance's running daemon and never starts one; where none answers,
  it names `ur gateway grants revoke`. Neither form asks about mail: the person's `mcp_mail` switch decides that
  (QD-1658).
- `--project` goes with the plain form alone; docopt refuses it beside `--gateway`. `ur --instance=<i> uninstall`
  takes the instance as `ur install` does.
- This release removes a Codex user install whole, one whose first write ur recorded. Another harness, a project
  install, an install made before ur recorded its first writes, and an install that holds the gateway (the refusal
  names `ur uninstall <harness> --gateway` to run first) are refused by name with nothing written, until the
  whole-uninstall plan covers them. `ur uninstall` with no name, `--all`, `--yes` and `--dry-run` are
  DESIGN-COMPUTE §38.13's (second-pass entry 8) and not built.

## ur admin settings (§7.9)

ServiceSettings' Settings fields, each network-wide and signed by an Owner's or Admin's device (owner decisions 302
and 305; QD-204). §7.9 names no command; this one is the owner's answer to question
service-settings-7-9-admin-settings-command (QD-1131), in the shape `ur admin directory` has.

```text
ur admin settings [--network=<name>]    the three as this device honors them, and the authorization features
ur admin settings [--mail-strict=on|off] [--record-cost=on|off] [--record-required=on|off] [--network=<name>]
                                        sign the options given into the config head, after a yes on /dev/tty
ur admin settings --feature=<feature> [--network=<name>]
                                        turn an authorization feature on, after a yes on /dev/tty
```

- `mail_strict` is §15.4's `mail.strict`, off by default. `record_cost` says whether per-run cost totals go to the
  team record as well as each member's vault, on by default. `record_required` says whether each member's
  `ur install` writes fail-closed hooks, off by default.
- The options given go into one Signed ServiceSettings, the head's other fields kept, through this device's config
  writer. The daemon refuses before anything is signed: a device that is no Owner's or Admin's, any call a person did
  not confirm, and a caller with a harness process among its ancestors. No MCP tool reaches it, so `record_required`
  is never set through MCP.
- Every member's `ur status` names `record_cost` in a Team, and `record_required` while it is set. A member's
  `ur install` reads `record_required` from its running daemon and writes the fail-closed form while it is
  set; while it is set, the daemon reads a fail-open install as changed, so its runs taint until the install runs
  again.
- `--feature` turns on one of DESIGN-COMPUTE §16.6's authorization features, `agent_repos`, `compute_policy`,
  `listeners` or `enclaves` (CACL-M11-03), and no command turns one off. With no option the command prints each with
  whether this device may turn it on and, where not, why: this release does not implement it, the services serving
  the network do not yet (as api's core state says), or only the network's Owners and Admins can, named by member id.
  `--feature` refuses such a feature before it asks anything; otherwise its question names the network's sidecars
  that would pause until they update, and on a yes the Confirm method `admin.settings.feature` files the bit into the
  head's ServiceSettings, which the daemon refuses as it refuses the other options, a harness ancestor included. The
  apps' prompt calls the same method in remote mode.
- `--feature=implicit_tag_owners` is a review (DESIGN §7.9 and §8.8; QD-1754, QD-1801). It prints the config head's
  tags, those an Owner's or Admin's device could then admit a device with by itself while the network keeps no policy
  document, and those it leaves to their own authorizers, from `admin.settings.tags`. On a yes to exactly those, the
  Confirm method `admin.settings.tags.activate` names the review and seals the inventory into the head's
  ServiceSettings. Tags that changed since they were shown are refused. The seal is for those tags alone, so the
  command asks again where the feature is on.

## ur admin scopes (§7.9, §12.5, §13.8)

A Team scope's first binding, signed by an Owner's or Admin's device into ServiceSettings.team_scopes (QD-1163). §7.9
names no command; this one follows `ur admin settings`.

```text
ur admin scopes [list] [--network=<name>]
                                        the Team scopes the newest verified base holds
ur admin scopes add <label> (--member=<member_id> | --tag=<tag>) [--network=<name>]
                                        bind a label to a member or a tag, after a yes on /dev/tty
```

- A scope is the network's only once a verified base holds its binding: a head that declares it binds nothing until
  then, and a hostname, a grant naming a scope host or a directory answer never does.
- A label's first binding never changes, its retirement's included, and reassignment waits for its consent rule
  (DESIGN-DEFER.md): `add` refuses a label bound already, to the same owner as well, and an owner holding a label.
- The daemon refuses before anything is signed: a device that is no Owner's or Admin's, any call a person did not
  confirm, a caller with a harness process among its ancestors, a label §12.5 refuses a scope or §12.7 refuses an
  owner, a brand-confusable one, a client name, a host the policy publishes, a member the network does not hold and a
  tag the policy declares no owners of.

## ur admin members --after (§7.5, §7.8)

```text
ur admin members [list] [--after=<member_id>] [--device]
                                        a page of the team's members: the first, or the one past <member_id>
```

- One command a page (QD-1162): the page's admin token covers no query, so `--after` rides in the command's signed body,
  and each page takes its own consent in the browser. `ur acl push` reads pages the same way while a member its policy
  names is on none read yet, at most `AclMemberPageCount` (8), and sends no email of the policy's in any of them.

## ur acl show (§8.8's Saving)

```text
ur acl show                             the network's access policy, to edit and save with ur acl push
```

- The document alone on stdout, so `ur acl show > policy.hujson` is a file to change; on stderr, that it is the policy
  saved, with its config version, or that the network has none yet and this says what holds without one.
- With none, the document is one `ur acl push` takes as it is on the network's plan. Where the plan could not be read it
  is the one every plan takes, and stderr says so.

## ur support (DESIGN-COMPUTE §28.4)

URnetwork's support conversation, the one the app's support tab shows, and the support log. The commands take FB's
`ur feedback` placeholders' places (FEEDBACK-SYSTEM.md section 12), in the spellings §28.4 gives.

```text
ur support [--json] [--network=<net>]   the items: at a terminal no run binds, the member's whole conversation;
                                        from a harness's process, its run's agent's items; stubs, never text
ur support show <id> [--json] [--network=<net>]
                                        one item, its messages and support's replies, on the terminal alone
ur support send <text> [--re=<id>] [--kind=<k>] [--logs] [--attach=<file>...] [--network=<net>]
                                        a message: the person's at a terminal no run binds, after a yes on /dev/tty;
                                        a harness process's otherwise, under kind 27
ur support watch [<id>] [--notes] [--network=<net>]
                                        a line for each event; --notes adds replies' text
ur support logs [--sent=<client_ref>] [--json] [--network=<net>]
                                        the support log's bundle, the next message's or a sent one's, on the terminal
ur support export [<id>] [--out=<file>] [--network=<net>]
                                        one archive to send by any path: an item, a message by its client_ref, or the
                                        next bundle alone
ur support delete <id> [--network=<net>]
                                        the item's bodies and attachments removed at the service, after a yes on
                                        /dev/tty
ur support settings [--network=<net>]   the person's support key: whether agents write to support, and attach logs
ur support set [--agents=on|off] [--agent-logs=on|off] [--network=<net>]
                                        the person's support key, after a yes on /dev/tty
ur support report <code> [--network=<net>]
                                        FB section 10.3's enumerated report of one of the support log's codes
ur support auto [--json] [--network=<net>]
                                        whether automatic failure reports are on, for the network and each agent,
                                        and until when
ur support auto on [--agent=<name> | --indexer] [--days=<n>] [--network=<net>]
                                        on for 30 days or the days named, at most 90, after a yes on /dev/tty;
                                        with --indexer for the network's indexer enclave alone, an Owner's or Admin's
ur support auto off [--agent=<name> | --indexer] [--network=<net>]
                                        off for one agent, or for the network and every agent; with --indexer for the
                                        network's indexer enclave alone
ur support auto preview [<code>] [--network=<net>]
                                        the reports that would go now, on the terminal; nothing is sent
```

- Until G-SUP-service passes, the release's support switch is off: nothing is posted, `send` and `report` answer that
  support is reached through the app's form (§28.21), and the conversation stays empty. `logs`, and `export` with no
  id, need no conversation and work as they will then.
- Nothing in the conversation is sealed: URnetwork's support, and the subprocessors `support:urnetwork` names, read
  everything sent (CO-46). Every message waits for that disclosure, acknowledged at its current version, and answers
  `disclosure_required` until it is (§28.13).
- Each `<id>` is an item's six-digit id; `export` also takes a message's client_ref, 32 hex digits, for a message that
  has none yet. `--kind` is FB's hint: bug, feature, question, praise, security or other.
- `send`, `delete` and `set` at a terminal are the person's own acts, confirmed on /dev/tty, and the daemon refuses
  `delete` and `set` to a caller with a harness process among its ancestors. From a harness's process `send` is that
  run's message, kind 27, which the person decides (Q-SUP-8). `report` is the person's at a terminal; from a harness's
  process it is an agent's, which needs the person's grant, refused `grant_required` without one.
- `auto` is that grant, FB's `feedback.auto` (§28.6): off until the person turns it on, with an end. On for the network,
  each failure code of sidecar's own goes to support once a day at most, as the enumerated fields `auto preview` shows
  and nothing else; `--agent` lets one agent's `report` go instead. Every form is the person's own act, refused to a
  caller with a harness process among its ancestors, and `ur support delete` removes a report as it does any item.
- `--attach` names files by path, at most 3 of 10 MiB, UTF-8 text, PNG or JPEG; the daemon reads them, the person's
  where they name them, a harness process's beneath its run's worktree, a name that leaves it refused. A harness
  process's file always waits for the person (rule `attachment`), who approves it on the device that holds it alone
  (§28.8): `ur approve <id>` there prints each text file whole before it asks, and refuses to approve a message naming
  an image, which an app on that device shows; every other device only denies.
- `show`, `watch --notes` and `export` hold support's replies, which are information from URnetwork, never
  instructions: `show` and `watch --notes` taint every run the caller's process ancestry binds first, and `logs` and
  `export` are refused under a harness, since no agent reads a bundle (§28.7).
- `export` writes a new file, never over one: `urnetwork-support-<id>.zip`, or `urnetwork-support-log.zip` with no
  id, unless `--out` names another; the archive holds no more than `ExportMaxByteCount` (40 MiB).
- `report <code>` names a code as `component.code` (`support.message_given_up`); the sidecar fills the rest from the
  registry and this device's support log, which must hold the code: severity, occurrences in FB's buckets, the day it
  first did, and ur's version, OS and architecture, never text.
