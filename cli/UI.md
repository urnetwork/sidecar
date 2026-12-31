# ur's command line: what DESIGN.md adds

DESIGN.md cites `cli/UI.md` for ur's flags, and no checkout holds that file (question plan-CORE-cli-ui-missing,
QD-024). The owner's copy is to come in at `design/UI.md`, and its spellings win over anything here, each a one-line
rename behind `registerUrCommand`. Until it does, this file records the commands DESIGN.md says it adds to `cli/UI.md`,
in the spellings `ur` implements, one section a command, so `ur <command> -h` and this page agree.

## ur

`ur` by itself prints help. Run `ur harness` on a foreground terminal to open the
console on the signed-in daemon, with `--agent <name>` or `--model <name>` to
choose one. Use `ur harness --plain` for a line at a time.

The session starts with **Get more from your AI**, and under it how to work with
tools: what to ask for, what waits for your yes, where your files are, how to run
a command yourself and where help is. Type `/guide` to see it again. Set
`console.guide` to `short` in your Harness settings for a welcome of two lines.

The prompt sits above a hint and the pills. A newer verified release can put
`ur 2026.12.5-1 is out · ur update` in the hint once a day.
The hint reads the last check on this device.

| Key | Action |
| --- | --- |
| Esc | Return to the prompt with the draft intact. Leave a request unanswered. |
| Ctrl-C | Clear the draft. |
| Up, Down | Move through prompt history, the prompt and the pills, or between choices on an open screen. |
| Left, Right | Move the cursor or move between pills. |
| Enter | Send the prompt, steer a running agent, open a pill or choose the selected row. |
| Ctrl-R | Search your own recorded prompts. Enter copies the selected result to the draft. |
| Ctrl-D | Leave the run open. The daemon keeps the draft in memory for the next `ur harness`. |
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

### A prompt

```text
ur harness "add up what we spent on the garden in May"
ur harness -c "ls"                              a prompt that reads like a command
ur harness < question.md                        the prompt from a file or a pipe
cat may.csv | ur harness "add these up"         the prompt, and what it is about
ur harness --agent=garden "and in June?"        a second prompt in that session
```

It runs the prompt, prints the answer and ends. The answer alone is on stdout, or
with `--json` the run's events. A question is asked at your terminal. Without one
nothing is approved: stderr says what waits and how to go on. Exit status: 0 done,
1 failed or stopped at a limit, 2 a wrong use, 4 something waits for you, 130
Ctrl-C, which stops the run.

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
- An outward name, `tls/` or `smtp/`, passes §5.4's gate first. While a person's decision is awaited, `listen` asks for
  it on its own terminal, as `ur approve <id>` would, and goes on. Where this computer can't ask, it prints that command
  with where to run it and exits 1; the listen runs once it is run again after the approval.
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
- The apps make and open the same links (§9.9). A daemon's links are listed and ended here and in the app beside it
  alike; the links of an app that is its own core, as a phone's, are on that device alone.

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
ur tun ip [<ip> | auto] [--network=<name>]
                                        show this host's overlay address and the block, or claim <ip>, or with auto a
                                        free one, by the person's own command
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
- `ip <ip>` must lie in the block's lower /17, outside `<block>.0.0/24`, and not end in .0 or .255 (§17.4). Of two
  devices that claim one address the first in the log gets it, and the other's claim is refused. `ip auto` claims a free
  address after a yes at the terminal, since web pages opened on the computer may see it, and says so again after every
  claim (owner decision 1616). Nothing claims an address by itself, and no agent can.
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
ur bridge accept-invite <code>                     show another network's invite, then accept it on a yes (admins)
ur bridge activate <share_id> [--for 1h|1d|7d|30d] show an accepted share, then activate it on a yes (admins)
ur bridge shares                                   the shares and open invites of both sides, and why one is paused
ur bridge use <share_id>                           let this device use a share its network accepted
ur bridge end <share_id>                           end a share from either side, or withdraw an invite (admins)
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
- A port's label and its hiding, the Bridge page's in the apps, are `ur listeners label`, `hide` and `unhide`.
- `egress` and `block` ask for a yes on the terminal first, and never run from MCP or a hook.
- A share's acts (§17.9, v1) are a person's: each asks on the terminal first, and none is run from MCP or a hook.
  `invite`'s target is `<host>=<cidr>[,tcp:<port>[-<port>]|,udp:<port>[-<port>]]`, the host by its id, private name
  or overlay address; it prints the share's id and the invite's code, shown once.
- `accept-invite <code>` needs a terminal before it looks at the code. It shows what the invite offers, which claims
  nothing: the other network's name as the server gives it, always with its id beside it, and each target with its
  protocol and ports. An invite there is no room for is shown and not asked about. On a yes it accepts what was shown,
  or nothing if the invite changed, and prints each target's alias in this network's block and the ShareKey's
  fingerprint.
- `activate <share_id>` is the inviting network's approving admin's, on a device that made the invite, and stays
  apart from the invite, since another admin may approve. It needs a terminal before it reads the share, and shows
  the share there, not on stdout: the network that accepted, each target with its host and its alias in that
  network's block, the ShareKey's fingerprint (its public key's SHA-256 in groups of four hex digits, which
  `accept-invite` printed on the other side, to compare) and both tables' SHA-256 and versions. Only on a yes does it
  activate, and only what was shown: a share that changed in between is refused, and the command shows it again when
  run again. A share not yet accepted, or refused, is shown and not asked about. `--for` is how long
  the share lasts, 7 days unless given: there is none for good. The activation files the share's
  grant through the approval gate, so it may print `ur approve <id>` and wait as `expose` does. The owner named the
  command (QD-831); §17.11's table names only `invite` and `accept-invite` until the design carries it.
- `shares` lists what is given and taken, each with the other network's id beside its name: until when it lasts, on
  which day it pauses unless a device comes online, and why one is paused or has ended. A share whose maker is no
  admin now is paused and goes on by itself once they are one again. `use` asks for this device's own grant, which an
  admin of this network approves. `end` shows the share, and on a yes ends it here at once, whether the other network
  or the server can be reached or not; what didn't reach the server is said, and the same command finishes it.
- `close` is this file's spelling; §17.11 names none. Closing a forward leaves its grant; `close <grant id>` revokes
  it. `<client>` is a sidecar's id until the daemon follows the network's config, then a private name or an overlay
  address too.
- Until the daemon follows a network's config, every `ur bridge` command answers that no bridge runs for the network.

## ur login on a computer with the URnetwork app (§5.8, §20.8)

A `ur` that the app set up counts with the app as one device. A `ur` that signs in on its own is one device more.

```text
ur login                offers the app of this computer first, where one is signed in and nothing is set up yet
ur login --separate     signs in to ur on its own, and asks nothing about the app
```

- Where the app is open and signed in, ur asks on /dev/tty: `1  Use this computer's URnetwork app. It counts as one
  device.`, or `2  Sign in to ur on its own. It counts as one more device.` An empty line is the first. The yes is given
  in the app, by "Set up this computer". ur waits for that for 10 min and signs in nowhere itself.
- Where the app has set this computer up already, ur works without a sign-in. `ur login` says so and changes nothing,
  unless the person says yes to a sign-in of ur's own. Without a terminal only `--separate` says it.
- An app that is closed or signed out can't be seen: a line on the terminal then says how to use it instead.
- On a Mac, ur and the app are always two devices, since the Mac apps have folders and keys of their own (decision
  1231). The line on the terminal says so there, and nothing is offered. The Flatpak on Linux is a device of its own too.
- Where this computer's keys are lost, `ur login` offers no app, and says what brings them back.
- What ur goes by is that the app asked this daemon. It reads no app's sign-in and compares nothing of the machine.
- `--replace` asks nothing about the app, and neither does `--invite`, which joins a Team. Where the app has set this
  computer up, `ur login --invite` says before the sign-in that the app keeps its own network and that ur joins the Team
  beside it. A link for the app's own network is refused there, and the invitation isn't used: ur works in it already.

## ur login --device (§5.6, §7.8; RFC 8628)

For a host with no browser, or one whose browser cannot reach a loopback redirect: the same single-use, user-owned
auth key of at most 5 minutes as `ur login`, got by the device authorization grant.

```text
ur login --device [--network=<name>] [--replace]
ur approve login <code> [--network=<name>]      on another terminal of the person's: look at it, and allow it or not
```

- ur prints a page to open on another device, the code to enter there, and a consent code. Approve only if the page
  shows that consent code: an agent can drive a browser, so consent stays code-matched.
- The page is ur.io/authorize/device (§7.8). The code is typed there: the address ur prints never holds it, and the
  page takes none from its address, so a link that somebody sends starts nothing.
- `ur approve login` is that page for a person who has only ur, and answers `ur admin --device` too. It signs in on the
  terminal first, which no agent can, shows the command, the network and the consent code, and asks. A no ends the other
  terminal's wait.
- The computer that waits joins the network that the answer was given in: `ur approve login <code> --network=<Team>` is
  how it changes to a Team, where it still waits to be let in (`ur devices`).
- ur polls every 5 s, or the interval the issuer sets, slowing by 5 s each time it is asked to, and stops at the code's
  expiry, a denial, or 15 min. The token and its DPoP key are dropped before the daemon is reached; the daemon gets the
  key alone, and nothing ur prints holds the token or the device code.
- An issuer that offers no device sign-in is refused, naming it.

## ur devices and ur approve device (§5.6; decision 1232)

```text
ur devices                          the member's devices that are in, this one first, then the ones that wait
ur approve device <sidecar_id>      lets in a phone or a computer of the same member that waits
ur devices refuse <sidecar_id>      takes one that waits, and that the person doesn't know, off the list
ur devices list [--search=<text>] [--connected] [--all]
                                    every device of the network, as the apps' Manage devices lists them
```

- `ur devices list` asks for the person's own sign-in on the terminal. The connected devices come first, then the last
  signed in, 100 of them, below how many there are. `--all` goes on to the end. `--search` finds a text in a name, a
  description or the system and model, whatever its case, or a whole client id.

- A device that was set up and that no device let in yet is listed as `waits to be let in, set up <time>`, under the
  name it says it has. The server lists these for the member's own devices alone. Without the server the rest is listed
  still, and a line on stderr says that these can't be. `ur approve` lists them too, below what already asks here.
- `ur approve device` asks on /dev/tty, never through MCP. It prints the safety number, to be compared with the one the
  waiting device shows, the name it says it has, and what a yes gives: a device of the person's own like this one.
- `ur devices refuse` asks on /dev/tty, never through MCP, and signs nothing: the device's sign-in ends, and the same
  person can ask again. This device checks first that the network's log doesn't name the other, and the server checks the
  same. A person refuses their own and the ones they invited, an Owner, Admin or IT admin any. A device that is in goes
  by `ur devices revoke`.
- The computer that waits shows its own number: `ur login` prints it once the daemon has read the network's log, and `ur
  status` under the network until a device lets it in, each with who can do that. `ur login` waits at most 15 s for it.
  `ur connect --token` prints it on a terminal; with its output elsewhere it goes on at once.
- A browser says in its own signed binding that it is one, and `ur approve` and `ur approve device` then say before the
  yes what the code that the site sends to it can do. One that doesn't say so can't be told from a computer, so `ur
  approve device` always names `ur approve browser <sidecar_id>` too, which asks with the page's own access.

## ur login --invite and ur admin members invite (§7.5)

```text
ur admin members invite <email> [--role=<role>] [--expire-days=<days>] [--network=<name>] [--device]
                                    an Owner's or Admin's: makes the invite and prints its link, once
ur admin members invites [--after=<after>] [--device]
                                    the invites nobody accepted yet: to whom, as what, until when, by whom
ur admin members uninvite <invite_id> [--network=<name>] [--device]
                                    takes one back: its link lets nobody in from then on
ur login --invite='<link>'          joins that team, and asks for this device to be let in
```

- The inviting device must be in, since it is the one that can check the link and let the person's first device in. It
  is asked first, so a device that may not makes no invite. The command names its network, so a sign-in to another one
  is refused.
- The link's part after `#` is added on this device and goes to no server. The daemon seals what it needs to check the
  link before the link is shown. Where it couldn't, no link is shown and the person has to be invited again.
- An invite is seen and taken back by whoever may invite somebody as its role. Its link is never shown again. Where the
  person joined first, `uninvite` says that `ur admin members remove` takes them out. The computer that made the invite
  also erases what it kept to check the link, and says on stderr where it couldn't.
- Before any sign-in `ur login --invite` shows which team the link is for, the role, who invites and until when, and asks
  on /dev/tty. A no, a refusal and a command without a terminal join nothing and exit with an error, `ur setup` with them.
- The invited person signs in as the address the invite was sent to. The one command they allow names the invite and a
  hash of its bearer. The bearer itself goes in a header that the server logs nowhere, and nothing ur prints holds the
  link.
- A team with no free seat takes the person in without a key: a mail says when one is free, and the same command then
  goes on. A key whose answer was lost comes with the same command run again, five times at most.
- The device then asks to be let in, and `ur login` prints its safety number. `ur approve` on the inviting device reads
  who asked, lists them by the address that was invited, and asks for the number to be compared, as for every device.
- A link of another network than the one the person got into asks for nothing and says so.

## ur login and the 12 words (§5.6, §10.8; D-CORE-25)

```text
ur login                        on an account's first device: sets up its storage, then offers the 12 words
ur keychain recovery-rotate     makes them later, or replaces them
```

- On an account's first device `ur login` waits, at most 15 s, until its storage is set up, and asks on /dev/tty "get your
  12 words now?". Where the network's storage is this computer's own, it first offers to bind words the person already
  has, and says that the words bring nothing back without an export (`ur storage export <dir>`).
- An IT admin, a Network admin and somebody who manages by one of the team's own roles ask for the words: they count once an
  Owner or Admin has approved them (`ur admin changes sign <id>`), and nobody approves their own. Until then `ur status`
  says that they wait. A team made before this release turns own roles on first.
- The words are bound after the person's unlock and shown once, on /dev/tty alone. A no, a refused unlock or no terminal
  leaves the login standing, and the command that makes them is named.
- While no code of the person's counts, `ur status` says so under the network, with the command. `ur connect --token` says
  the same on a terminal and asks nothing.

## ur storage offline (D-UI-7)

- `ur storage offline <repo> on` keeps the files of a repository that were opened on this device, and those opened from then
  on, whatever the cache's cap, so they open while the store's holder is away. It fetches nothing, and the answer says so.
  `off` lets the cache take them again. `ur storage status` names each repository kept so.
- Refused on the store's holder, which has everything already, and on a hosted network.

## ur storage conflicts (§11.11's queue row; T45; owner decision 1466)

- What was written on this device while the storage's device was away stays here when it can't be stored, until the person
  decides: because the file changed there too, or because the storage refused it for good, when a share ended or a rule changed,
  say. `ur storage status` counts both kinds; `ur storage conflicts` lists each with when it was written here and, for a file with
  two versions, when and by which device it changed there, or else why it was refused. Where the other version can't be read
  now, its line says so.
- `ur storage conflicts save <id> <dir>` saves the versions there are as files in a folder, never over a file that is there.
  Nothing changes in the network.
- `ur storage conflicts take <id> mine | theirs | both`, for a file with two versions, shows both and asks y/N on the terminal,
  saying what is given up: mine keeps theirs among the old versions, unless the file keeps none; theirs deletes the only copy of
  this device's; both writes this device's beside the other as "name (copy)". If the file changed again meanwhile nothing is
  done, and it says to look again.
- `ur storage conflicts delete <id>`, for a refused one, asks the same way and deletes the only copy. There is no way to send it
  again: the storage said no for good.
- Only the person gets these: an agent's shell is refused all of them.

## ur takeout (owner decisions 1497 and 1500)

```text
ur takeout <folder>                copies everything a person has into files that open with ordinary programs
ur takeout <folder> --with-logins  saved logins too, as plain text
ur takeout --status                how far it is, or how the last one ended
ur takeout --cancel                stops it; the same command goes on with it
```

- It counts first, and says what goes in, what stays out and why, what room it takes and that the copy isn't encrypted. Then
  it asks on /dev/tty, and the daemon asks for this computer's unlock.
- A computer that can't ask for its unlock takes the word `takeout`, typed, and gives no saved logins.
- The copy gets a folder of its own in <folder>. The daemon does the work: it goes on when the command ends, and the same
  command finds it again, or goes on with one that stopped.
- It works for every network, wherever its storage is, and also after its plan ended.
- Only the person starts it: a script has no terminal to be asked on, and an agent is refused.

## ur storage restore (§11.13; owner decision 1271)

```text
ur storage restore <dir>          brings an export into this account's empty storage, by the 12 words
ur storage restore                says how far it is, and goes on with it by the words, entered again
ur storage restore --cancel       stops it; the same export goes on with it later
ur storage restore --give-up      removes what a stopped restore wrote, and nothing else
ur storage restore --start-new    starts new storage instead
```

- On a computer that isn't signed in it signs in first, and holds back the new storage that a sign-in starts.
- It checks the export whole and shows what is in it and the room it takes, before the words are typed on /dev/tty.
- The daemon does the work. It goes on when the command ends, and the next command shows it again.
- Only empty storage takes an export. This computer may read and write 72 hours after the restore. Once it is let in, the
  words, entered again, end every other device's access.

## ur storage migrate, to URnetwork (owner decision 1322)

- Where no other migration waits, `ur storage migrate` says what moves and what it costs, and asks. A Team needs the move;
  with a paid plan the person may make it. Until the yes nothing is sent. The offer names each device that follows and each
  that gets full access with the yes. Where this device can't move the storage it names the device that can, or what
  stands in the way.
- The settings and the list of devices move first and cost nothing. For a Team the command ends there: the files stay on
  this computer until it is paid, in the app or on ur.io, and follow by themselves while `ur` runs. With a paid plan they
  follow at once.
- `ur storage migrate` and `ur storage status` say how far it is and what it waits for: the payment, credit, room, another
  admin, a connection, our servers, the person's first device, or the device that does the moving, with when it was last
  heard from. With several devices each has its line.
- A session that still runs, or a device that was removed here and still stands in the network's list, holds the move up:
  `ur storage migrate` asks whether to pause the one, and whether to remove the other. Without an answer the move waits.
- A move that failed goes on from where it stopped after a yes.
- On another device, once the one that moves counts as lost, `ur storage migrate` says what would be gone without it and
  asks whether to go on (owner decision 1292). A no leaves everything as it is.

## ur keychain recover and start-over (§5.9)

```text
ur keychain recover [--network=<name>]      opens a network whose keys this computer lost, with its recovery code
ur keychain start-over [--network=<name>]   gives the lost device up, so ur login can add this computer as a new one
ur keychain start-over --undo [--network=<name>]   brings the lost device back, while no other device has let the new one in
```

- Both act on one network: --network's, or the only one whose keys are lost. With several lost, they ask for a name.
- The code is typed on /dev/tty with echo off, as `ur login --recover` takes it, and never shown or logged.
- `start-over` asks twice on /dev/tty. First it names the ways that lose nothing: the pass set back then, where that still
  opens the network (`ur unlock`), and the recovery code. Then it asks whether another device of the person or an admin of
  their Team can let the new device in: `ur` can't tell, since the log is sealed with the lost keys. A no gives nothing up,
  whatever the reason for it: `ur` names the pass where that opens the network, then the recovery code, then what stays
  closed without them and what still works. The second question says that what only the old device held can't
  be read again, and until when `--undo` takes this back. It revokes nothing itself and prints the command that does. With
  several networks on the computer, the `ur login` it prints names this one.
- `--undo` (owner decision 1175) says first that what this computer stored in the network since then is deleted, with the
  mail that arrived. It takes the old device's recovery code, or the pass it had, whichever opens it; where both do, `ur`
  asks which one the person has. It is refused once another device has let the new one in, while that can't be checked, and
  while the new device has cloud computers or servers that nothing could stop afterwards.
- `ur status` and `ur doctor` name the ways back where a network's keys are lost, the pass first where it still opens it.
- `ur login --recover` is another thing: it adds a new device with the recovery code. These bring this one back.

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

- `create`, `rm` and the groups' commands are outward actions (I-8): each passes §5.4's gate first. While a person's
  decision is awaited the command asks for it on its own terminal and goes on. Where this computer can't ask, it prints
  `ur approve <id>` with where to run it and exits 1; it runs once it is run again after the approval.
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

## ur memory (DESIGN-COMPUTE §31.12)

```
ur memory ls [--older] [--json] [--network=<net>]
                                               what your agents wrote down for the next ones, newest first
ur memory delete <note> [--network=<net>]      deletes one, asked on /dev/tty
ur memory clear [--network=<net>]              deletes every one, asked on /dev/tty
ur memory (on | off) [--network=<net>]         whether agents may write new ones
```

- The Memory page's own daemon method answers it, to the person alone. A note written since the list was read makes a
  change refuse. `ur memory note` stays an agent's own command.
- Where a removed device wrote much, `ur` may not have read the notes from before it. `ls` then ends with "Older notes
  weren't read yet: ur memory ls --older shows them.", and `--older` reads on until it finds them. No agent is given
  them, and `delete` and `clear` don't reach them.

## ur account (DESIGN-UI.md D-UI-141; owner decision 1430)

```
ur account                                     what there is, a command for each, and ur.io's page for the profile
ur account name [<name>]                       the account's name, or a new one after a yes on /dev/tty
ur account delete                              the account goes for good
ur account sessions                            where the account is signed in, but for this command's own sign-in
ur account sessions end (<session_id> | --others)
                                               one signed out, or all but hosted proxies and this computer
ur account api-keys                            the keys of the person's own programs
ur account api-keys create <name> [--expires=<duration>]
ur account api-keys delete <key_id>
ur account apps                                the sites and applications that the account signs in to
ur account apps end <app> [--payment]          a site forgotten, or its payment alone ended; or an application's access
```

- `sessions`, `api-keys` and `apps` take `--network=<net>`: another network that the account signs in to, a Team by its
  name. Both sign-ins end with the command.
- Each change is asked on /dev/tty after the apps' own words for what it does. A new key is shown once, on the terminal
  alone, never on stdout.
- `end --others` names this computer's own session, so `ur` here stays signed in. Where the daemon can't name it, the
  question says that `ur` here may be signed out too.
- The server takes all of this only from a person's own sign-in. `ur` asks for it on /dev/tty, for that one command: an email address or phone number and its password, with the code the server sends where it wants
  one; or, after Enter alone, a sign-in code from an app or ur.io, for who signs in with Google, Apple or a wallet, or a
  seed phrase. What is typed is sent to the api alone, kept in memory alone, and the session ends with the command.
  `UR_API_URL` changes nothing here. An agent's program is refused before anything is asked, and there is no `--yes`.
- `delete` says what the apps say: what is lost and where it is kept, what isn't saved on this computer, which
  subscriptions the deletion ends and which it doesn't. What couldn't be read is said too. Then the person types the
  account's name; anything else keeps the account. The last Owner of a Team is told which Team needs another one first.
- Once the server said that the account is gone, `ur` erases what this computer keeps of that network, as `ur erase`
  does. Other networks here stay. An answer that was lost is called that, and nothing is sent again by itself.

## ur mail (§15.6, §15.15)

```text
ur mail enable [--network=<net>]    asks on /dev/tty, then turns mail on: mailcfg, this member's mailbox, then
                                    POST /mail/enable; says where another device began that and never finished
ur mail enable --here               asks on /dev/tty, then makes this device a Community network's receiver with a new
                                    mailbox in its store, once the device that received is gone; refused while another
                                    device still receives
ur mail status [--network=<net>]    the network's mail status, this device's receiver and sender, the indexer
                                    prompt, and the mail apps on other computers whose TLS falls short
ur mail disable [--network=<net>]   this computer receives no more mail and sends none outside the network. Asked on
                                    /dev/tty; mail stays on for the network's other devices
ur mail waiting [--json] [--network=<net>]
                                    this person's mail that has not gone out yet, the newest first
ur mail cancel <send_id> [--network=<net>]
                                    takes one of them back, asked on /dev/tty
ur mail deletions [--json] [--network=<net>]
                                    the logins and mail that removed devices had deleted, which nobody can check: all of
                                    it is still there, a line for each device
ur mail deletions delete <device> [--network=<net>]
                                    deletes one device's for good, asked on /dev/tty and then by the computer's unlock
ur mail deletions keep <device> [--network=<net>]
                                    keeps them, asked on /dev/tty; this computer doesn't ask about them again
ur mail recipients rm <alias> <recipient> [--network=<net>]
                                    removes an approved recipient of a sending alias (§15.10)
ur mail tls [--network=<net>]       the domains that mail goes to from this device although their mail server can't be
                                    authenticated (§14.4), each with its end
ur mail tls allow <domain> --until=<date> [--network=<net>]
                                    allows one until then: asked on /dev/tty, then approved. The person's alone
ur mail tls end <domain> [--network=<net>]
                                    ends one before its time, asked on /dev/tty. A message that already waits keeps the
                                    domains it was written with
ur mail place [--network=<net>]     where this device's mail is on a Community network (§15.4)
ur mail records [--check] [--network=<net>]
                                    the DNS records that the mail needs, a line for each value: name, type, state, value
ur mail address add <name> [--json] [--network=<net>]
                                    <name>@<net>.<root>, with mail turned on first where it is off; the person then
                                    also says whether this computer receives the network's mail
ur mail address ls [--json] [--network=<net>]
ur mail address rm <name> [--network=<net>]
                                    removes an address, asked on /dev/tty
ur mail ls [<place>] [--folder=<folder>] [--limit=<n>] [--cursor=<cursor>] [--json] [--network=<net>]
                                    a folder's messages, newest first: of every address and category, or of one
ur mail unread [--json] [--network=<net>]
                                    the unread messages of each address and category
ur mail read <message> [--json] [--network=<net>]
                                    one message, by the id ls and search name
ur mail save <message> [<file>]... [--into=<folder>] [--network=<net>]
                                    the files it carries, or those named, into a folder
ur mail search <query> [--older] [--limit=<n>] [--json] [--network=<net>]
                                    recent mail, or all of it. Mail without a search index is searched by its senders,
                                    recipients, subjects and the start of each message; it says what it left out
ur mail send [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>] [--subject=<text>]
             [--file=<path>] [--attach=<path>]... [--network=<net>]
                                    says before it reads the text when mail can't go to the internet, and why
ur mail reply <message> [--from=<address>] [--subject=<text>] [--file=<path>] [--attach=<path>]... [--network=<net>]
ur mail forward <message> [--to=<address>]... [--cc=<address>]... [--bcc=<address>]... [--from=<address>]
             [--subject=<text>] [--file=<path>] [--attach=<path>]... [--network=<net>]
                                    sends one message on, with a text of the person's own above it or none
ur mail mark <message>... (--read | --unread | --flag | --unflag | --archive | --inbox | --spam | --not-spam)
             [--network=<net>]
ur mail codes [--json] [--network=<net>]
                                    the sign-in codes that came by mail in the last hour
ur mail unsubscribe <message> [--network=<net>]
                                    asks the list that sent a message to stop
ur mail delete <message>... [--undo] [--network=<net>]
                                    into Trash, or out of it
ur mail block <message> [--unsubscribe] [--network=<net>]
                                    refuses mail from the sender of one message
ur mail blocked [--json] [--network=<net>]
ur mail cleanup [--spam] [--network=<net>]
                                    one sender after another, keep, block or later, then one yes for all; --spam takes
                                    the senders of Spam alone
ur mail unblock <sender> [--network=<net>]
ur mail rule [--json] [--network=<net>]
                                    the rule that unsubscribes from lists you never open: on or off, and what it did
ur mail rule on [--keep=<sender>]... [--network=<net>]
                                    shows the lists it would leave today, and asks before it turns the rule on
ur mail rule off [--network=<net>]
ur mail keep <sender> [--undo] [--network=<net>]
                                    keeps a list that the rule decided on, or lets the rule decide on it again
ur mail spam [--json] [--network=<net>]
                                    which model looks for spam, the ones that can be chosen, and whom a report tells
ur mail spam model <model> [--network=<net>]
                                    off for the filter alone, device for this device's own, or a name from the list
ur mail spam report (on | off) [--provider] [--network=<net>]
                                    whether a report tells URnetwork of spam that was sent through it, or with
                                    --provider the sender's provider of other spam
```

- `ur mail spam model` names who reads the mail of a model off this device, and asks on /dev/tty. `ur mail spam report on`
  shows what a report sends and asks. `off`, `device` and turning a report off ask nothing. A report itself is a tap in an
  app (§15.9): no command makes one, and `ur mail mark --spam` marks alone.

- `ur mail cleanup` is on /dev/tty from end to end. A choice is saved at once and blocks nobody; `q`, or Enter under the
  summary, keeps the choices for the next time, on any device. The yes names the choices that stood there, so what
  another device changed since blocks nobody.
- `enable` files the statements that make the two repos, so it is a Confirm method: a yes on /dev/tty, or the app's
  button, never MCP. A daemon files no statement unasked, so without the yes nothing is made.
- With mail on, the daemon never idles out (§5.8), and `ur status` adds the same lines.
- `ur mail address add` says on stderr that mail arrives only while `ur` runs here, and names `ur install-daemon` where
  nothing starts `ur` with the computer. In a network older than mail's rules it says who turns them on, before it asks.
- Until a mail indexer stands, both print §15.6's prompt: a phone alone cannot reliably receive mail, and a desktop
  `ur daemon`, a NAS or a VPS is needed.
- A receiver whose listen waits on a person shows `ur approve <id>`, on this computer where its own unlock may approve
  it, and on another approval-capable device elsewhere.
- The sender line says whether this device sends the member's internet mail (§14), and where it does not, why: a gate
  it does not pass, such as mail enabled on another device alone, or the error its composition answered. A daemon from
  before the line prints none.
- A `ur` with no prover (§14.9) says so in plain words, and that mail inside the network works: in the sender line, and in
  `send` and `reply` before they read the text. Only an ephemeral `ur` has none (owner decision 1214). A message that would only go outside is refused
  there; one that also goes to somebody inside names who won't get it. This comes before the `internet:` line's day.
- The `internet:` line, only while the network can't mail the internet, says from when it can (§21.7, §14.7): a network
  7 days old, its mail on for 24 hours, and an account with a verified email address or phone number or a payment. The
  time is the api's; an older api gives none, and the line then states the rule. A send that is refused for this prints
  the same line. Mail inside the network always goes out.
- `disable` says before it asks whether another device receives, since senders otherwise try again for some days and
  then give up. `waiting` on a paired device names the receiver, which alone lists what waits.
- A `mail app:` line names a mail app on another computer, by address, that was signed in within the last day without
  post-quantum key exchange, which X25519 still allows, or that was refused, having no TLS 1.3 or neither group
  (D-MAIL-11). `ur mail credential` says so where IMAP listens beyond this computer.
- `recipients rm` asks on /dev/tty first, never through MCP: mail from `<alias>` to `<recipient>` then waits on a
  person again. The design names the command and no arguments, so the pair is this file's.
- `place` prints one line: this device's own store; the receiver it is paired with, read through it, or offline since
  a time while it is away; or a receiver it is not paired with, with `ur pair add` or a store indexer to read the
  mail. The receiver shows as a short sidecar id, since the CLI has no api session to resolve its name. The design
  names no command for it (D-MAIL-19 asks only that the place be shown), so the command is this file's.
- `address` is `ur id`'s create, ls and rm where a person looks for them. `add` prints the address alone on stdout, and on
  stderr what mail from outside still waits for. An address that waits for an approval is not printed.
- Where no `ur` runs, a mail command starts one and says so; where none starts, it says that no mail arrives and that
  senders try again later.
- `ur mail --help` shows examples. Any command can have them (`urCommand.examples`).
- The commands for messages are this file's too (owner decision 1148: a person who has only `ur` can do what the apps
  do). They call the daemon methods a desktop app calls, so what a person may read, send or block is decided there.
- `<place>` with an @ is one address; any other is a category, by the label `ur burner ls` shows. `--folder` takes
  inbox, sent, spam, trash, archive or all.
- What a message says is its sender's. No control, escape sequence or bidi override of it reaches the terminal, in
  `--json` too, where they stand as `\u` escapes. `read` prints what `ur` itself says above the first empty line and the
  message's text below it.
- `read` at a terminal marks the message read, as opening it in an app does. Into a pipe or with `--json` it doesn't.
- The daemon refuses the messages' commands to an agent. `read` alone then asks the agent's own tool, which gives what its
  rules allow.
- `save` prints the path of each file it wrote. A `<file>` is its name, or its number in the message. It writes over
  nothing: a name that is taken gets a number, as in `lease (2).pdf`. Only the person may read a saved file, `ur` opens
  none, and it says which can run code or is another kind of file than its name says.
- `save` marks each file as one from the internet, as the apps do, so that Windows and macOS warn before it opens. Where
  the disk keeps no such mark, the file stays and `ur` says so.
- `search` is `ur search` held to mail. It withholds sign-in mail by the person's own switch, as `ur search` does.
- `send` and `reply` take the text from `--file`, or from stdin, typed or piped. They ask on /dev/tty, naming everybody
  who gets it. Where `ur` can send outside the network, such a message waits for an approval; `ur` waits with it, the
  message goes out once it is given, and Ctrl-C takes it back. A recipient that got nothing makes the command exit 1. A
  message to the internet that no computer has sent yet is shown as not sent.
- `reply` goes to the message's Reply-To, else to its sender, from the address it arrived at, quotes it and names it and
  the messages before it (In-Reply-To, References), so that the answer lands in the same conversation. Where the
  Reply-To isn't the sender's own address, the question names both first: "The sender is X, but asks for answers at Y."
  Mail to a category can't be answered: an answer from another address would tell its sender who the person is.
- `--attach` adds a file, up to 50 and 35 MB in all, as the apps do. The question names each, and nothing is copied to the
  daemon before the yes. A message with a file needs no text.
- `forward` goes from the address the message arrived at, and from the person's own where that is a category's. Its own files
  stay behind, which `ur` says: `save` and `--attach` take them along.
- `delete` and `mark` ask nothing, since each can be taken back, but like every change they need a terminal.
- `codes` leaves out the codes that a login makes itself, which `ur burner password --code` shows after an unlock.
- `unsubscribe` asks on /dev/tty, and only where the message is a list's. The request waits for the person's approval as
  one from an app does (kind 30). It blocks nobody: `block --unsubscribe` does both.
- `block` asks on /dev/tty. If the card of the sender changes before the answer, nobody is blocked. The apps' review of
  many senders at once has no command.

## ur burner: a login's life (§15.8, §15.9; DESIGN-UI.md B7)

```
ur burner logins [--json] [--network=<net>]
ur burner password <login> --new [--length=<n>] [--network=<net>]
ur burner rotate <burner> [--stop-now] [--network=<net>]
ur burner done <login> [--network=<net>]
ur burner trash [--json] [--network=<net>]
ur burner put-back <login> [--network=<net>]
ur burner browsers [--network=<net>]
ur burner browsers (allow | refuse) <number> [--network=<net>]
ur burner browsers remove <browser> [--network=<net>]
```

- They call the daemon methods the apps call, so what a person may see and change is decided there.
- `logins` says which of password, code, notes and passkey a login holds, and never a value.
- `password --new` asks on /dev/tty, saves a drawn password and shows it on the terminal alone. The old one goes into the
  login's notes with the day. Changing it at the site stays the person's to do, which `ur` says.
- `rotate` gives a category a new address. The old one receives for a while longer, or with `--stop-now` bounces at once.
  A new address may wait for an approval, as `create`'s does.
- `done` shows what it will do before it asks: leave the site's lists, burn the address where no other login uses it, and
  put the login in Trash. It is done after the computer's unlock. A step that failed makes the command exit 1, and running
  it again goes on with it. The account at the site stays, which `ur` says.
- `put-back` takes a login out of Trash by its id, name or address. An address that was burned stays burned.

`ur burner create` asks for an approval that it waits for on its own terminal, as `ur id create` does.

## ur go run (DESIGN-THIRD-PASS CO-180)

- The folder's repo is found in the clone's own files, a linked work tree's too, so no git is needed on the computer.

## ur harness settings (DESIGN-UI.md A1; owner decision 1430)

```text
ur harness settings [--when-busy=<choice>] [--hedge=<choice>] [--deadline-minutes=<n>] [--proposal-minutes=<n>]
                    [--first-pass=<on_or_off>] [--digest=<day_and_time>] [--network=<net>]
```

- With no option it shows how the person's agents run: what a new one does while another is busy, whether models hedge,
  the minutes, the first pass, the weekly digest and the default mentor, with the command for the mentor and for the
  instructions.
- A change is shown as before and after and asked on /dev/tty. A setting that changed on another device meanwhile is
  refused, and what was already saved is said.

## ur harness plan (DESIGN-UI.md T25)

```text
ur harness plan <agent>                               the goal, and the steps under First pass and Later, numbered
ur harness plan <agent> move <step> [--before=<step>] change the order of what comes later; alone, to the end
ur harness plan <agent> back <step>                   move a step that was cut back into the first pass
```

- A step goes by the number shown or by its id. The change is asked on /dev/tty after the plan is shown, and names the
  revision that was shown, so a plan that changed meanwhile isn't touched. Without a terminal it shows nothing.

## ur harness jobs and queued (DESIGN-UI.md T25)

```text
ur harness jobs <agent> [--json]                      the agent's jobs, each with its id
ur harness jobs <agent> stop <job>                    stops that job alone; the run goes on
ur harness queued <agent> [--json]                    the messages that the agent hasn't been given
ur harness queued <agent> back <message>              takes one of the person's own back, and prints its text
```

- In the console: `/jobs`, `/stop <job>`, `/queued` and `/back [message]`, whose text is in the composer again. A
  message that the agent was given already says so. For the person alone: an agent's shell is refused.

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
- An install that stopped before its end, killed or on a full disk, is put back first. `ur install` writes what each
  file was before it writes any of them, under `<state>/harness/installs`, 0600 in a 0700 folder, and deletes that once
  its seal is on disk. `ur uninstall` lists the files, asks `Put this back?`, and makes each as it was, with its mode; a
  link stays a link. A file changed since stays, and is named. The grant that a stopped `--gateway` install made is
  revoked; until ur can be reached it stays named. The daemon's unit goes in after the files. With nothing else
  installed that is all; otherwise the removal goes on.
- A second `ur install` lists the same and asks `Put this back, then go on with the install?`, whichever harness it is
  for. Without a terminal it stops, with `--yes` too, and names `ur uninstall <harness> --yes`, which puts it back.
  Below an agent's program neither command does (decision 1171). `ur doctor` names the files, never what they hold.
- A record that does not read stops both commands for its own harness and project alone. They name the file and say to
  update ur, where a newer one wrote it, or to check the files and delete it. Of a project whose folder is gone only
  the record goes.
- This release removes a Codex user install whole, one whose first write ur recorded. Another harness, a project
  install, an install made before ur recorded its first writes, and an install that holds the gateway (the refusal
  names `ur uninstall <harness> --gateway` to run first) are refused by name with nothing written, until the
  whole-uninstall plan covers them. `ur uninstall` with no name, `--all`, `--yes` and `--dry-run` are
  DESIGN-COMPUTE §38.13's (second-pass entry 8) and not built.

## ur acl: rules, groups and a team's own roles (§7.5, §8.4 to §8.8; owner decisions 1286, 1290)

```text
ur acl show [--network=<name>]          the rules in force, each with the id that names it, and who holds which role
ur acl show --file [--network=<name>]   the policy file, byte for byte, to edit and save by `ur acl push`
ur acl start [--network=<name>]         the rules a new team starts with, on a network that has none
ur acl rule add --src=<who>... --dst=<what>... --allow=<act>... [--ports=<ports>]... [--via=<who>]...
                [--expires=<time>] [--note=<text>] [--network=<name>]
                                        a rule: whoever --src names may do --allow on --dst
ur acl rule ask --src=<who>... --dst=<what>... --allow=<act>... --approver=<who>... [--approvers=<count>]
                [--max-expiry=<duration>] [--note=<text>] [--network=<name>]
                                        a rule by which they may ask for it, and --approver decides
ur acl rule set <rule> [the same options]
                                        other values for a rule
ur acl rule remove <rule>
ur acl group add <group> [<email>...]   people into a group, made if there is none of that name
ur acl group remove <group> [<email>...]
                                        people out of a group, or the whole group with nobody named
ur acl role [list]                      the roles, and how many people and devices hold each
ur acl role show <role>                 one role: its people, devices with the key that let each in, addresses, rules and
                                        rights
ur acl role add <name> [--group=<group>] [--tag=<tag>] [--range=<range>]
ur acl role rename <role> <name>
ur acl role range <role> <range>        its addresses: 22 for the next free range of that size, 16.0/22, or none
ur acl role remove <role>
ur acl role rights <role> [--right=<right>]... [--member=<who>]... [--none]
                                        what the role's people may manage in the team, and who of them has it
ur acl unlock [on|off]                  whether a person may approve a request of an agent on their own computer with that
                                        computer's unlock (owner decision 1151); off counts for requests that are open too
```

- The words are the policy file's own (§8.4, §8.5). An option can be given more than once, or once with commas. In `set` an
  option takes the place of all of that part, one that isn't there leaves its part alone, and `none` ends `--ports`, `--via`,
  `--expires` and `--note`.
- A rule is named by the rule_id that `ur acl show` prints, or by the id its writer gave it. A rule_id follows from what the
  rule says, so a rule that somebody changed meanwhile isn't found.
- Each change is an edit of the policy in force: every other byte of it stays, comments too. `ur` shows what changes in the
  document, whom it lets in and whom it shuts out, and what to think of twice. It asks on /dev/tty, first for each warning
  that takes a yes of its own, then for the change. It saves by the digest of what it showed, with one signature by an
  Owner, Admin or Network admin. `ur acl push` shows the same for a whole file.
- Nothing is saved while a test of the policy fails or the policy names somebody who left. `ur` offers to take such people
  out of the rules. A person whom the rules name for the first time is looked up in the team's member list, by a yes in the
  browser.
- An own role is a name over a group and a tag. `add` makes the ones it names if they aren't there, and with neither named
  a group by the role's name. `remove` leaves the group, its people, the tag and the rules. A name that people could take
  for another role's is refused, and where two look alike only the id names one.
- Being in a role's group gives its access, never a right. Rights are a statement of the team's Owners and Admins, with as
  many signatures as a change of the admins takes, and nobody gives one to themselves or one that their built-in role
  lacks. The rights are `read`, `policy`, `devices`, `people`, `keys` and `billing`, the last given by an Owner alone. `read`
  comes with each of the others. `rights` with neither option only shows them.
- The people of a change of rights are named by the server's member list, not by the access rules, since whoever edits those
  could put another person's address on themselves. Where the two differ for somebody who gains, nothing is signed. The
  question shows each person's address, member_id, role and devices, and what they gain and lose.
- A team made before this release turns own roles on first: `ur admin settings --feature=team_roles`.
- With one Owner only, `show` says that nobody can name another once that person has lost every device and has no recovery
  key, and how to name a second.
- `show --file` needs a computer that may save the rules. On a terminal it leaves out what a terminal would act on, so an
  edited copy comes from `ur acl show --file > policy.hujson`.
- The member list is of the network that the person signs in to in the browser. `ur` can't choose it, and says so where the
  people it lists aren't in the network whose rules change.
- The daemon refuses every save and signature under an agent's shell, and no MCP tool reaches any of it. Neither is an agent
  told who reaches what.

## ur admin settings (§7.9)

ServiceSettings' Settings fields, each network-wide and signed by an Owner's or Admin's device (owner decisions 302
and 305; QD-204). §7.9 names no command; this one is the owner's answer to question
service-settings-7-9-admin-settings-command (QD-1131), in the shape `ur admin directory` has.

```text
ur admin settings [--network=<name>]    the three as this device honors them, and the authorization features
ur admin settings [--mail-strict=on|off] [--record-cost=on|off] [--record-required=on|off] [--go-apps=on|off] [--direct-links=on|off] [--network=<name>]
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
- `--direct-links` is on until an Owner or Admin turns it off: two devices of the network reach each other directly
  where they can, faster and off the relays, which shows each one's internet address to the other. Off, everything
  between them goes through relays, from each device's next verified base. Never direct, whatever it says: a guest, a
  device of another network, and an exit that a model's calls leave by.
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

## ur timezone (DESIGN-COMPUTE §31.5; CO-265)

The one zone that a network's times are shown in, on all of its devices, in its enclaves and for a whole Team.

```text
ur timezone [--network=<name>]          which one it is, whose, and since when
ur timezone <name> [--network=<name>]   set it, after a yes on /dev/tty
```

- A name is taken in any letters and with a space for its `_`: `ur timezone america/new york`. One that is no zone's asks
  nothing and names the near ones: `there is no such time zone: "Chicago". Did you mean America/Chicago?`
- An Owner or Admin sets it, on a device of their own. The question says what time it is there now. The daemon refuses a call
  that a person did not confirm, and one with a harness among its caller's ancestors.
- Where the network has none, or one that this version of `ur` doesn't know, it says so beside the device's own, which stands
  in.
- `ur bash` and `ur calc` at a terminal have the same zone. They ask the daemon only for a script or a formula that shows a
  time, and take the device's own where it doesn't answer within 10 seconds.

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

## ur admin mail disable, enable (§15.15)

Mail off for the whole network, where `ur mail disable` turns it off on this device alone (owner decision 1166), and on
again (owner decision 1257).

```text
ur admin mail disable [--network=<name>] [--device]
                                        POST /mail/disable, after a yes on /dev/tty and in the browser
ur admin mail enable [--network=<name>] [--device]
                                        POST /mail/enable-again, after the same two
```

- The question says what stops: mail to every address is refused, codes with it, while the addresses and the saved mail
  stay. It names the custom domains, whose MX records only their owner can take out of their DNS.
- The daemon refuses a caller with a harness process among its ancestors before anything is asked. The server takes the
  command only from a person: a personal network's owner, or a Team's Owner or Admin.
- Afterwards the daemon reads the network's status again, so this device stops or starts receiving at once. Where that
  status hasn't changed, the browser approved the command for another network, and `ur` says so.
- While that off stands, `ur mail enable` and `ur mail address add` turn nothing on, on any device: they say that an
  Owner or Admin turned mail off, and `ur mail status` says it too. The very first time stays `ur mail enable`'s.

## ur approve on a computer in several networks (§5.8)

A person's own network and a Team's, for one. An approval's id doesn't say its network, so `ur approve` asks each one.

- The list has a line `network <id>` and what waits there, "nothing waits for this device's decision" included. A network
  that can't be asked is told on stderr, and the others list.
- `ur approve <id>`, `cancel`, `device` and a revocation proposal's id go to the network that holds them, and the
  question starts with `In network <id>:`. So does an approval that another command of `ur` asks for on its own terminal.
- With one network nothing names it, as before.

## ur approvals lasting, ur approvals take-back (§16.6; owner decision 1277)

Everything the person approved for longer than one time, on any of their devices. The apps' page Lasting approvals.

```text
ur approvals lasting [--json] [--network=<net>]       approvals.standing
ur approvals take-back <id> [--network=<net>]         approvals.take_back, after a yes on /dev/tty
```

- Each approval, the newest first: what it is and for what, the device, on which device and when it was approved, when it
  ends, and the whole command that takes it back. Where this device can't, the line says where it can be done instead.
  Those taken back follow under "No longer allowed".
- "Nothing is allowed for longer than one time" only when every kind was read. Otherwise the list says that it isn't
  complete.
- The take-back shows the approval and what its end means before it asks. One that ended meanwhile is no failure: "this
  had already ended".
- The daemon refuses both to a caller with a harness process among its ancestors.

## A network that needs a newer version (owner decision 1264; DESIGN-UI.md D-UI-153)

"this network needs a newer version of URnetwork: ur update", or "update the URnetwork app" where the app runs the
daemon. It stays as long as the daemon's status says `update_required`, and closes nothing.

- `ur status`: a line `version:` under the network. `ur doctor`: a finding.
- `ur harness`: a line of its own above the pills, read again with the open threads.
- Every other command: once on stderr after its work, and only where stdout is a terminal, so no script and no agent
  reads it. It asks a daemon that runs and starts none.

## ur admin members --after (§7.5, §7.8)

```text
ur admin members [list] [--after=<member_id>] [--device]
                                        a page of the team's members: the first, or the one past <member_id>
```

- One command a page (QD-1162): the page's admin token covers no query, so `--after` rides in the command's signed body,
  and each page takes its own consent in the browser. `ur acl push` reads pages the same way while a member its policy
  names is on none read yet, at most `AclMemberPageCount` (8), and sends no email of the policy's in any of them.

## ur admin members role and ur admin changes (§7.5, §7.9; owner decision 1286)

```text
ur admin members role <member> <role> [--network=<name>] [--device]
                                        gives a person another role: owner, admin, network-admin, it-admin,
                                        billing-admin, auditor or member
ur admin changes [list] [--network=<name>]
                                        the changes that wait for another admin: what they do, and who signed
ur admin changes sign <change> [--network=<name>] [--device]
                                        signs one
```

- `<member>` is an address or a member_id. The people of a change, and whoever signed it, are named by the server's member
  list, by a yes in the browser, with their member_id beside it. The access rules have a table of addresses too, which
  whoever edits them can write: a name from there is marked "by the access rules", and none stands in a question that the
  list was read for. The core refuses to give somebody more where the two differ.
- Taking a role away from a member_id needs no list.
- Making or removing an Owner, and giving or taking Billing admin, needs an Owner's signature among the others.
- `ur` shows what changes, the person's devices and how many admins must sign, and asks on /dev/tty. The daemon asks for the
  person's unlock where the network's log does, and signs only what was shown.
- A change that takes more than one admin waits 3 days at the most. A later change of the admins takes its place.
- A change that this `ur` can't put in words isn't signed. One of a device is signed by `ur approve`.

## ur admin group-roles (§7.5, §7.6; DESIGN-UI TM8)

```text
ur admin group-roles [list] [--network=<name>]
                                        the groups at the team's sign-in provider, the role each stands for, who waits
                                        for one, and who left a group and still has its role
ur admin group-roles follow <role> <group> [--network=<name>]
                                        the role follows the group from then on
ur admin group-roles unfollow <role> [--network=<name>]
                                        it follows none any more; whoever has it keeps it
ur admin group-roles give (--all | <person>...) [--lose-inboxes] [--network=<name>]
                                        gives the people named the role of their group
ur admin group-roles take <person>... [--lose-inboxes] [--network=<name>]
                                        takes it from somebody who left, where that takes a person's word
```

- `<role>` is a role's name or an own role's id, `<group>` the provider's name for it or the access rules', and `<person>`
  an address or a member_id. Owner follows no group.
- Nobody gets a role by a group alone, since what the provider says comes through the server. Each person is named with
  their member_id and devices before the question on /dev/tty.
- Whoever leaves the group loses the role by themselves, with no command. `take` is for an Admin without whom the team
  would ask fewer signatures.
- A change may be several steps: the access rules, then what is signed. Each is planned again just before it is made, and
  the first that isn't as it was shown ends it. What was made stays, and the list shows what is left.
- A warning of the access rules takes a yes of its own, as with `ur acl`.

## ur admin team (§20.4)

```text
ur admin team [--device]                the plan, its seats and how many wait for one, or what a plan costs
ur admin team create [--year] [--seats=<seats>]
                                        makes this network a team: sign-in, price, a yes, the payment page, and on once
                                        it is paid
ur admin team buy [--year] [--seats=<seats>] [--device]
                                        the price, then the payment page's link
ur admin team seats <seats> [--device]  what the change costs, a question on /dev/tty, then the change
```

- Each server command takes its own agreement in the browser, so `seats` asks for two: one to read the price, one to
  change the seats. `<seats>` is all that the team is to have, not how many to add.
- `create` signs the network's owner in on /dev/tty for this command, as `ur account` does: the server takes that act
  from a signed-in Owner alone, never from an admin token, since it is made once and for good. The person reads the price,
  what becomes of their Pro and that the network stays a team, says yes, and the network is a team. `ur` prints and opens
  the payment page, takes no card itself, and goes on once the plan is on. Ctrl-C ends the wait alone. Run again, it goes
  on with a team that has no plan yet. A network that can't buy a plan is not made a team.
- `ur admin team` says how much storage with URnetwork the paid seats include, and `seats` with fewer seats from when on it
  is less (owner decision 1341).
- `buy` charges nothing: a person pays on the payment page. An answer that names no price gives no link.
- A team that nobody has paid for takes no first device: `ur login` and `ur connect --token` say so and name `buy`, which
  needs no device on this computer.
- `seats` sends the quote's own words back, so the server charges the amount the person read or refuses.
- The sentences are the apps' own. A command whose answer was lost isn't sent again by itself, since the seats may have
  changed: it says to read `ur admin team` first.

## ur threads: "Nothing left behind" (DESIGN-UI.md T1; owner decision 1273)

A person may wipe the computer on this word, so `ur threads`, `/threads` and the full screen's pill say it only where three
things were read and none is there: open threads, folders of sessions with unsaved work on this computer, and messages that a
run would send and that wait for the person's yes. Otherwise a line names what there is, or what couldn't be read, with the
command that shows it: `ur threads unsaved` or `ur approve`. An agent's shell is told of neither, and never that nothing is
left. `ur status` names unsaved work under each network and never says that there is none.

- The weekly summary that `ur harness settings --digest` turns on is one line above the list, here and in the full screen:
  "Since the last weekly summary: 2 new, 1 waiting for over a week". It counts what is still open, names nothing,
  and is settled once a person saw it.

## Programs that finished (DESIGN-UI.md Q-UI-99; owner decision 1430)

"program Digest finished: its goal is done", "… stopped", "… failed", and of a schedule that a run of it failed or that
it is paused.

- After any command at a terminal, on stderr, and in `ur status` as `programs:`. Nothing starts a daemon to ask.
- The app tells it first where it runs. A notice is settled once it was said. A script and an agent's program read and
  settle none, and a reason that this ur has no words for waits for one that has.

## ur program ls: a schedule that waits (DESIGN-COMPUTE §29.10; owner decision 1256)

A schedule that stopped until the person changes something has a line of its own below its program, in `ls` and `show`: why it
waits, in the apps' words, and the whole command that sets it again, with its times, zone and device. The command shows the
schedule and asks before anything changes. One that goes on says what became of its last run where that failed or was skipped.
`--json` keeps the core's own words (`waits_on`, `last_reason`, `last_outcome`).

## ur import: one skill that runs (DESIGN-COMPUTE §43.17)

```text
ur import stop <import> [--json] [--network=<net>]
ur import retry <import> [--json] [--network=<net>]
                                    sets it up again after a step failed
ur import raise <import> <usd> [--json] [--network=<net>]
                                    raises this month's limit, once it is used up
ur import pull <import> [--branch=<branch>] [--json] [--network=<net>]
                                    opens the pull request it proposes
```

- They are the acts of the import's page in the apps. `ur import show` names those that can be done now, with what was spent
  this month, the skill's commands and why its setup stopped.
- Each asks on /dev/tty and sends the review the daemon gave for that one act, so nothing is done that changed since. `pull`
  first shows the whole request: where it goes, its title, text, commits and files.
- A raise that waits for approval changes nothing yet. The same command raises the limit once it is approved.

## ur admin auth-keys (§7.8; owner decision 1430)

```text
ur admin auth-keys [list] [--network=<net>]
                                        the keys that bring devices in: every one for an Owner or Admin, else one's own
ur admin auth-keys create [--expires=<duration>] [--uses=<uses>] [--ephemeral] [--name=<name>]
                          [--role=<role> | --tag=<tag>] [--pre-approved] [--network=<net>]
                                        a key for `ur connect --token`: a day and one device, unless it says more
ur admin auth-keys revoke <auth_key_id> [--network=<net>]
```

- The person signs in on /dev/tty as for `ur account`, since the server lets the one-command admin token make a key and
  neither list nor end one.
- `create` says who can use the key and until when, and asks. The key is shown once, on the terminal alone. A device that
  it brings in still waits for approval. `revoke` ends a key; the devices that it brought in stay.
- `--role` and `--tag` make the key's devices a role's or a tag's, not a person's. The person has to own the tag.
  `--pre-approved` lets them in without a question. This device signs that, for as many devices and as long as the key says,
  once the person confirmed it with their approval key or, on a computer without one, unlocked the computer for it.
  `revoke` ends it first. A network whose storage is on one device has none.
- `--name` is what the key is called in the network's encrypted config. The server doesn't know it. The list shows the
  names, and how many devices each key still lets in, where `ur` runs on a device of that network. `ur devices` says of
  each device what let it in: another device of the same person, somebody of the Team, or a key by its name, its maker and
  its role. `ur acl role show` says it of a role's servers.

## ur admin idp (§7.6)

```text
ur admin idp [list] [--device]          the Team's identity providers, which one is used, and who is left outside
ur admin idp add --issuer=<issuer> --client-id=<client_id> [--client-auth=<client_auth>] [--device]
ur admin idp secret <idp_id> [--device]
                                        a new client secret
ur admin idp remove <idp_id> [--device]
ur admin idp key [make|new] [--device]  the key that a private_key_jwt provider checks sign-ins with, and its address
ur admin idp key use <key_id> [--device]
                                        the new key takes over
ur admin idp require (on|off) [--device]
                                        whether the Team takes its provider's sign-ins alone
ur admin idp readmit <member> --network=<name>
                                        somebody back in to that Team whom a removed provider left outside
ur admin idp repair [--network=<name>]  an Owner whom the provider keeps out: what can be repaired
ur admin idp repair (secret|remove) [<idp_id>] [--network=<name>]
ur admin idp repair require off [--network=<name>]
```

- The first seven are each one command that the person reads and agrees to in the browser, or with `--device` by its code.
  The changes are an Owner's alone; an Admin may list. `ur` says on /dev/tty what a change does and asks first, and
  refuses a change that an agent's program asks for.
- A client secret is typed on /dev/tty and never shown. The command that the person agrees to holds a commitment to it, and
  the secret follows once they agreed.
- `key` prints the key address, and each key with its id, how it stands and its public half as text. The server keeps the
  private half. `make` makes the first key, which `ur admin idp add` needs before it adds a `private_key_jwt` provider.
  `new` makes the next one beside the one in use, and `key use` switches once the provider has it. The old one stays
  readable for a day.
- `require on` works once that Owner signed in through the provider themselves within seven days.
- `remove` says whom it leaves outside. `readmit` lets one of them back in, by address or id: an Owner or an Admin signs in
  on /dev/tty, reads who comes back to which Team, and says yes. While the Team still takes only another provider's
  sign-in, that is done in an app or on ur.io, since the terminal's own sign-in is refused.
- `repair` is for the Owner of a Team that takes its provider's sign-in alone while the provider doesn't work. They sign in
  their own way on /dev/tty. The server refuses that and lets them do these three things, each once, for ten minutes; a
  removal and `require off` only while no other Owner can sign in. `ur` keeps nothing of it. `--network` names the Team
  where it isn't the person's own network.

## ur team leave and ur team delete (§7.5; owner decisions 1430, 1431, 1435)

```text
ur team leave <team> [--network=<net>] [--device]
ur team delete <team>
```

- `<team>` is the Team's exact name. The person reads on /dev/tty what ends and what stays, says yes, and agrees once more
  in the browser, or with `--device` by its code. Every role may leave; the server refuses the last Owner, and an Owner or
  Admin without whom too few are left to sign.
- `ur` says neither that keys changed nor that files are gone: an admin's device confirms the end later.
- `delete` is an Owner's alone. They sign in on /dev/tty, read what the apps say, and type the Team's name; there is no
  `--yes`. Once the server said that the Team is gone, this computer erases what it keeps of it. A subscription in the App
  Store has to be cancelled first, which the server says.

## ur admin public-address (§12.5)

```text
ur admin public-address [list]          the network's public address, and those that end, each with when
ur admin public-address claim           takes the network's name as its public address, or changes it to that
ur admin public-address give-back       gives it back for good
```

- An Owner or Admin signs in on /dev/tty. An address given back, or that another took the place of, answers for 90 days
  and is nobody's ever again, this network's included. It is named before the yes.

## ur admin domain-mail (§15.9.1, §12.8; owner decision 1430)

```text
ur admin domain-mail <domain>           a verified domain takes the network's mail
```

- An Owner or Admin signs in on /dev/tty for this command. They read what the host `mta-sts.<domain>` allows URnetwork and
  say yes once. Then `ur` opens the DNS host's own page of consent where it has one, or prints the records to set, a line
  for each value. It changes nothing at the DNS host; `ur mail records --check` looks whether they arrived.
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
ur support erase <id> [--network=<net>]
                                        the network's own copy too, for good, once the service deleted the item; after a
                                        yes on /dev/tty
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

## ur repo (§11.11, "A new repository")

A person's own git repositories in URnetwork, by name (owner decision 1176). The apps' Storage page has the same two.

```text
ur repo create <name> [--team] [--json] [--network=<net>]
                                        makes one, and prints its address, the line that clones it and the two that
                                        send a repository the person has already
ur repo ls [--json] [--network=<net>]   each by name: its address, what holds of it and when it was made
```

- Typing `create` is the person's yes, so it asks nothing. An agent's program is refused.
- The same name again finishes a repository whose making was cut short, and says `finished`; it never makes a second.
  A name that is taken is refused with the address of the repository that has it.
- `--team` shows it in the team's directory, where teammates can ask for access. It gives nobody access.
- `ls` says which one isn't finished and on which device it is being made, which ones this device can only read or
  can't open, and which the team sees. One without a name shows its id.
- The address and the folder name to clone into are the daemon's. An address holds the repository's id, never its
  name.

## ur jj (DESIGN-COMPUTE.md §52.3)

Stock jj on a ur:// repo. jj pushes and fetches through git, so it needs nothing of ur's but to know who it commits as.

```text
ur jj setup [<dir>] [--network=<net>] [--agent=<label>] [--json]
                                        in the jj repository <dir> is in, the working directory's when none is given,
                                        sets user.name, user.email and templates.git_push_bookmark, then restates the
                                        committer of the changes no remote holds
ur mount add <dir> --repo=<repo_id> [--agent=<label>] --jj
                                        mounts the repo and makes <dir> a new clone of it with jj beside git, set up
                                        the same way
```

- The settings go in jj's own config for that one repository. `snapshot.auto-track` stays as the person has it, in an
  agents' enclave too, so jj takes each new file that `.gitignore` doesn't name: look at `jj status` before a push (Q-JJ-5).
- jj keeps the committer a change was made with, and a push of one ur doesn't know is refused, so setup restates those
  too. Their authors, contents and change ids stay, and `jj undo` takes it back. It touches nothing a remote holds.
- The network is the one the repository's ur:// remotes name. `--network` is for a repository with none.
- Setup needs jj on PATH and a git of 2.42 or later, and refuses a repository whose files need git-lfs, which jj
  checks out as pointers. It says so when the jj release is one that hasn't been tested with ur://.
- `--json` answers `dir`, `jj_version`, `git_version`, `settings`, `restated_count` and `untested`, with `network_id`,
  `client_id`, `sidecar_id` and `agent`.
- After it, push with `jj git push -c @`.
- `ur mount add`, with `--jj` or for a clone you have, leaves the pushed history once on this computer: the clone reads it
  from the daemon's store (§52.2) and keeps only what isn't pushed. `ur logout` puts it back into the clone first. A linked
  worktree and a shallow or partial clone keep their own, and `ur mount add` says so. The store knows a clone by its folder:
  after moving one, `git fetch` in it once, or `ur mount add` it again.
- `ur mount add` prints the repository's `ur://` address, which git clones from and pushes to, and the folder the daemon
  keeps it in, which git on this computer can read but not push to. ur runs no http or ssh server for it yet, so it
  prints no host key, and `git-credential-ur` gives git nothing.

## ur git-host (DESIGN-THIRD-PASS entry 6; CO-191)

```text
ur git-host                           the name on the agents' commits, SSH keys, hosts and allowed repositories
ur git-host name <name> <email>       the name and address on the agents' commits
ur git-host key add [--name=<name>] [--from=<file>] [--replaces=<key>]
                                      a new key, or one of the person's from a file, for all their devices
ur git-host key rm <key>              takes a key, by id or name, from all of them
ur git-host add <host> [--own-connection]
                                      shows the key the host shows, and keeps it once the person compared it
ur git-host rm <host>
ur git-host allow <address> [--key=<key>]
                                      lets agents read a repository without asking. Each push still asks
ur git-host disallow <repository>
```

- Each takes `--network=<net>`. All but the list ask on /dev/tty and are refused to an agent's program.
- `key add` prints the public line and each host's page for it. A private key comes from its file alone and its passphrase
  from the terminal, never as an argument.
- `add` on a host whose key changed is refused: the person removes the host first, after asking who runs it.
- A host whose git port only the device's own connection reaches takes `--own-connection`, which says first that the host
  may then see this device's own internet address.

## ur status: a network's storage (DESIGN.md 11.6, 11.7, 11.13)

```text
coverage:   repo <id> <how whole this device's mirror of it is, or none>
unmirrored: repo <id> (<kind>): no indexer designated for mirror keeps it
unmirrored: network <id>: no indexer is designated for mirror, so a site loss loses what no device holds
indexer:    <sidecar_id> (<scope> scope): services <names>; newest sign <time>, or no sign of it held
path epoch: repo <id> ref <id>: path epoch <cur> -> <due>, due <time> (<class>): <state>
versionless <network>: counted <time>, in each repo's main ref
not open:   the storage on this computer: <why>
```

- The storage is counted when `ur status` asks, in the background, and the count stands for six hours. Until the first one
  is made the line says so. The index's share, under the network's own line, comes from the same count.
- The counted lines name a person's files, so an agent's shell gets none of them.
- `path epoch:` appears only while a ref's names wait for new keys, and names the refs this computer has read.
- `not open:` appears here and in `ur storage status`, only while this computer is to hold the storage and can't open it.
