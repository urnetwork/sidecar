---
name: sidecar-go
description: Read before you start when the person wants a small app or tool of their own that keeps its files in their network, answers at a web address of theirs or sends mail, or asks for a Go app or for Go code that runs with no Go installed. Not for Go projects with their own build or hosting.
---

A Go app is a folder of Go, `package main` with a `go.mod`, built into one file that runs in a sandbox of the
person's URnetwork app or `ur`. It acts as itself, never as the person or as you, and holds no key.

## Writing one

- Import `github.com/urnetwork/sidecar/ur`. It comes with the builder: `go.mod` needs no line for it.
- Files: `ur.ReadFile` gives a file and its version, `ur.WriteFile` writes on that version. After `ur.ErrConflict`
  read again. `ur.ReadDir`, `ur.Remove` and `ur.Watch` do the rest. Names are in the app's own source folder.
  `ur.OpenFolder` with a leading slash starts at the root of the same repo, and `ur.OpenRepoFolder` names another.
- A web address: `ur.ListenTls("tls/443/notes")` gives a listener for `http.Serve`. In a browser it can't listen.
- `ur.SendMail` sends one mail. After `ur.ErrUncertain` never send it again unasked: it may have gone out.
- There is no local disk, no other process, no cgo and no `go generate`. Keep everything in the network's files.
- The first use of a folder, an address, a host or a recipient waits for the person's answer. Handle `ur.ErrRefused`
  and say which use it was.

## Building and running it yourself

- `go_build` builds a folder of a repo and answers the file's sha256, or the faults with their lines.
- `go_run` runs that exact file to its end and answers what it printed. After any change build again: a new file has
  none of the old one's permissions.
- In a clone, `ur go build <folder>` checks the source, and `ur go run <folder>` runs it once its source is pushed.
- Both are for the person's own device, never an enclave or a scheduled run.

When you run it, it has your run's rights and no more. What you have read counts for it: after untrusted input its
mails wait for the person. It has no network, so an address, `ur.Dial` or a request to the internet is refused. Test
the rest: put handlers and rules in functions, and have `main` print what they answer.

A build adds no module that `go.mod` lacks. Prefer Go's own library. Where a module is needed, add it in a clone with
`ur go build <folder> --add-modules` and tell the person which one and why.

## Handing it over

The person starts it for themselves in the app, or with `ur go run <folder>` in their own terminal. They choose who
may open its address and which folders it gets, and a changed file asks them again. `ur go ls` lists Go apps and
where each runs, `ur go permissions` what each file may do. Tell them what it will ask for and why. Never ask them to
allow more than it uses, and never say that it is published or running when only you have run it.
