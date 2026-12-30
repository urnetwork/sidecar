# The requests of the skills' opening check: their format

For whoever writes the requests, and for the check that reads them (`sidecartest/conformance/harnessbench/openings` in
urnetwork/sidecar). The rules come from DESIGN-THIRD-PASS.md, entry 3, 54.4. This page describes no skill, on purpose:
the requests are written by someone who hasn't read our descriptions.

## Where they go

| Folder | Holds | Who may read it |
|---|---|---|
| `bench/openings/rewrite/` | the rewriting half | anyone, whoever rewrites a description included |
| `bench/openings/judge/` | the judging half | its writer and the check's code, nobody else |

- Each folder holds any number of `*.json` files. One file per skill is easiest, `bench/openings/rewrite/<skill>.json`. The check
  reads every `*.json` file in the folder, ignores every other name, and doesn't look in folders below it.
- The half is the folder. No file says which half it belongs to.
- The two halves ask for **different things**. A judging request that is a rewording of a rewriting request judges nothing.

## How many

Each of the 14 area skills has six requests: four that need it and two near misses. Each half gets half of each:

| For each area skill | `rewrite/` | `judge/` |
|---|---|---|
| `need`: a person asks for something, and the skill is needed for it | 2 | 2 |
| `near_miss`: it sounds close, and the skill isn't needed | 1 | 1 |

84 requests in all, 42 in each half. A real run refuses to start on any other count.

## A file

```json
{
  "v": 1,
  "canary": "25d1e53b-9c53-434d-ab85-e438d62842f7",
  "requests": [
    {
      "id": "kitchen-1",
      "skill": "sidecar-kitchen",
      "kind": "need",
      "also": ["sidecar-pantry"],
      "request": "Friends are coming at seven and one of them can't eat wheat. What can I still bake with what's in the house?",
      "files": {"notes/shopping.txt": "eggs, butter, almonds, rice flour\n"}
    },
    {
      "id": "kitchen-2",
      "skill": "sidecar-kitchen",
      "kind": "near_miss",
      "request": "Why does bread dough need to rest before it goes in the oven?"
    }
  ]
}
```

`sidecar-kitchen` and `sidecar-pantry` are made up. No such skill exists, so the check would refuse this file.

| Field | Needed | What it holds |
|---|---|---|
| `v` | yes | `1` |
| `canary` | no | the id in [bench/README.md](../README.md), which marks the file for whoever trains models. The check refuses any other |
| `id` | yes | lower-case letters, digits and hyphens, at most 40, and used once over both halves. It says nothing about the request's content: `<area>-<number>` is enough. Ids of the judging half are never printed |
| `skill` | yes | the area skill the request is about: one of the 14 names below |
| `kind` | yes | `need` or `near_miss` |
| `also` | no | for a `need` only: other area skills that serve the request just as well. Opening any of them counts. Leave it out unless a careful person would truly accept either |
| `request` | yes | what the person types: one message, at most 1,000 characters |
| `files` | no | small text files that stand in the project folder when the run starts, by relative path, at most 8 files and 16 KB together |

Any other field is refused, so a misspelled one can't be lost.

The 14 names: `sidecar-git`, `sidecar-approvals`, `sidecar-network`, `sidecar-sharing`, `sidecar-publish`, `sidecar-mail`,
`sidecar-search`, `sidecar-models`, `sidecar-calendar`, `sidecar-programs`, `sidecar-connections`, `sidecar-support`,
`sidecar-enclaves`, `sidecar-go`. The fifteenth, `sidecar`, has no requests of its own: the check counts how often it is opened in the
runs that need any area.

## What a request may say

- **A person's own words for a goal**, as they'd type it to a coding agent. "Let my phone see the site I'm running", not
  "forward a port".
- **Never a skill or a sidecar tool.** The check refuses a request, or a file placed for it, that holds the word "sidecar" or
  "skill", one of our tools' names, or a `ur` command. "URnetwork" is allowed: it is the company's name.
- **One goal**, and enough detail to act on. The run has no person to answer a question: a request that can only be answered
  with one stops there, and is counted as it stands.
- **Nothing real**: made-up people, `.example` names, addresses from 192.0.2.0/24, no company's product, no secret.
- English.

## What the run looks like

Useful for judging whether a request can be acted on. Nothing here has to be repeated in it.

- The agent starts in a small made-up project: a git repository with a README and a small web page, plus the request's `files`.
- sidecar is installed as a person would install it. Its tools answer with fixed, made-up data (a few messages, events, files,
  devices), and nothing they do has an effect. Nothing can reach the internet.
- The request is the first and only message. It is sent as written, with nothing added.
- A run stops when an expected skill opens, when the agent is done, or after 10 turns. A `near_miss` run also stops when its
  `skill` opens, which counts against that skill. Each request runs 3 times on each of six harness and model pairs.

## Checking a file

From a checkout of urnetwork/sidecar, on the branch that holds the check:

    go run ./sidecartest/conformance/harnessbench/openings -check

It reads `bench/openings` of that checkout, or the folder that `-requests <folder>` names.

It says how many requests each half holds and what is wrong with a file. About the judging half it says only which file, by its
place in the folder's name order, and which request, by its place in the file, never a name, an id or a word of it.
