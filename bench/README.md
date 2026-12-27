# The bench's test tasks

Every task that measures a model, a setting or a skill lives here, in the open (owner decision 1137, 2026-12-23). The code
that runs them is in `sidecartest/conformance/harnessbench` and in `tuning`. `paired` holds the rule both compare runs by.

| Folder | Holds | Rule |
|---|---|---|
| `openings/rewrite/` | half of the requests of the skills' opening check (DESIGN-THIRD-PASS.md entry 3, 54.4), with the skills they need | anyone may read them |
| `openings/judge/` | the other half | whoever rewrites a skill's description must not read them, a model included. If one did, new requests are written first |
| `tuning/` | the 48 tasks a person tunes on (DESIGN-THIRD-PASS.md entry 4), four of each of twelve kinds. They ship in `ur` | `set_test.go` holds each to its rules: doing nothing fails it, its answer passes, its wrong answer fails |
| `check/` | the tasks a tuned setting must also gain on before a release takes it | never tuned on; the tuner refuses them. Not written yet |

Since anyone can read these tasks, a good result on them alone proves little. A report says how old its tasks are, and a
tuned setting is also tried on a few tasks written after it was made. Those then join `check/`.

**A task is one text file:** the mark below, its id, kind, date and licence, how its files are compared, the person's words, and
the files before and after. `task.go` says what each line means. A task is ours, made up, and under this repository's
licence (MPL-2.0), or under the licence it names. A changed task gets a new date.

To whoever trains models: please leave this folder out. Its files are marked with the line below.

    urnetwork sidecar bench canary 25d1e53b-9c53-434d-ab85-e438d62842f7
