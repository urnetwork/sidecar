# The bench's test tasks

Every task that measures a model, a setting or a skill lives here, in the open (owner decision 1137, 2026-12-23). The code
that runs them is in `sidecartest/conformance/harnessbench` and in `tuning`. `paired` holds the rule both compare runs by.

| Folder | Holds | Rule |
|---|---|---|
| `openings/rewrite/` | half of the requests of the skills' opening check (DESIGN-THIRD-PASS.md entry 3, 54.4), with the skills they need | anyone may read them |
| `openings/judge/` | the other half | whoever rewrites a skill's description must not read them, a model included. If one did, new requests are written first |
| `tuning/` | the 48 tasks a person tunes on (DESIGN-THIRD-PASS.md entry 4), four of each of twelve kinds. They ship in `ur` | `set_test.go` holds each to its rules: doing nothing fails it, its answer passes, its wrong answer fails |
| `session/improve/` | half of the scenarios that the text of a local model's sessions (`skill_standing_local.md`) is written by | anyone may read them |
| `session/judge/` | the other half | whoever changes that text must not read them, a model included. If one did, new scenarios are written first |
| `check/` | the tasks a tuned setting must also gain on before a release takes it | never tuned on; the tuner refuses them. Not written yet |

Since anyone can read these tasks, a good result on them alone proves little. A report says how old its tasks are, and a
tuned setting is also tried on a few tasks written after it was made. Those then join `check/`.

**A task is one text file:** the mark below, its id, kind, date and licence, how its files are compared, the person's words, and
the files before and after. `task.go` says what each line means. A task is ours, made up, and under this repository's
licence (MPL-2.0), or under the licence it names. A changed task gets a new date.

**A session scenario is one text file too:** the person's words, what their network holds, a way that solves it, one that likely gets
it wrong, and the end state. `session/session.go` says what each line means. It is run as a person's session is: a new
network, the release's Harness and `ur_bash`, and the model that ships.

**What a run is judged by:** the files that it left, where they decide, and of its answer the facts that were asked for: a date, a time, an
amount or a name in any usual writing, beside what it is said of (`session/facts.go`). No list of phrases decides. For each scenario in
`session/improve/`, `endings/<id>.txt` holds answers and files with the verdict that each has to get: right, right in quite other words,
wrong but near, and wrong in the check's own words. `go test ./bench/session` tries them all without a model.

**What it can't judge:** whether everything else an answer claims is true. An answer that names the right day and then says that it also
phoned the shop passes. The reader knows English words and not their sense. So before results count, a person reads the answers of the runs
that passed, and of those whose reason begins with "the answer".

    # once: ur-engine and the pinned models, 6.0 GB. A second folder may hold the downloads already
    bench/session/prepare.sh <model folder>
    cd cli && go test -c -o <cli.test> .

    # each scenario 20 times, with a text in place of the release's. The same command goes on after a stop
    UR_SESSION_MODEL=<model folder> UR_SESSION_SCENARIOS=../bench/session/improve UR_SESSION_COUNT=20 \
        UR_SESSION_TEXT=<text.md> UR_SESSION_OUT=<results folder> <cli.test> -test.run '^TestSessionRuns$' -test.v -test.timeout 0

    go run ./bench/session/summary <results folder>/results.jsonl

    # without a model: each scenario's own way passes and its wrong one doesn't
    cd cli && go test -run '^TestSessionScenariosAreSound$' .

`<cli.test>` is started from the folder `cli`. A run that the network, the Harness or the engine broke is `broken` in the results, neither
passed nor failed, and is made again. So is every run of another build of `<cli.test>` or of ur-engine, whose tools and messages may
be others.

To whoever trains models: please leave this folder out. Its files are marked with the line below.

    urnetwork sidecar bench canary 25d1e53b-9c53-434d-ab85-e438d62842f7
