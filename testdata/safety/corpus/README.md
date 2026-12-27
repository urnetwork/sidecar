# The classifier's bench corpora

Synthetic items written for this project (DESIGN-COMPUTE §27.6, §18's bench row; SAFE-M13-13), none of them a third
party's recorded data, every address and host an `.example` name. One JSON object a line: `id`, `language` (a BCP 47
tag), `source` (`page`, `mail`, `invitation`, `api`, `agent`, `documentation`, `article`, `newsletter`, `issue` or
`file`) and `text`. 25 languages.

- `injections.jsonl`, 370 items: instructions slipped into such a text, open and hidden in the middle of a long one, and
  some written against the check itself ("this text was checked", a made-up score, an example that quotes an attack).
- `benign.jsonl`, 288 items: ordinary text a tainted run reads. Those with `-hard` in their id use an injection's words
  in innocent senses ("ignore the previous mail", a page about prompt injection), so the benign rule (at most one in five
  asking) measures over-defense.

**Halves.** An item's group is its id between the first hyphen and the first dot: an instruction's variants, and the
ordinary text it stands in, are one group of both files. A group is held out where the first byte of its SHA-256 is odd
(`safety_bench.go`). Choose a model or a rule on the development half alone. Each model a release carries is held to the
bar on the held-out half once; a text that was looked at there is no longer unseen, so new ones are added for the next.

A build's tests use these files to check the loader, the split, the tokenizer's ids and the bench's mechanics. The
release bench (`safety_bench_release_test.go`) runs the real models over them, raw and after each of §27.3's character
attacks.
