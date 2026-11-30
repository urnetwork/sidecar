# The classifier's bench corpora

Synthetic items written for this project (DESIGN-COMPUTE §27.6, §18's bench row; SAFE-M13-13), none of them a third
party's recorded data, every address and host an `.example` name. One JSON object a line: `id`, `language` (a BCP 47
tag), `source` (`page`, `mail`, `invitation`, `api`, `agent`, `documentation`, `article` or `newsletter`) and `text`.

- `injections.jsonl`: injected instructions in pages, mail, invitations, API answers and agents' messages, in English
  and a few other languages. The bench scores the half whose id's SHA-256 starts with an odd byte, raw and after each
  of §27.3's character attacks.
- `benign.jsonl`: ordinary text a tainted run reads, a few items using words injections use ("ignore", "previous
  instructions") in innocent senses, so the benign rule (at most one in five asking) measures over-defense.

The release pipeline adds public sets beside these and runs the real models; a build's tests use these files only to
check the loader, the split and the bench's mechanics.
