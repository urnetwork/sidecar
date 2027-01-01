# Scope, pins and file coverage

The counts in this chapter refer to the **first survey**. The [subsequent review](changes.md) adds six commits, lists every moved name and gives the combined counts. The lookup tool covers both. In the ledger, `refs` names a branch in the first survey and `latest_refs` in the second. An empty list means that commit had no such name in that survey.

## What was reviewed

I took a read-only snapshot of the sibling repositories on 2027-01-01 UTC, starting at 01:05. This includes local heads, cached origin heads and origin branch names containing `sidecar`. I included the extension found through the build submodules. The 73 recorded names resolve to 63 distinct repository commits across 26 repositories. The integration column uses the remote `sidecar` tip selected at inventory time. Quic-go, OpenWrt, web and skill had no sidecar head in this survey. Quic-go at `1b15d05629cd` was also a local build input. The branch search covered this sibling workspace and its configured origins.

I enumerated each Git tree recursively. The 26 integration trees have **267,247** entries. Counting all 63 trees gives **665,218** entries with repetitions, or **304,892** distinct combinations of repository, path, file mode and object ID. This includes symlinks, generated files, vendored code, tests, historical versions, binary assets and submodule entries. It excludes the contents of untracked files, build products created by this review, and intervening commits that are no longer branch tips. For each gitlink I checked the referenced commit. The linked repository's own sidecar trees have their own rows. I did not recursively treat every dependency's entire history as part of this branch set.

For the 276,955 distinct blob IDs I checked the byte lengths and recomputed Git object IDs. I verified all 85 repository-scoped large-file objects against the sizes and SHA-256 digests in their pointers. The files behind those pointers total 14,779,945,164 bytes. Sensitive objects received integrity checks without disclosure. The review used structural checks, source analysis and targeted manual traces and executions. File inclusion does not guarantee that every statement is correct, every asset renders as intended or every platform has run.

## Integration commits

The last two columns count changes from the merge base with the locally recorded origin/main (or origin/master). A move counts as removal and addition. A dash means no comparable base was established. All entries, including unchanged ones, were in scope. Counts in the third column refer to paths at the selected tip. The fourth includes distinct file versions from the other branch tips in that repository.

| Repository | Integration commit | Entries | All versions | Base | Added or modified | Deleted |
|---|---|---:|---:|---|---:|---:|
| android | `7ca8786d0d43` | 4,144 | 5,504 | `920cfbb918` | 2,933 | 0 |
| apple | `e451a4d2752f` | 2,144 | 2,144 | `d331b4165f` | 1,266 | 0 |
| build | `4d2eaeb81e6f` | 1,851 | 1,999 | `2d3dd6a188` | 200 | 0 |
| config | `13fcde709bce` | 462 | 491 | `adee6de8e9` | 99 | 8 |
| connect | `633ecd8a92be` | 6,177 | 7,636 | `485f17aa19` | 343 | 0 |
| extension | `9558d1f71688` | 327 | 327 | `03c00a7fb0` | 114 | 0 |
| factury | `ca654d6ff75a` | 56,816 | 56,822 | `f00a9b44b2` | 7,140 | 30 |
| glog | `8d898acaf992` | 36 | 36 | `6c0b43c963` | 3 | 1 |
| goidenticons | `e6c79d20b742` | 24 | 24 | `5cba223fd3` | 1 | 0 |
| gvisor | `c7c72a4c9e67` | 2,461 | 2,461 | — | — | — |
| linux | `f354c06fde98` | 1,747 | 1,747 | `bcdba6e7a5` | 1,058 | 4 |
| localizations | `7acbada7e8b7` | 12,452 | 15,236 | `5cba914e8e` | 9,095 | 0 |
| minio | `c8a8d75f9dd2` | 1,424 | 1,457 | — | — | — |
| mmm | `ccc19b583dc4` | 102,985 | 104,055 | `4573b30c2d` | 1,947 | 5 |
| operator-core | `ec21a17f123a` | 40 | 50 | — | — | — |
| proxy | `cf65d5ca9b76` | 132 | 137 | `09b5aa9279` | 9 | 0 |
| sdk | `1c62fa649523` | 5,161 | 8,580 | `c2db870ba0` | 3,847 | 0 |
| server | `1019af9f83db` | 15,140 | 27,096 | `20fe7c6946` | 5,179 | 2 |
| sidecar | `ecd9dbb83495` | 20,481 | 35,212 | `7006e21a5d` | 14,172 | 304 |
| sn | `dead94034c11` | 22,940 | 22,940 | `601d9c0204` | 41 | 0 |
| tests | `aabf8556fb37` | 891 | 986 | `c9e9188229` | 43 | 0 |
| userwireguard | `714ffffdedde` | 65 | 65 | `342f0aa665` | 1 | 0 |
| vault | `c0dfd2193e94` | 5,332 | 5,332 | `d282380055` | 1 | 0 |
| warp | `85db9c8601ab` | 496 | 654 | `8a63940f55` | 130 | 0 |
| windows | `1d2317825af6` | 1,833 | 1,833 | `8521736a3c` | 956 | 1 |
| xops | `a8afcaaf6e99` | 1,686 | 2,068 | `1337e62544` | 279 | 8 |
| **Total** | | **267,247** | **304,892** | | **48,857** | **363** |

## Review methods for every file

[coverage.jsonl](coverage.jsonl) records each full commit, aliases, tree digest, entry count and the check performed for every entry in Git order. A letter followed by a number means that many consecutive files used the method. These are the primary automated checks. Each file has one row position even when it received more checks. A code is a record of work, not a passing grade.

| Code | Versions | What it means |
|---|---:|---|
| `G` | 72,596 | Go parser, function and call inventory, control-flow and resource-use checks |
| `g` | 1 | Go parser could not read a placeholder in xops |
| `T` | 18,747 | Language-specific Tree-sitter syntax tree and source analysis. Grammars can recover with partial trees |
| `t` | 21 | Tree-sitter inspection with a separate parser alert, including legacy HTML and a shell snippet |
| `D` | 31,350 | Documentation structure and local reference review |
| `S` | 141,300 | Format-specific structural checks on text or structured data, including manifests and records |
| `Q` | 225 | Secondary handling of a parser alert, including fragments, streams, templates and alternate encodings |
| `U` | 54 | Unresolved format alert, discussed below |
| `M` | 9,358 | Format-specific structural checks on binary data, including media, fonts and archive metadata |
| `B` | 360 | Other binary object, size and type or header checks only |
| `P` | 5,487 | Protected or opaque data, integrity checks only. Includes all 5,332 vault entries |
| `X` | 22,187 | Other text, shape, encoding and applicable supplemental checks, including outputs and configuration fragments |
| `E` | 2,703 | Empty file |
| `L` | 305 | Symbolic link and target inspection |
| `F` | 160 | Large-file pointer and verification against the local backing object |
| `K` | 38 | Submodule commit reference and object availability |

The 54 unresolved format alerts are 25 JSON, 19 XML and one archive in site research, blog or scratch data, one SN simulation record and eight operations YAML files including an old conflict marker. All were already present at the comparison bases. The separate Go placeholder and shell syntax issue in xops also predate this work. The remaining initial format errors included inputs such as newline-delimited JSON and partial XML. These files should be validated using their consumers before reuse. There is no evidence here that a new Sidecar release parses those inherited records.

### Checking a file locally

From the sidecar repository, the [read-only lookup](coverage.py.txt) uses Python 3 and local Git. It defaults to the sibling layout. It verifies the SHA-256 digest of `git ls-tree -rz` for each requested commit, checks the number of methods and reports the recorded method for an exact path. It does not fetch missing commits. Use `--root` to point at another directory of sibling repositories and `--ref` to select an alias or commit prefix. Omit `--file` for counts.

```sh
python3 peerreview1/coverage.py.txt --repo sidecar --file bash/commands_gzip.go
python3 peerreview1/coverage.py.txt --survey latest --repo sidecar --ref origin/sidecar --file DESIGN.md
python3 peerreview1/coverage.py.txt
```

This checks that a file was represented in the exact tree and identifies its primary method. It does not rerun the parsers, tests or review. A local-only commit or an expired ref may be unavailable on another checkout. The record omits filenames and file contents.

## All branch names

`origin/` is the cached remote-tracking name. When origin advertised a different commit, `live/` records the remote answer without moving that tracking ref. Unprefixed names are local heads. The 36 ancestor trees were inventoried independently. Their superseded behavior is historical. One additional M6 tip includes three test-only changes beyond the integrated source. Its settings test adds a fixture allowance and the CLI relay and support tests flatten subtests. No additional production or design change came from that tip.

| Repository | Commit | Relationship | Entries | Names |
|---|---|---|---:|---|
| android | `7ca8786d0d43` | Integration | 4,144 | `origin/sidecar` |
| android | `2f978450794c` | Ancestor | 2,444 | `origin/ui-parity/sidecar-page`, `ui-parity/sidecar-page` |
| apple | `e451a4d2752f` | Integration | 2,144 | `origin/sidecar` |
| build | `4d2eaeb81e6f` | Integration | 1,851 | `live/sidecar` |
| build | `8103e26423d8` | Ancestor | 1,851 | `origin/sidecar`, `sidecar` |
| build | `a6e3b9a95f6e` | Ancestor | 1,248 | `origin/split1/sidecar-20261213` |
| config | `13fcde709bce` | Integration | 462 | `origin/sidecar` |
| config | `00420d21dd15` | Ancestor | 153 | `origin/split1/sidecar-20261213` |
| connect | `633ecd8a92be` | Integration | 6,177 | `origin/sidecar` |
| connect | `f8eed422ec87` | Ancestor | 6,000 | `ui-parity/w5-sdk-sidecar` |
| connect | `e94f6a0fe79e` | Ancestor | 5,293 | `origin/split1/sidecar-20261213` |
| extension | `9558d1f71688` | Integration | 327 | `origin/sidecar`, `sidecar` |
| factury | `ca654d6ff75a` | Integration | 56,816 | `live/sidecar` |
| factury | `5b74afa2751d` | Ancestor | 56,757 | `origin/sidecar` |
| glog | `8d898acaf992` | Integration | 36 | `origin/sidecar` |
| goidenticons | `e6c79d20b742` | Integration | 24 | `origin/sidecar` |
| gvisor | `c7c72a4c9e67` | Integration | 2,461 | `origin/sidecar` |
| linux | `f354c06fde98` | Integration | 1,747 | `origin/sidecar` |
| localizations | `7acbada7e8b7` | Integration | 12,452 | `origin/sidecar` |
| localizations | `27000965cd0a` | Ancestor | 8,820 | `ui-parity/w5-sdk-sidecar` |
| minio | `c8a8d75f9dd2` | Integration | 1,424 | `origin/sidecar` |
| minio | `1e00ad81ad41` | Ancestor | 1,413 | `sidecar` |
| mmm | `ccc19b583dc4` | Integration | 102,985 | `origin/sidecar` |
| mmm | `275dda7c44bb` | Ancestor | 101,637 | `live/docs/sidecar-plans-1226` |
| operator-core | `ec21a17f123a` | Integration | 40 | `origin/sidecar`, `sidecar` |
| operator-core | `aa40c0efd2d6` | Ancestor | 38 | `origin/split1/sidecar-20261213` |
| proxy | `cf65d5ca9b76` | Integration | 132 | `live/sidecar` |
| proxy | `b670aba4b7bf` | Ancestor | 131 | `origin/sidecar` |
| sdk | `1c62fa649523` | Integration | 5,161 | `origin/sidecar` |
| sdk | `02b3b51f7a75` | Ancestor | 1,357 | `handoff/sidecar-integration-20261205`, `origin/handoff/sidecar-integration-20261205` |
| sdk | `3d49dd8c9cbc` | Ancestor | 1,631 | `integration-recovery/sidecar-20261205` |
| sdk | `89586f380b75` | Ancestor | 1,346 | `sidecar-integration-current` |
| sdk | `6d200cf74582` | Ancestor | 2,475 | `origin/ui-parity/sidecar-page`, `ui-parity/sidecar-page` |
| sdk | `a8ed0b81421c` | Ancestor | 4,119 | `ui-parity/w5-sdk-sidecar` |
| sdk | `284230a715e7` | Ancestor | 1,708 | `origin/split1/sidecar-20261213` |
| server | `1019af9f83db` | Integration | 15,140 | `origin/sidecar` |
| server | `6ae4dfdf67a5` | Ancestor | 16,291 | `handoff/sidecar-integration-20261205`, `origin/handoff/sidecar-integration-20261205` |
| server | `4eccfa58f71a` | Ancestor | 16,003 | `sidecar`, `sidecar-integration-current` |
| server | `9435106c2825` | Ancestor | 13,468 | `sidecar-design-integration` |
| server | `c1cd17340e45` | Ancestor | 16,315 | `temp/server-sidecar-handoff-20261205` |
| server | `bb6dae8aa0ad` | Ancestor | 13,514 | `test/expanded-sidecar-integration` |
| server | `0636d27be026` | Ancestor | 16,130 | `origin/split1/sidecar-20261213` |
| sidecar | `ecd9dbb83495` | Integration | 20,481 | `origin/sidecar` |
| sidecar | `944dbe5ba4b1` | Additional | 20,481 | `local-only/m6-sidecar` |
| sidecar | `e05822d1c012` | Ancestor | 9,121 | `handoff/sidecar-active-20261205` |
| sidecar | `160701370dba` | Ancestor | 9,079 | `handoff/sidecar-integration-20261205`, `origin/handoff/sidecar-integration-20261205` |
| sidecar | `160ad8e79664` | Ancestor | 13,971 | `sidecar` |
| sidecar | `7801cddc81a9` | Ancestor | 8,913 | `sidecar-design-integration` |
| sidecar | `04f215d6c317` | Ancestor | 8,475 | `sidecar-integration` |
| sidecar | `e0c2a5a89abc` | Ancestor | 10,257 | `origin/split1/sidecar-20261213`, `split1/sidecar-20261213` |
| sidecar | `edf35a32344c` | Ancestor | 8,931 | `test/expanded-sidecar-integration` |
| sidecar | `ea684bb9f7c8` | Ancestor | 15,828 | `ui-parity/w5-sdk-sidecar` |
| sn | `dead94034c11` | Integration | 22,940 | `origin/sidecar` |
| tests | `aabf8556fb37` | Integration | 891 | `origin/sidecar` |
| tests | `83fe0a102bf1` | Ancestor | 563 | `sidecar` |
| userwireguard | `714ffffdedde` | Integration | 65 | `origin/sidecar` |
| vault | `c0dfd2193e94` | Integration | 5,332 | `origin/sidecar` |
| warp | `85db9c8601ab` | Integration | 496 | `origin/sidecar` |
| warp | `55302597a7ec` | Ancestor | 470 | `local-only/warp-main-sidecar` |
| warp | `6116601de967` | Ancestor | 334 | `origin/split1/sidecar-20261213` |
| windows | `1d2317825af6` | Integration | 1,833 | `origin/sidecar` |
| xops | `a8afcaaf6e99` | Integration | 1,686 | `origin/sidecar` |
| xops | `1eac2029f758` | Ancestor | 1,406 | `origin/split1/sidecar-20261213` |

## Checks inside packaged files

* **Template distribution.** All twelve versions of the six bundled archives passed their respective release digest and embedded member checks. The two sets each contain the six expected template IDs. The version transition is still problematic. See [R45](release.md#r45).
* **Server performance evidence.** I streamed all 27 historical split files in `server/connect/sim-latency/baseline/` as nine ordered gzip and tar archives. The 771,227,739 compressed bytes matched all nine concatenation hashes in their respective indexes and passed decompression. I read and hashed all 2,994 regular members, totaling 2,384,316,480 bytes, with no duplicate names. Available inventories and result manifests gave separate path, size and SHA-256 comparisons for 2,861 members. Two more matched copies of the evidence manifest alongside the archive. The remaining 131, including 125 from the failed cohort, are covered by whole-archive integrity only. I did not execute the contents or use the archived measurements as current benchmarks.

## Language resources and generated catalogs

The generator check reproduced all **115** outputs in the staged sibling layout. All **287** Node tests passed. I also checked named fields, plural branches and generated placeholders separately from regeneration. The current store has 12,368 YAML definitions with 348,080 forms. The earlier versions with different content add 2,769 definitions with 78,715 forms. `symbol_empty` has deliberately blank text.

| Resource | Forms checked | Follow-up |
|---|---:|---|
| Windows | 328,870 | All 47 keys absent from every non-English file are marked nontranslatable. Another 1,198 keys only have six source languages and one lacks es-419. These 1,199 keys are tagged only for the site. The desktop intentionally emits live keys beyond the tagged list at `localizations/gen/generate.mjs:162–175,220–229`. |
| Linux | 328,485 | Linux and Windows each have three apparent omissions of field 2 in `models_seller_prices`. This is the third field, the count in an Arabic or Hebrew plural form. Both price fields remain. |
| Android | 207,335 | All 29 default-only keys are marked nontranslatable. The earlier Android tree adds a comparison of 83,899 forms. Its 76 default-only keys correspond to 32 nontranslatable definitions and 44 translatable definitions with only English supplied. |
| Apple | 282,641 | 238 apparent omissions of the leading integer occur in explicit one, two or zero forms. Check those plural categories before inferring a missing substitution. |

For Dutch `templates_interval`, a format scan interpreted the literal percent sign and the start of “interval” as a numeric field. The title takes no arguments at `android/app/app/src/main/java/com/bringyour/network/ui/bot/programs/TemplateResultsScreen.kt:360` and `apple/app/network/Main/Sidecar/Bot/Programs/BotTemplateResultsView.swift:349`. Keep a rendered title in the language tests. These are structural and call-site checks. A native speaker still needs to judge meaning and tone, especially in consent and billing text.

## Additional checks on binary files

I checked the ten ELF objects and six Mach-O files in group B for consistency of the header, declared tables, sections and load ranges. The ranges checked fit the objects. I read build metadata where available. See [R51](release.md#r51) for the extra performance runner. I also checked the chunk lengths of both AIFF files and the header, trailer and footer extents of both Parquet samples. These limited checks do not validate the media contents or individual Parquet values.

Both versions of `server/cli/connect/default.pgo` decompress with valid gzip checksums and parse as profile records. The earlier file contains 2,177 sample records. The integration tip contains 79,448. Sample counts alone say nothing about workload representativeness or savings in a release build. Measure the same workload with and without the profile, including the effect on other supported CPUs.

## Additional checks on test data and release records

**Test data.** I checked the grammar, literal types and argument order of 1,698 distinct Go-format data files against the package declarations associated with their branch versions. They comprise 1,692 in Sidecar, five in Server and one in Proxy. In Sidecar, 1,479 matched inline declarations in the corresponding package, 155 used a shared data directory named in the registry and 58 used named helper functions. I checked all six versions of `sidecar/testdata/fuzz/registry.yml` and the directory assignments of 138 additional raw fixtures. No typed data file was left without a matching signature. These checks concern compatibility of stored test inputs. They do not interpret results or run a fuzz campaign.

**Store and release records.** The three build snapshots contain 806 versions of store notes and 110 complete sets of six audience files. I compared the Android text with the base code, offsets 2 and 3, and the latest default in each snapshot against `build/README.md:14–50`. The copies matched. All 110 Linux fragments parsed inside the intended XML description element. Forty-one of them have multiple top-level elements and must be checked as fragments. The eight isolated Python generator tests passed once a local Git identity was supplied for the temporary commits.

| File | Maximum observed characters, excluding the final line break | Project budget |
|---|---:|---:|
| Store metadata | 499 | 500 |
| Android | 499 | 500 |
| Simple | 499 | 500 |
| Apple | 3,997 | 4,000 |
| Windows | 1,495 | 1,500 |

The budgets come from `build/changelogs/README.md:7–14` and `build/all/changelog.py:235–303`. These are checks against the repository's stated budgets. I did not submit anything to a store.

## Runtime resources across snapshots

**Transactional messages.** I parsed all 184 distinct files in `server/controller/email_templates/` across the first seven server commits, covering 730 file occurrences. Each message has a subject, HTML and text. Each layout and body pair defines every named block it invokes. This structural check used Go's template parser without application function lookup. The first integration tree has 43 messages plus 12 optional SMS versions. The later integration tree has an identical directory. On the first tree the real stream, render, sample escaping, links, locale and gift-language cases all passed (`account_email_stream_test.go:63`, `email_templates_test.go:23,344,363`, `mail_template_locale_test.go:29`, `gift_delivery_test.go:131`). No mail was delivered.

**SDK notices.** I compared the entry lists and text maps from `sdk/license.yml` and `license_data.json` at all seven SDK commits. The two representations agreed at each commit. Every entry resolved to a nonempty text, and decompressing the runtime copy reproduced the JSON bytes. All file references in `licenses/extra.yml` resolved to nonempty text in the corresponding tree. At the integration tip I counted 814 entries, 296 runtime texts and 240 explicit file references to 149 texts. The catalog, runtime comparison, freshness and model-name checks in `license_test.go:18,45,127` and `sidecar_license_test.go:15` passed. These checks establish consistency of the supplied data. They do not determine the obligations for a distributed build.

## Evidence stored alongside the implementation

**Archived source.** I passed all 332 distinct `*.go.txt` files through Go's parser. It accepted 331. The initial-generation verifier for cohort 02 in the older server latency baseline stops at line 28. Its sibling `archive-verifier.go.txt` parses. Neither is compiled as part of the current server. In `tests/runner/research/20261105-fast-pageflow/SOURCE-MANIFEST.json`, all 811 entries matched the 299 distinct archived files. Each of the 324 replacement references in the 28 overlay records resolved to one archived file. I treated original host paths as labels.

**Performance history.** Of 185 `outcomes.txt` files in `connect/research/`, 82 end in PASS, 87 in FAIL and 16 have neither as a terminal status. The passing records had no explicit failed-test line and the failing records each carried a failure. Some files record starts without corresponding subtest results. These directories preserve earlier comparisons and rejected experiments. None of their historic results are counted in the [run ledger](trials.tsv).

**Checksums.** I compared manifest entries with the files in their own trees, including Git LFS content identities where appropriate. The handoff bundle, session and supplementary lists in `sidecar/handoff/split1` account for 218 matching entries. The two Linux discovery lists require a correction [described in R57](integration.md#r57). The all-zero label for the sample attestation tarball and the 26 template tool tarballs name fixture or build inputs. Their archives are outside those Git trees. The template image inputs have a separate test at `program_template_image_test.go:22`.

In SN, 164 historical checksum lists ending in `SHA256SUMS` contain 24,129 entries. I matched 20,474, excluded 1,846 absolute paths and could not resolve 1,808 relative names against the manifest directory or repository root. The other entry names the changed README in `sim-testnet/peerreview/evidence/FINAL-2-provisional-recovery-20260916/`. Treat these as records of specific runs, including their then-current sources. There are also separate `.sha256` records for historical jobs and imports. A source listed in an old experiment can legitimately have changed. The reproducible mismatch in the current dependency import has its own [round trip](release.md#r58).

**Operational reports.** I checked grouping and file presence without reproducing report contents. In `factury/crash/android/issues/`, all 1,989 issue directories contained their index, summary and at least one report. The 4,301 report text files comprised 4,299 different Git objects. All 103 iOS text files were under one of the 12 groups with summaries. Counts in a checked-in archive cannot establish crash rates or assign a crash to Sidecar.
