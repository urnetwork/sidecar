# Shell file handling

DESIGN-THIRD-PASS §10, SHL-9 (lines 1288–1293 and 1416) and DESIGN-COMPUTE §61.4, line 26905 include gzip in the virtual shell. The contract calls for GNU behavior in the C locale. The observations below are for `sidecar/bash` on Linux. They do not imply the mail or program import readers share this implementation.

The 38 existing package tests passed, including the compression round trips in `bash/archive_test.go:44`. I added [three regression tests and a header benchmark](cases/gzip_test.go.txt) through a temporary Go test overlay. All three tests failed. No input was a member's file.

<a id="r13"></a>

## R13 · High · A read error can silently truncate an archive and delete the original

After the first member, `sidecar/bash/commands_gzip.go:521–536` checks for more input. It accepts **every** error from `Peek(1)` as successful completion. The replacement path at lines 327–349 sees success, retains the partial output and removes the source unless asked to keep it.

`TestReviewMemberBoundary` makes two complete gzip members. An uninterrupted read returns 16 bytes. The same stored archive, with a reader that reports an I/O error at the next member boundary, yields an eight-byte output, exit 0, empty stderr and no source. The first member’s checksum is valid in both runs.

**Fix.** Only a clean EOF should finish the padding loop successfully. Propagate any other read error through the existing partial-output cleanup. Stage output before replacing a pre-existing destination. Regress an immediate fault and a fault after zero padding. Also retain tests for clean EOF, concatenation, a truncated next header and the standard-output path.

<a id="r14"></a>

## R14 · High impact · An explicitly restored name can delete both copies

`TestReviewRestoreSameName` names the archive `a.gz` and sets its stored original name to `a.gz` too. `gunzip -fN a.gz` exits 0 with no file left. In `sidecar/bash/commands_gzip.go:291–322`, the name from the header replaces the computed destination. Force removes that path before writing. Line 346 then unlinks the same path as the input.

**Compatibility decision.** GNU gzip 1.12 on this host also removed the file. Decide explicitly whether to make a safety exception to SHL-9. I recommend rejecting equal resolved input and output before removal and keeping the archive. Cover a bare name, a relative spelling of the same path, a distinct valid restored name and `-k`. Document any intentional difference from GNU.

<a id="r15"></a>

## R15 · Medium · The integrity command ignores the optional header checksum

`sidecar/bash/commands_gzip.go:487–491` consumes the two FHCRC bytes without checking them. The data checksum at lines 579–585 covers different bytes. `TestReviewHeaderCheck` retains the compressed data and trailer and changes only the stored header checksum. Sidecar's `gzip -t` reports 0 for both fixtures. GNU gzip 1.12 reports 0 for the good one and 1 for the changed checksum.

Check the header checksum over the preceding header bytes before accepting a member. Cover optional fields, a later member and the replacement path. A failed test must preserve the source. CRC detects accidental corruption and offers no sender authentication.

<a id="r16"></a>

## R16 · Medium · Header parsing allocates quadratically even for ignored comments

In `sidecar/bash/commands_gzip.go:429–448,476–486`, each byte incurs a new read buffer and another string concatenation. The comment’s result is discarded. File replacement can parse this twice, first at line 292 and again at line 544. The unpack limit at lines 516 and 566 is applied to decompressed payload.

`BenchmarkReviewGzipComment` varied only a standard gzip comment. The measurements below are for **one** call to `readGzipHead`, including a buffered reader. Go 1.27.5 on linux/amd64, GOMAXPROCS 2, two runs of three iterations each. Allocation volume is cumulative per operation. These numbers do not measure peak resident memory or a production latency budget.

| Comment bytes | Allocated bytes per operation | Allocations per operation |
|---:|---:|---:|
| 256 | 40,261 | 527 |
| 1,024 | 563,525 | 2,065 |
| 4,096 | 8,969,856–8,971,816 | 8,213–8,216 |
| 8,192 | 35,811,034–35,811,040 | 16,407 |

Doubling the last input nearly quadrupled allocation volume. Scan incrementally, retain one copy only where replay needs it, build the name from a slice and skip materializing ignored comments. Apply an explicit metadata budget and cancellation checks while reading. Re-run the series and require approximately linear growth with unchanged payload and error handling.

<a id="r22"></a>

## R22 · Medium · The calculator repeatedly copies and scans a complete multiline comment

The shell includes `bc` under DESIGN-THIRD-PASS §10, line 1286. At `sidecar/bash/commands_bc.go:252–274`, each additional line is concatenated to the entire string, then the newline is concatenated again. At lines 336–354 the delimiter check searches the whole prefix on every fill. The hold limit bounds retained text. It does little to bound cumulative copying. Quoted multiline strings share the fill pattern.

[The benchmark](cases/calculator_test.go.txt) reads through a closed comment to the first number of a valid expression. It holds the number of input bytes constant per pair and substitutes a newline for one space every eight bytes. Same host and iteration counts as R16. Both variants read the correct token.

| Program bytes | Single line, B/op | Many lines, B/op | Many lines, allocs/op |
|---:|---:|---:|---:|
| 520 | 67,434 | 102,186–102,192 | 264 |
| 2,056 | 72,618 | 630,954 | 1,032 |
| 4,104 | 80,298 | 2,319,536–2,319,573 | 2,056 |
| 8,200 | 94,122 | 9,042,096 | 4,104 |

Skip complete comment segments as they arrive, count newlines once, retain only the lookbehind needed for a boundary and use a growing buffer with a scan offset for text that must survive. Check cancellation while consuming lines. Return read errors explicitly before callers use offsets derived from the previous buffer, particularly lines 417–425. Test the last token, line number, open comment at EOF, limit errors and linear allocation growth.

<a id="r41"></a>

## R41 · Medium · A path fixture depends on the host temporary directory

The two outside-file rows of `TestUrBashNamesItsFilesToCommands` at `sidecar/cli/cmd_bash_here_test.go:303,318,336–337,361` failed in the full CLI selection and alone on Linux. I repeated the same binary ten times per directory.

| Test environment | Pass | Fail |
|---|---:|---:|
| `TMPDIR=/tmp` | 0 | 10 |
| `TMPDIR=/work/tmp` | 10 | 0 |

The test creates a real file using `t.TempDir()` and expects the host path to be rejected before the stub command runs. A path starting with `/tmp/` also names a virtual path. At `sidecar/cli/cmd_bash_here.go:361–366,384–388` an absolute name in that space is translated under the script's own folder even if it is a new file. Both the positional and option forms reached the stub with the translated name. I saw no read of the original file.

Give the host-only case an unambiguous temporary root outside the virtual prefixes. Add a separate same-spelling case under `/tmp` that inspects the translated path and confirms which content is visible. Keep the existing create-destination and URL cases. Run with both roots. Changing the production translation to satisfy the current expectation could break valid new destinations.

<a id="r42"></a>

## R42 · Medium · The network shell report drops partially completed groups

`sidecar/cli/cmd_bash_compat_test.go:58–60,662–691,750–774` runs up to four workers and adds counts only after a whole group returns. A read or restore error calls `t.Fatalf` from the worker at 320 or 357. Go's test runner requires fatal termination from the goroutine running the test. Here the test failed, but the final summary excludes earlier mismatches and completed cases in the interrupted groups.

I counted the case classes using `sidecar/bash/compat/compat.go:93–129` in all seven input files. There are **10,393 cases in 29 groups**. The initial run reported 9,593 cases from 27 complete groups, 9,464 equal, 126 expected differences and three unexplained. There were **eight** explicit mismatch reports in the log. The missing 800 are the sizes of the two interrupted groups. Some cases in those groups did run.

| Group | Source under `sidecar/bash/testdata/compat/` | First run |
|---|---|---|
| text/1 | `text.txt:398,415–417` | Four timing-sensitive tail cases differed. A restore then returned a path conflict. |
| text/4 | `text.txt:1512` | The 700-output split case returned 1 and took about 148 seconds. A later read hit its deadline. The script limit at `cmd_bash_compat_test.go:418` is two minutes. |
| text/5 | `text.txt:1848` | The tee case did not leave the expected file. |
| search/7 | `search.txt:2700` | A patch loop was missing the expected line 70. |
| values/2 | `values.txt:813` | The timeout and tee case omitted the expected partial line. |

Return errors to the test goroutine. Collect per-case results as each completes, report the last attempted case and reconcile scheduled, attempted, completed, failed and unrun counts even after a failed reset. Add a deterministic reset failure after an earlier mismatch. A summary must retain both results. Time-sensitive comparisons need an isolated rerun before attributing the output to the command implementation.

### What repeated

I ran each of the five groups on its own, with the same compiled CLI and comparison inputs. The reruns confirmed the reporting problem and narrowed the remaining command differences.

| Group | Report on rerun | Observation |
|---|---|---|
| text/1 | 0 | The test logged two retries of the create, remove and recreate case at line 417. On restore, the service returned a path conflict for `n.txt` at line 672. No attempted cases survived in the total. |
| text/4 | 400 | 397 equal, one explained and two different. Line 1512 again returned 1. At line 1539 the comparison lacked the fourth line of output. The respective elapsed times of 146.44 and 146.89 seconds include reading back the changes. |
| text/5 | 246 | All equal after a retry of the `tee` case. |
| search/7 | 400 | All equal. |
| values/2 | 400 | All equal. |

A separate in-memory control ran the ten scripts at `text.txt:398,415–417,1511,1512,1539,1848`, `search.txt:2700` and `values.txt:813` three times. All 30 matched the recorded real-command answers, including the file changes. The two large split scripts took 0.27–1.19 seconds individually there. The network runner calls the same commands with a time limit, then checks which files changed and reads the results at `cli/cmd_bash_compat_test.go:413–455`. A total above two minutes alone cannot locate the timeout. Record time spent in command execution, network writes, readback and restore separately. `bash/commands_split.go:106–112` and `bash/commands_patch.go:891–897` resolve and open, write and close each output in sequence. Compare batching in the storage layer while preserving partial failure behavior.

In a second control I supplied each split script separately to the stock network test using `-compat-script` (`cli/cmd_bash_compat_test.go:719–725`). The commands at 1511, 1512 and 1539 all returned 0 with the expected output and no residual changes. For the latter two, the interval from network readiness to logging the answer was about 119 and 206 seconds, respectively. The second includes a full post-command check of the changed tree. Keep this as a reproducible variability and reporting issue. These results do not establish a deterministic split naming defect.
