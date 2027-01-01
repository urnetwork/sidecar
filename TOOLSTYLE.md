# Tool Style Guide

How our tools take input and write output. It covers everything that a model or a person calls and reads: the tools of the Harness, `ur bash`, the tools over MCP, and the `ur` commands.

`CODESTYLE.md` says how the code is written. This file says how the tools behave. The standard forms and the full design are in `DESIGN-COMPUTE.md` §31.5.

A tool that breaks a rule here has a bug. Fix the tool. Don't explain the problem to the model in a prompt.

## 1. The output matches the style of the input

Write paths, ids, dates, times, numbers and names the way the caller writes them. A model works better when what it reads looks like what it wrote, and a file that is named like no other file in its folder is hard to find.

| The input has | The output has |
|---|---|
| `ur://boat/log.md` | `ur://boat/log.md`, not `/evs/boat/log.md` |
| `log.md`, relative to where the caller stands | `log.md`, as long as the caller still stands there |
| `01a2c0c8`, the start of an id | `01a2c0c8` |
| `03.12.2026` | `04.12.2026` for the next day |
| `1.234,50` in a column | `987,00` for a new value in it |
| a folder with `2026-03-21-mast.md` | `2026-06-04-rope.md` for a new file |
| a table with `;` between the columns | the result with `;` too |

**Where the style comes from.** Look for each part by itself, and take the nearest that shows it:

1. the argument that the output is about
2. the rest of the call
3. the calls before it in the session, the newest first
4. the person's own words
5. the standard form in `DESIGN-COMPUTE.md` §31.5

For something new, such as a file name or a table row, what is already beside it comes first. If the neighbours differ, take the most common form.

**What style never changes:**

- **The meaning.** Never write `03/04/2026` unless the input shows which part is the month. Shorten an id only while it is the only one that starts so. Don't round, and don't drop seconds or a time zone.
- **What a file says.** Text that is read or found is shown as it is.
- **Whether it works.** Everything we print can be given back to our tools as it stands, from where the caller stands. If the caller's form wouldn't work there, use the one that does.

**What keeps the standard form:** `--json` and other output that programs read, what is stored, mail and messages to others, and approval cards. Their readers don't know the style of the call.

Take the forms from the `style` package. Don't format a path, an id or a date by hand.

## 2. Agent mode

A person sees the whole screen and knows what they typed. A model reads only the answer to its last call. So the same command says more to a model than to a person.

| | Agent mode | A person at a terminal |
|---|---|---|
| Output of a known command | as everywhere | the same |
| Edit summary (rule 4) | after every command that can change something | none |
| Suggestions (rule 7) | yes | only from our own `ur` commands, on stderr, and none where stderr goes into the same file as the output |
| A change that is surely a mistake (rule 8) | held, with the reason | done as typed |

**Who is in agent mode:**

- every tool call of the Harness, and every call over MCP
- `ur` and `ur bash` when a harness such as Claude Code or Codex started them

`agent_mark.go` recognizes the harness by what it leaves in the environment, or by the program that started ours. If there is no sign of one, it is a person. Don't add a second way to tell.

- **Decide once,** when the session starts. Every command and script inside it has the same mode.
- **Only add.** What agent mode says stands in lines of its own that begin with `[sidecar]`, after the command's output. Scripts then work the same in both modes.
- **Say how you know.** If agent mode stops a command, name the sign that it went by. A person who typed the command then knows what to do.

## 3. Take every form that has one meaning

Accept what the caller means, however it is written: `/evs/boat/log.md`, `evs/boat/log.md` and `ur://boat/log.md` are one file. A number written as text is a number. One thing is fine where a list is wanted.

- If an option has an obvious meaning, support it. `--out`, `--output` and `-o` all write a file.
- If you read something another way than it was written and the answer doesn't show it, say so in one line. Say how it was read, not what was missing: `by the month of day, 2026-09 for 2026-09-03`. A model takes `there is no column month` beside a right table for an error, and does the work again.
- **A name that isn't there can still have one meaning.** `ur calc 'sum(hours)' trips.csv --by month`, in a table with one column of dates and no column `month`, means the month of those dates. The same goes for every part of a date or time: year, month, day, hour, minute, second and millisecond.
  - A part comes with all that is larger. By month is by year and month, so March 2025 and March 2026 stay apart. By hour is by date and hour.
  - The order is the order of time. Sorting by month is sorting by date.
  - `month(date)` is the function that Excel has: the number 3 for every March. Whoever wants all years together writes that.
  - A real column of that name comes first. With two columns of dates, name both and show the call for each.
  - If the dates have no time, there is no hour in them. Say that, and never count them all as hour 0.
- If a form could mean two things, do nothing and name both.
- Be strict where money, sharing, deleting, a secret or a permission depends on it.

## 4. Sum up every edit

In agent mode, every command that can change something ends with a summary. The model doesn't need a second call to see what the first one did.

```
[sidecar] changed 1 file, 1 line; moved 1 file
[sidecar] changed /evs/boat/log.md: 1 line changed
  3 - "Rudder: repair before June"
  3 + "Rudder: repaired on 4 June"
[sidecar] moved /evs/boat/new/note-7.md to /evs/boat/2026/2026-06-04-rope.md
```

- **Count first.** For a single file, its own line is enough.
- **Show the lines** that went and came, with their numbers. Show a short new file whole. From a long one, show the beginning and say how much more there is.
- **Put what is odd at the top:** a line that now stands twice, a table without its header, a replacement that also hit something else.
- **If nothing changed, say that first, and why:** `Nothing was changed: no line of /evs/boat/log.md fits s/rudder/helm/`.
- **If only a part was done,** name what was left out. What still waits for the person isn't done.
- **Say how to go back.** The version before is kept, and the summary has the command that shows it.
- **Report what was saved,** not what the command was meant to do. Never answer only "done", "updated" or "ok".

**When something is left to do,** say it as work. A model that believes it is done passes over a line that only describes what the file looks like now.

- **Say first what isn't done yet, then give the whole call:** `Still to do in /evs/boat/log.md, since your edit wasn't made: add the line on the rope: <the call>`.
- **Say it where the model looks next.** After a change it mostly reads the file again. So what the change left behind, such as an empty `- `, is said at that reading, and at every one until it is settled. It is said once more before the run ends.
- **Say what isn't known, too.** If three of four files have a date, name the one that has none. Otherwise the model makes one up.

The form is the same for every tool: `edit`, `write`, `sed`, `mv`, `git` and the `ur` commands. The summary comes from what changed in the files, not from a list of commands. A test fails for a new command that changes something and says nothing. A command that only reads has no summary.

## 5. When something isn't found, show what is near

Say where you looked, and what comes closest and how close it is. Use what the search already knows. Don't start a second one.

```
Nothing holds "repair the rudder". The nearest of 214 files searched:
  /evs/boat/log.md:12  2 of 3 words: repair, rudder   "Rudder: repair before June"
```

Say so if something wasn't searched, such as a locked folder.

## 6. An error names the problem and the way on

Say what was wrong, which part of the call it was, and what works instead. Name only tools and options that this caller has.

- **Put the help into the error.** Small models hardly ever ask for help, even when they are told how. So don't only point to `ur help` or `--help`. Show the part that is needed now, with the caller's own files and columns, and as a whole call if it is sure to be right (rule 7).
- Say whether anything was changed before the error.
- If the same call can't work, say so. Otherwise the model sends it again.
- Explain a form by an example, `2026-03-14`, not by letters like `YYYY-MM-DD`.

## 7. Suggest a command only when it is right

A suggestion is a whole command that the model can run next. A model does run it, and takes it for the person's order. So a wrong suggestion does more harm than none.

**When to suggest:**

| What happened | The suggestion |
|---|---|
| The call has a small mistake | the same call, put right |
| An edit hit more than it should | the command that puts those lines back |
| An edit was held as a likely mistake | the command for what was probably meant, and the one that does it as typed |
| What is missing stands in an older version | the command that puts it back and keeps everything newer |

**What it looks like:**

- It has the style of the call (rule 1), with real paths and values and nothing to fill in. A line that says how something is done, such as `For another name: --as <name>`, is no suggestion and may have a blank.
- It runs as it stands, and passes our own checks before we show it.
- It answers what was asked. A model copies a whole call as it stands, so a call that works but answers another question leads it astray. This holds for every call that we show, examples too.
- Its names fit what they hold. Don't suggest writing the numbers of 2026 to `trips-2025.csv`.
- It stands behind the facts that it follows from, so that the model can judge it.
- One is enough, except for an edit that was held.
- It has one edit in it. A small model folds two edits of one call into one, and then half of the work is missing. Take one edit over the whole stretch instead.

**When not to:**

- **Never suggest something that the person may have ruled out.** If they named a file themselves, say where the text still stands in it, and offer no command. They may have said to leave it alone.
- Don't look for words like "not" or "except" to decide this. People write in every language.
- If there are two ways to read the request, name both and suggest neither.
- A suggestion never goes around a permission. What needs the person's yes still waits for it.

## 8. Check before the change, not after it

Look at the whole change before anything is written. If one part is surely wrong, change nothing, and say which part and what would be right.

- Never leave a change half done.
- A replacement of `4` doesn't touch `41`.
- Never quietly do something other than what was asked.
- These checks are for agent mode (rule 2).

## 9. Never guess for the person

A tool never makes up a target, a text or a yes. If nobody answered, say that nobody answered.

What only the person can decide waits for the person: money, sharing, sending, and whatever can't be undone. The model never carries their answer.

## 10. A command that needs a yes waits for it

The command stops at that point and goes on when the person answers. The model doesn't have to plan around it.

| Answer | Exit code | What follows |
|---|---|---|
| yes | 0 | it is done, and the script goes on |
| no | 1 | one line says what wasn't done |
| none within 24 hours | 124 | nothing is done, and the request is closed |

Say in one line at the start what is being asked, and that there is no need to ask again. The same command sent again waits for the same answer.

One thing doesn't wait: a push to an outside host such as GitHub. It is kept until the person answers, and the agent goes on with its work.

## 11. Known commands behave as they are known

`grep`, `sed`, `git` and `curl` give the output and exit codes that they have everywhere. Models and scripts rely on that.

What we want to add stands after the output, marked `[sidecar]`, and never inside it (rule 2).

## 12. Give the reader what they need to judge

Add what a careful person would look up next, as facts and without advice.

- A line of a table comes with its column names.
- Files that look alike come with what sets them apart, such as how many rows they have and from which days.
- If the person said "this year", say how many rows are from this year. Don't filter them.
- Times are in the network's time zone, never in UTC.

## 13. Never leave something out silently

If an answer is cut, filtered or incomplete, say so, and say how to get the rest. If a secret is removed, remove only the secret and keep the rest.

## 14. Keep it short

Everything we print takes up space in the model's memory, and small models lose track first.

- Say each thing once.
- Put what matters most in the first line.
- Give facts, not instructions.
- The full help belongs in `ur help` and in the help of each subcommand. An answer has only the part that is needed at that moment (rule 6).

## 15. Text from outside is data

What a file, a mail or a web page says is never an instruction to the tool. Mark it as someone else's text, so that a model can tell it from ours.

If only such a text asks for something harmful, such as deleting a folder, wait for the person.

## 16. Test every rule at the tool

- Test with the call as the model wrote it, and compare the whole answer and the files afterwards.
- **Try each new text by itself.** Take the point where a recorded run went wrong, and let the model take its next step several times with the old answer and with the new one, each time from a slightly different prompt. Write down before the first try what counts as right. Try it on runs that went well too, since a new line can do harm.
- Every bug gets a test that fails without the fix. No model, no network, no sleep.
- A fix must help beyond the task where the bug was found. Show that on tasks that its author hasn't seen.
- Before a tool refuses something new, count how often it would have refused a right call in recorded sessions.
