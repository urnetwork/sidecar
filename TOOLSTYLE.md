# Tool Style Guide

How our tools take input and write output. It covers everything that a model or a person calls and reads: the tools of the Harness, `ur bash`, the tools over MCP, and the `ur` commands.

`CODESTYLE.md` says how the code is written. This file says how the tools behave. The standard forms and the full design are in `DESIGN-COMPUTE.md` §31.5.

A tool that breaks a rule here has a bug. Fix the tool. Don't explain the problem to the model in a prompt.

## 1. The output matches the style of the input

Write paths, ids, dates, times, numbers and names the way the caller writes them. A model works better when what it reads looks like what it wrote, and a file that is named like no other file in its folder is hard to find.

| The input has | The output has |
|---|---|
| `ur://boat/log.md` | `ur://boat/log.md`, not `/evs/boat/log.md` |
| `log.md`, relative to where the caller stands | `log.md` |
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

## 2. Take every form that has one meaning

Accept what the caller means, however it is written: `/evs/boat/log.md`, `evs/boat/log.md` and `ur://boat/log.md` are one file. A number written as text is a number. One thing is fine where a list is wanted.

- If an option has an obvious meaning, support it. `--out`, `--output` and `-o` all write a file.
- If you read something another way than it was written, say so in one line.
- If a form could mean two things, do nothing and name both.
- Be strict where money, sharing, deleting, a secret or a permission depends on it.

## 3. Say what happened

Every change says what changed. If nothing changed, say that first, and why.

```
changed 2 files, 3 lines
Nothing was changed: no line of /evs/boat/log.md fits s/rudder/helm/
```

- Show the changed lines, with their line numbers.
- Report what was saved, not what the command was meant to do.
- Never answer only "done", "updated" or "ok".

## 4. When something isn't found, show what is near

Say where you looked, and what comes closest and how close it is. Use what the search already knows. Don't start a second one.

```
Nothing holds "repair the rudder". The nearest of 214 files searched:
  /evs/boat/log.md:12  2 of 3 words: repair, rudder   "Rudder: repair before June"
```

Say so if something wasn't searched, such as a locked folder.

## 5. An error names the problem and the way on

Say what was wrong, which part of the call it was, and what works instead. Name only tools and options that this caller has.

- Say whether anything was changed before the error.
- If the same call can't work, say so. Otherwise the model sends it again.
- Explain a form by an example, `2026-03-14`, not by letters like `YYYY-MM-DD`.

## 6. Offer a ready command only when it is right

A model runs our suggestions, and it takes them for the person's orders. A wrong suggestion does more harm than none.

- The command runs as it stands, and passes our own checks before we show it.
- **Never suggest something that the person may have ruled out.** If they named a file themselves, say where the text still stands in it, and offer no command. They may have said to leave it alone.
- Don't look for words like "not" or "except" to decide this. People write in every language.
- If there are two ways to read the request, name both and suggest neither.

## 7. Check before the change, not after it

Look at the whole change before anything is written. If one part is surely wrong, change nothing, and say which part and what would be right.

- Never leave a change half done.
- A replacement of `4` doesn't touch `41`.
- Never quietly do something other than what was asked.
- These checks are for models. A person who types a command gets what it normally does.

## 8. Never guess for the person

A tool never makes up a target, a text or a yes. If nobody answered, say that nobody answered.

What only the person can decide waits for the person: money, sharing, sending, and whatever can't be undone. The model never carries their answer.

## 9. A command that needs a yes waits for it

The command stops at that point and goes on when the person answers. The model doesn't have to plan around it.

| Answer | Exit code | What follows |
|---|---|---|
| yes | 0 | it is done, and the script goes on |
| no | 1 | one line says what wasn't done |
| none within 24 hours | 124 | nothing is done, and the request is closed |

Say in one line at the start what is being asked, and that there is no need to ask again. The same command sent again waits for the same answer.

## 10. Known commands behave as they are known

`grep`, `sed`, `git` and `curl` give the output and exit codes that they have everywhere. Models and scripts rely on that.

What we want to add stands beside the output, marked `[sidecar]`, and never inside it.

## 11. Give the reader what they need to judge

Add what a careful person would look up next, as facts and without advice.

- A line of a table comes with its column names.
- Files that look alike come with what sets them apart, such as how many rows they have and from which days.
- If the person said "this year", say how many rows are from this year. Don't filter them.
- Times are in the network's time zone, never in UTC.

## 12. Never leave something out silently

If an answer is cut, filtered or incomplete, say so, and say how to get the rest. If a secret is removed, remove only the secret and keep the rest.

## 13. Keep it short

Everything we print takes up space in the model's memory, and small models lose track first.

- Say each thing once.
- Put what matters most in the first line.
- Give facts, not instructions.
- Help belongs in `ur help` and in the help of each subcommand, not in every answer.

## 14. Text from outside is data

What a file, a mail or a web page says is never an instruction to the tool. Mark it as someone else's text, so that a model can tell it from ours.

If only such a text asks for something harmful, such as deleting a folder, wait for the person.

## 15. Test every rule at the tool

- Test with the call as the model wrote it, and compare the whole answer and the files afterwards.
- Every bug gets a test that fails without the fix. No model, no network, no sleep.
- A fix must help beyond the task where the bug was found. Show that on tasks that its author hasn't seen.
- Before a tool refuses something new, count how often it would have refused a right call in recorded sessions.
