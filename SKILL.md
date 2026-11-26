---
name: fuzzy
description: >-
  Fuzz a program's inputs: throw hostile and weird values (empty, negative,
  huge numbers, 10k strings, emoji, RTL, NUL, CRLF, invalid UTF-8,
  SQL/XSS/template/shell probes, bad dates, option-like and glob args,
  missing values) at an HTML form or a command-line program, one input at a
  time, and report crashes, signals, hangs, stack traces, error pages,
  unescaped reflection, shell or template evaluation, slow responses, and
  garbage that was silently accepted. Use for /fuzzy, or when asked to fuzz,
  stress-test, or "throw inputs at" a form, page, CLI, script, or binary.
argument-hint: "<url | program | command> [what to focus on]"
---

# Fuzzy

Target: $ARGUMENTS

`fuzz.py` in this skill's directory sends the inputs (Python 3.8+, stdlib only). Your job is to
work out the target's inputs, give the script valid defaults, and judge what comes back.
`python3 fuzz.py --help` lists every flag.

## 1. What is the target?

- **A URL**: form mode.
- **A program, script, path, or command**: command mode.
- **Nothing**: look at the current project for the obvious entry point (a `bin/` script, the
  `bin` in `package.json`, `[project.scripts]` in `pyproject.toml`, a Cargo binary, a CLI
  framework's commands, or a running dev server's pages with forms). Say what you picked. If
  nothing is obvious, ask.

## 2a. Form mode

```sh
python3 fuzz.py URL                                   # list forms
python3 fuzz.py URL --form <index|id|name> --log <app log>
```

- Fuzz every form that takes user input, unless the user named one.
- Local/dev hosts only: `localhost`, private IPs, `*.test`, `*.local`. Use `--allow-host` only
  when the user names a host they own, and never for production.
- Behind login: ask the user for their browser session cookie and pass it with `--cookie`.
  A non-200 page or a `419` baseline means the session is wrong.
- Find the app's log file in the project's logging config and pass it with `--log`.
- Submits are real. Before fuzzing a form whose success path sends mail, charges money, or
  deletes data, check with the user.

## 2b. Command mode

```sh
python3 fuzz.py --cmd 'prog --count {{5}} --name {{abc}} {{/abs/sample.json}}' [--stdin 'valid input']
```

1. Learn the interface: run `prog --help` (or `-h`, or no arguments), and read the argument
   parsing in the source if the help is thin.
2. Write `--cmd` with each value the user controls marked as a slot, `{{valid default}}`.
   Flags without a value stay literal. A file argument gets a small valid sample file you
   create in a scratch directory, passed by absolute path. That slot fuzzes the *path*.
   To fuzz file *contents*, use `--stdin` when the program reads `-` or stdin.
3. Add `--stdin '<valid input>'` if the program reads stdin.
4. The baseline must exit 0. If it doesn't, fix the defaults before reading any findings.
5. A program with subcommands gets one run per subcommand worth testing.

Each attempt runs in a fresh temp working directory, with stdin closed unless `--stdin` is set,
and is killed after `--timeout` (10 s). That is not a sandbox. Never fuzz a command that
deletes, deploys, pushes, sends, pays, or touches production. Never wrap it in `sudo`. Point
network or database tools at dev config.

For compiled C, C++, or Rust targets, a build with `-fsanitize=address,undefined` turns silent
memory bugs into `AddressSanitizer` findings.

## 3. Judge

Each anomalous attempt prints a line. At the end comes the list of inputs where garbage was
**accepted** (a 3xx for forms, exit 0 for commands).

1. **Crashes**: `HTTP 5xx`, `killed by SIGSEGV/SIGABRT`, `error text`, `log:`. Reproduce one
   attempt, read the code, and find the line that fails. It's a validation gap, so don't
   suggest a catch-all.
2. **Hangs**: `timeout` or `slow`. Usually a loop or regex driven by the input, or an
   unbounded query.
3. **Injection**:
   - `reflected unescaped`: a raw `</script>` came back, so the input can break out of HTML or a script block.
   - `template evaluated`: `{{7*7}}` became 49.
   - `shell evaluated`: `$((6*7))` became 42, so the input reached a shell.
4. **Accepted** is where logic bugs live, and the script can't judge it. A negative count, a
   10k-character name, `2026-02-30` taken as a date, `--fz` swallowed as a value, a value
   outside a select. Check what was actually stored or printed and say whether it should have
   been rejected. Some inputs are legitimately fine; don't flag those.

Don't count lines also present in the baseline as findings. The script already filters them.

## 4. Report

Give a short table: input, value, what happened, and the code location if you found it. Put
crashes and injection first, then accepted garbage worth fixing. Fix only when asked.

## Limits

- Forms: only server-rendered `<form>` HTML, sent urlencoded. File inputs are skipped. The CSRF
  token is read once per run. For JS-built forms (React, Vue, Livewire), find the endpoint
  they call and fuzz it by hand, or ask the user.
- Commands: argv slots and stdin only. Environment variables, config files, and interactive
  prompts aren't fuzzed. Argv can't carry NUL, so that payload goes through stdin only.
