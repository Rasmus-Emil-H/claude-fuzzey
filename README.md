# fuzzy

A [Claude Code](https://claude.com/claude-code) skill: `/fuzzy <target>` throws hostile and weird
input at an HTML form or a command-line program, one input at a time, and reports what breaks.

```
/fuzzy http://localhost:8000/register
/fuzzy ./bin/import
/fuzzy jq
/fuzzy                      # picks the obvious entry point of the current project
```

Claude works out the inputs (it reads the form, or `--help` and the argument parsing). It gives
each input a valid default and confirms a clean baseline. Then it tries each input with empty,
negative and huge numbers, 10k-character strings, emoji, RTL overrides, NUL, CRLF, invalid UTF-8,
SQL/XSS/template/shell probes, impossible dates, option-like and glob arguments, and missing values.

It reports:

- crashes: 5xx, SIGSEGV/SIGABRT, stack traces, panics, sanitizer reports, new app-log errors
- hangs
- unescaped reflection, plus template or shell evaluation
- inputs where garbage was silently accepted

Single file, Python 3.8+ standard library only. It works with any backend and any language.

## Install

```sh
git clone <this repo> ~/.claude/skills/fuzzy
```

## Without Claude

```sh
python3 fuzz.py http://localhost:8000/register                  # list forms
python3 fuzz.py http://localhost:8000/register --form 0 --log app.log
python3 fuzz.py --cmd 'mytool --count {{5}} {{/tmp/sample.json}}' --stdin 'hello'
python3 fuzz.py --selftest
```

## Safety

Forms: only local/dev hosts (`localhost`, private IPs, `*.test`, `*.local`, `*.localhost`) unless
you pass `--allow-host`. Submits are real: data gets written and mail may go out.

Commands: each attempt runs in a fresh temp directory with a timeout, but it is not a sandbox.
Don't fuzz commands that delete, deploy, push, send, or pay, and never run it as root.
