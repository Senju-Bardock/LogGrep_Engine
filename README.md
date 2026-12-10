# LogGrep Engine

A command-line tool for searching massive log files (gigabytes of text) for patterns, regular expressions and anomalies. The search engine is written in C (memory-mapped files, multithreaded, with its own regex engine), the command line exists both as a Python script and as a native program, and the recurring searches live in JSON profiles.

**Status:** feature complete. See the [progress log](#progress-log) for how it got here, and [Development_phases.md](Development_phases.md) for the original plan.

- **Fast:** about 4.6 GB/s on literal searches and about 2.5 GB/s on IP-address regexes (5M-line log, 12 cores).
- **No dependencies:** only a C compiler (gcc) to build it and Python 3 for the Python command line. No third-party libraries, no `regex.h`, no PCRE.
- **Same answer everywhere:** the C engine and the Python engine give byte-identical output and exports. A self-test of 525 checks proves it (517 on Windows, see [Tests](#tests)).
- **Windows, Linux and macOS** (macOS has not been tested).

## Contents

- [Quick start](#quick-start)
- [Building](#building)
- [Usage](#usage)
- [Profiles (queries.json)](#profiles-queriesjson)
- [Benchmarks](#benchmarks)
- [Architecture](#architecture)
- [Tests](#tests)
- [Limitations](#limitations)
- [Progress log](#progress-log)

## Quick start

```
gcc -O2 -Wall -Wextra -o log_searcher log_searcher.c
gcc -O2 -Wall -Wextra -o loggrep loggrep.c
python gen_logs.py                        # creates test.log with 1,000,000 lines
loggrep test.log -p errors --count
```

On Linux or macOS add `-pthread` to both `gcc` commands.

## Building

Everything is plain C99 plus the system threads. There are two programs, and you can build one or both:

| Program | Source | What it is |
| :--- | :--- | :--- |
| `log_searcher` | `log_searcher.c` | The search engine. It is what `loggrep.py` calls. |
| `loggrep` | `loggrep.c` | The native command line. It contains the same engine, reads `queries.json` itself and does not start Python for the common searches. |

**Windows** (MinGW-w64 `gcc`, from `cmd` or PowerShell):

```
gcc -O2 -Wall -Wextra -o log_searcher log_searcher.c
gcc -O2 -Wall -Wextra -o loggrep loggrep.c
```

**Linux / macOS:**

```
gcc -O2 -Wall -Wextra -pthread -o log_searcher log_searcher.c
gcc -O2 -Wall -Wextra -pthread -o loggrep loggrep.c
```

Both commands must finish without warnings. All the `lg_*.h` headers have to sit next to the `.c` files: they are part of the same compilation unit, which is why splitting the code into modules did not cost any speed.

Keep these files in the same folder when you run the tools:

| File | Needed by | Why |
| :--- | :--- | :--- |
| `queries.json` | both | The search profiles. |
| `loggrep.py` | `loggrep` | Whatever the native program does not cover is handed over to it (see [Limitations](#limitations)). |
| `log_searcher` / `log_searcher.exe` | `loggrep.py` | The engine that `loggrep.py` runs. If it is missing, `loggrep.py` falls back to its own pure-Python engine. |

Optional environment variables for `loggrep`: `LOGGREP_DEBUG=1` prints the reason when a command is handed over to Python, and `LOGGREP_PYTHON` chooses the Python interpreter to use.

## Usage

`loggrep` (native) and `python loggrep.py` take the same options and print the same output.

```
loggrep FILE [-p PROFILE] [-q QUERIES] [-e TEXT]... [-r REGEX]... [-x TEXT]...
             [-i] [-m N] [--count] [--export FILE] [--no-color] [-j N] [--no-mmap]
loggrep --list-profiles
```

| Option | Meaning |
| :--- | :--- |
| `-p`, `--profile` | Profile from `queries.json`. |
| `-q`, `--queries` | Use another profiles file. |
| `-e`, `--pattern` | Literal text to search for (repeatable). A line matches if it contains any of them. |
| `-r`, `--regex` | Regular expression, Python `re` syntax (repeatable). |
| `-x`, `--exclude` | Skip lines containing this text (repeatable). |
| `-i`, `--ignore-case` | Case-insensitive matching. |
| `-m`, `--max` | Stop after N matches. |
| `--count` | Print only the summary, not the lines. |
| `--export FILE` | Export the matches as `.txt`, `.csv` or `.json`. |
| `--no-color` | Disable colours. They are also off when the output is redirected. |
| `-j`, `--threads` | Threads to search with. Default: one per core, at most 16. `1` means a single thread. |
| `--no-mmap` | Read the file in blocks instead of memory-mapping it (use it for logs that are rotated in place). |
| `--engine {auto,python,c}` | `loggrep.py` only. Pick the engine; `auto` uses C whenever it can. |

Examples:

```
loggrep --list-profiles
loggrep app.log -p errors                          # lines with colours and a summary
loggrep app.log -p errors --count                  # only the summary
loggrep app.log -p security_audit --export audit.csv
loggrep app.log -r "Failed password|Invalid user" -i
loggrep app.log -e timeout -x healthcheck -m 100
python loggrep.py big.log -p ips --count --threads 4
```

Output format (the summary goes to stderr, so it never mixes with redirected lines):

```
        7 | [ERROR] 2026-10-01 00:00:01 [ERROR] Timeout calling payment service after 3046ms
       39 | [CRITICAL] 2026-10-01 00:00:08 [CRITICAL] Database connection lost host=db-1

--- Summary ---
Lines scanned : 165
Matches       : 20
By level      : ERROR=11, CRITICAL=9
Time          : 0.00 s
Speed         : 4.7 MB/s (59,872 lines/s)
Engine        : c
```

In a terminal the line number is dimmed, each line takes the colour of its level (`CRITICAL` bold red, `ERROR` red, `WARN` yellow, `INFO` green, `DEBUG` cyan) and every match is shown in bold inverse video. The level tag in brackets is added by LogGrep; the second `[ERROR]` is part of the log line itself.

## Profiles (queries.json)

```json
{
  "levels": {
    "CRITICAL": ["CRITICAL", "FATAL"],
    "ERROR": ["ERROR"],
    "WARN": ["WARN", "WARNING"],
    "INFO": ["INFO"],
    "DEBUG": ["DEBUG", "TRACE"]
  },
  "profiles": {
    "errors": {
      "description": "Application errors and critical failures",
      "patterns": ["ERROR", "CRITICAL", "FATAL"],
      "exclude": ["healthcheck", "internal-ping"],
      "severity": "ERROR"
    },
    "ips": {
      "description": "Any line containing an IP address",
      "regex": ["(\\d{1,3}\\.){3}\\d{1,3}"],
      "exclude": ["healthcheck"]
    }
  }
}
```

- `levels` defines the severity words. A matching line gets the first level that has any of its words in the line, as a whole word and with the exact case. It is what the `By level` line of the summary counts.
- `patterns` are literal texts, `regex` are regular expressions, `exclude` are texts that discard a line, and `severity` is the level given to matching lines that contain no level word.
- The file ships with five profiles: `errors`, `warnings`, `security_audit`, `api_performance` and `ips`. Add your own to audit anything you check regularly.

## Benchmarks

Measured on the author's Windows PC (12 cores) with logs made by `gen_logs.py`: `test.log` has 1,000,000 lines and `big.log` has 5,000,000 lines (393 MB). The commands were run with `--count`, so the numbers show the search and not the cost of printing. Single runs; the times are rounded to 0.01 s, so the ratios are approximate.

### Search speed, Python engine against the C engine

| Command | Python engine | C engine | Faster |
| :--- | :--- | :--- | :--- |
| `test.log -p errors --count` | 0.85 s (92.6 MB/s) | 0.02 s (4,159.8 MB/s) | about 40x |
| `big.log -p errors --count` | 4.34 s (90.6 MB/s) | 0.08 s (4,640.2 MB/s) | about 54x |
| `test.log -p ips --count` (regex) | n/a | 0.04 s (1,974.7 MB/s) | |
| `big.log -p ips --count` (regex) | 36.7 s (\*) | 0.16 s (2,491.4 MB/s) | more than 200x |

(\*) The Python time for the `ips` regex on `big.log` comes from the 03/11/2026 entry of the progress log, so it is indicative only.

### Threads

`big.log -p ips --count`, a regex that has to go through every byte:

| Threads | Time |
| :--- | :--- |
| 1 | 1.32 s |
| 12 (automatic) | 0.18 s (7.3x faster) |

A CPU-bound search scales almost linearly with the number of cores. A search that is limited by memory bandwidth, such as a rare literal, scales much less.

### Start-up cost on small files

For a small search the time is no longer the search but starting Python. `-p errors --count` on `test.log`, whole command measured with `Measure-Command`:

| Command | Total time |
| :--- | :--- |
| `python loggrep.py ...` | 88 ms (about 43 ms of that is the Python interpreter starting) |
| `loggrep ...` (native) | 30 to 41 ms |

On large files the difference disappears: the search dominates, and with threads it takes tens of milliseconds.

### How to measure it on your machine

```
python gen_logs.py --lines 5000000 --out big.log
python loggrep.py big.log -p errors --count --engine python
loggrep big.log -p errors --count
loggrep big.log -p ips --count
loggrep big.log -p ips --count --threads 1
powershell -command "Measure-Command { .\loggrep.exe test.log -p errors --count | Out-Null }"
```

Ignore the first run of each command: a cold disk cache and the antivirus can make it several times slower on Windows.

## Architecture

```
loggrep (loggrep.c) ──────────────┐  the common searches, no Python
   lg_json.h  reads queries.json  │
   lg_run.h   runs a query        │
   lg_delegate.h  hands the rest  ├──> the search engine (lg_*.h modules)
                  over to Python  │
loggrep.py ── log_searcher ───────┘  every case, including the ones C cannot do
```

| File | Content |
| :--- | :--- |
| `log_searcher.c` | The search engine program and its `main()`. |
| `loggrep.c` | The native command line. |
| `loggrep.py` | The Python command line. It also has a pure-Python engine. |
| `queries.json` | Levels and search profiles. |
| `gen_logs.py` | Generates a test log. |
| `selftest.py` | The self-test. |
| `lg_platform.h`, `lg_thread.h` | Windows and Linux differences, threads. |
| `lg_pattern.h` | Literal search: Boyer-Moore-Horspool with a `memchr` prefilter. |
| `lg_regex.h` | The regular-expression engine: a lazily built DFA written from scratch. |
| `lg_query.h` | What to look for and how lines are classified into levels. |
| `lg_scan.h` | Reading (mmap or blocks), threads, and printing matches with or without colours. |
| `lg_export.h` | Writing `.txt`, `.csv` and `.json` files. |
| `lg_json.h` | A strict JSON reader for `queries.json`. |
| `lg_run.h`, `lg_delegate.h` | Running a query, and passing a command to `loggrep.py`. |

How it is fast, in short:

- The file is memory-mapped (`mmap` on Linux, `CreateFileMapping` on Windows) and searched in 4 MiB chunks. Literal patterns are looked for in the raw bytes and the search jumps from match to match instead of visiting every line.
- Regular expressions run in a lazily built automaton, and a literal that every match must contain is extracted and used as a prefilter.
- Large files are split into blocks that worker threads search in parallel. The blocks are put back in order, so the output is the same for any number of threads.

## Tests

```
python selftest.py
```

It builds a log full of awkward lines (quotes, commas, control characters, Unicode, invalid UTF-8, `\r\r\n` endings) and checks that:

- the C engine, the Python engine, the block reader and the threaded reader print the same lines and the same summary;
- the `.txt`, `.csv` and `.json` exports are identical byte by byte;
- the native `loggrep` behaves like `loggrep.py`, including the commands it hands over to Python and the mistakes in the command line;
- the coloured output of `loggrep` and `loggrep.py` in a pseudo-terminal is identical (Linux and macOS only);
- the regex engine agrees with Python's `re` on hundreds of expressions, and the literal prefilter never misses a match.

It prints `525/525 checks passed` on Linux and macOS, and `517/517` on Windows because the eight coloured-output checks need a pseudo-terminal and are skipped there. It needs `gcc` next to the sources to run the block-boundary tests.

## Limitations

- Lookarounds, backreferences, inline flags such as `(?i)`, possessive quantifiers and `\B` are not supported by the C regex engine. With `--engine auto` (the default) such a search runs in Python without any action on your part; with `--engine c` you get an error that explains why.
- The native `loggrep` hands a command over to `loggrep.py` for: `--help`, mistakes in the command line, `--engine python`, non-ASCII characters in the arguments or in `queries.json`, regular expressions the C engine cannot run, and coloured output together with a regular expression. Python must be installed for those cases.
- `-i` ignores case for ASCII letters only in the C engine.
- If another program truncates a log while it is memory-mapped (in-place rotation), the process may crash. Use `--no-mmap` for those logs.
- Patterns that contain a line break (`\r` or `\n`) are not run in C.
