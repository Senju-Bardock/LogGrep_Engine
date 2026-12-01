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

## Progress log:

### 20/10/2026

- made pure python code to do tests
- done queries.json
- made python log_gen. Generates 1 million logs in test.log

-- Comments: With resource-intensive regex patterns—such as those for IP addresses—performance drops to around 15 MB/s. My own system may yield different figures, but I will make a note of them; they set the benchmark that the C-based engine will need to surpass. Look in notes folder

### 21/10/2026

- made log_search.c
- tested the code and did gcc
- integrated c in loggrep code
- some bugs have been fixed and got even way faster

-- Comments: There is 2 bottlenecks I'm trying to solve, from now on, mmap will be put on the side and for some days I'll be investigating how can I solve this and make this even faster. Maybe I will have to do a new python code just to check anyways. For now, I seem to make a solution for the first bottleneck that stresses me, but it is not solved yet.

### 26/10/2026

- made `selftest.py`
- tested code and solve 2 bottlenecks
- Now it is between 6-7 times faster, and the export is already nearly at the level of C alone (0.18 s). Using `--export` without `--count` also results in a speedup, though to a lesser extent, because Python still prints every line.
- A previous issue that surfaced during testing: for lines ending in \r\r\n, the behavior in Python and C did not match, because the C implementation removed only a single \r, whereas Python removes all of them. This has now been reconciled.
- If the log or export path contains non-ASCII characters (for example, `informé.csv`), the C component is bypassed for that part and Python handles it instead, because Windows loses those characters when passing them to the program. The result remains correct, though the process is slower.
- `log_searcher` includes three new options, in case you use it manually: `-o FILE`, `-F txt|csv|json`, and `-s LEVEL`.

-- Comments: The files turn out identical to those produced by Python. I performed a byte-by-byte comparison of 21 exports based on my own `test.log` file, and there were no differences whatsoever. The risk in porting the formatting logic to C lay in handling edge cases: quotation marks, commas, control characters, emojis, and bytes that do not constitute valid UTF-8 (Python replaces these with  , and the C implementation does the same). For this reason, I’ve included `selftest.py`, which generates a log containing many such cases and compares the two engines across 30 different checks. I intentionally introduced four errors into the C code, and it successfully detected every one of them. In case of talking about what I didn't touch, printing lines to the screen still goes through Python (0.69 s with C, compared to 1.51 s with Python). In an actual terminal, the bottleneck will be the command-line interface itself rendering thousands of lines, so it is not worth optimizing at this stage. For now, it passes 30 checks

### 27/10/2026

- Imported `mmap`. Now, it maps the file using `mmap` on Linux and `CreateFileMapping`/`MapViewOfFile` on Windows. If that is not possible (e.g., an empty file or a pipe), it reads in blocks as before, yielding the same results.
- The code searches for the pattern within the raw bytes, jumping from one match to the next rather than scanning every line. To locate the pattern, it uses its rarest byte in conjunction with `memchr`. When the `-i` flag is used, it proceeds with the aforementioned algorithm.
- As for line counting, it processes the data in 8-byte chunks, without calling `memchr` for each individual line.
- If more than a third of the lines in a block match, the next block is processed line by line, because skipping between matches no longer offers any savings.
- New option: --no-mmap in loggrep.py (and -B in the C version) forces block-based reading.

#### Checks:

- Consistency with block-based reading: the output is identical across 6,000 comparisons using random files and options—including versions with memory sanitizers and block sizes of 1 and 64 bytes to test edge cases.
- Files larger than 4 GiB: works without overflows.
- -m with an absent pattern: responds in milliseconds.
- `selftest.py`: now performs 44 checks, including block-based reading in C and a block-boundary test that compiles a test version using my `gcc`. If I intentionally break the logic, it detects it.

-- Comments: If another program truncates the file while it is being read (“in-place” log rotation), the process may terminate. In that case, use --no-mmap. Patterns containing line breaks (\r or \n) are no longer executed in C; in 'auto' mode, they are passed to Python, and when --engine c is used, a clear error is returned. I keep using test.log, but 1 million is not enough already, to compare actual execution times, I generate a large log file using `python gen_logs.py --lines 5000000 --out big.log`. With 1 million lines, the difference is barely noticeable because it already fits into the cache.

### 03/11/2026

- Regex support in C is now implemented. Three files have been modified: log_searcher.c (version 0.5), loggrep.py, and selftest.py. My timing results using `mmap` on Windows (0.35 s vs. 0.61 s for `big.log`) confirmed that the previous step was worthwhile.
- I did not use `regex.h`—as it is not included in MinGW—nor any external library. I wrote my own engine within `log_searcher.c`: it converts the expression into an automaton and executes it using a transition table that is populated on the fly, one byte at a time. It supports literals, `.`, character classes `[...]`, `\d \w \s \D \W \S`, `\b`, `^ $ \A \Z`, groups `(…)`, `(?:…)`, and `(?P<n>…)`, the alternation operator `|`, and quantifiers `* + ? {m,n}` (including non-greedy/lazy versions). With the `-i` flag, it performs case-insensitive matching, just like Python.
- What about unsupported features? Lookarounds, backreferences like `(\w)\1`, inline flags such as `(?i)`, possessive quantifiers, and `\B` are not handled by the C engine. `loggrep.py` queries the binary beforehand; if it cannot handle a given pattern, it automatically falls back to the Python implementation—no action required on your part. If you explicitly specify `--engine c`, it will return an error explaining why.
- A change in behavior to be aware of. Previously, the Python engine performed its search across the entire line—including the trailing `\r\n`—which meant that `ERROR$` would fail when encountering files with Windows-style line endings. Now, it searches only within the actual content of the line, matching the behavior of the C engine; as a result, both engines now yield the same outcome.

#### Checks:

- Python’s regex engine: about 20,000 random expressions tested against random strings, with not a single discrepancy—including test runs with a tiny state cache (to force cache evictions) and with memory sanitizers enabled.
- Exports: the .txt, .csv, and .json files are identical between Python and C across 27 comparisons, involving a mix of profiles and regex.
- selftest.py: runs 189 checks instead of 44 like before, using 200 random expressions against the `re` module. It takes about 11 seconds here, so expect it to take a bit longer on your Windows system. I intentionally broke the engine in three different ways, and it detected the issues.

#### Speed ​​(5M lines, 393 MB, end-to-end, count mode):


| Search | Python | C |
| :--- | :--- | :--- |
| `-p ips ((\d{1,3}\.){3}\d{1,3})` | 36.7 s | 2.2 s (about 16×) |
| `-p errors (literals)` | 5.8 s | 0.33 s |

-- Comments: Regex in C reaches around 300 MB/s—well below the 3.4 GB/s achieved when searching for an uncommon literal—because it processes every line rather than jumping between matches. The next step with the most potential is to speed up the regexes by extracting a mandatory literal from each expression (for example, "Failed password"), allowing the process to jump directly to candidate lines via a "fast path." With regexes that include such literals—for instance, "Failed password|Invalid user"—performance should approach the speed of literal-based matching.

### 04/11/2026

- Regexes with fixed text are now 5 to 10 times faster.
- Improved the level classification.
- Two files are changed: `log_searcher.c` (version 0.6) and `selftest.py`. `loggrep.py` remains unchanged.
- Literal pre-filtering (the main improvement): the fixed text that must necessarily appear is extracted from each expression. For example, `Failed password|Invalid user` searches for those two phrases using a fast-path method, and the automaton only examines the candidate lines. With `^2026.*\bERROR\b`, it searches for `ERROR`, and with `ERR(OR)?: \w+`, it searches for `ERROR:` and `ERR:`. If the expression lacks any useful fixed text (at least 3 characters long—for instance, in `(\d{1,3}\.){3}\d{1,3}`), it continues to scan all lines, just as before.
- Faster level classification: previously, this accounted for 70% of the processing time for profiles with many matches. Now, it traverses the string just once, checking only those positions where a level-based word can begin. As a side effect, it behaves exactly like Python’s `\b` anchor, even for words that start or end with symbols.
- Discarded: I tried classifying using an automaton and compressing the tables by byte classes. Neither approach provided any speedup (the second one was actually slower), so I removed them.
- `selftest.py` now passes 416/416 checks. 2.20105820106 ~ 2.20 times more than before.

#### Times in my environment (393 MB, counting mode, with active levels, best of 3):


| Search | Before | Now |
| :--- | :--- | :--- |
| `-r "Failed password\|Invalid user"` | ~1.3 s | 0.23 s |
| `-r "^2026.*\bERROR\b"` | ~1.2 s | 0.23 s |
| `-r "timeout\|unauthori[sz]ed\|connection lost"` | ~1.3 s | 0.33 s |
| rare regex (`RARE_NEEDLE_[0-9]`) | 1.2 s | 0.12 s |
| `-p ips` (no fixed text) | ~1.9 s | ~1.75 s |
| literal `Request` (49% of lines) | ~0.9 s | 0.68 s |

> Via the CLI, using -r "Failed password|Invalid user" reduces the time from 6.0 s in Python to 0.32 s in C (1.2 GB/s). My own 1.11s on Windows just dropped to something close to 0.3s.

#### Checks:

- Python regex: over 5,000 expressions constructed using words (ensuring that nearly all have a pre-filter), with not a single discrepancy and no instance where a searched-for string is missing from a matching line. Also includes tiny code blocks and memory sanitizers.
- All reading modes: 5,400 comparisons—covering block-based reading, mapping, and 1-byte or 64-byte blocks, with support for literals, regex, nesting levels, and exports—showed no differences.
- selftest.py: there are now 416 checks, including 22 complex, hand-crafted expressions (involving optional elements, {0,n} quantifiers, empty branches, etc.). I intentionally broke the literal-parsing logic five times: the self-test detected four of these instances, while the fifth proved harmless by design (the engine continues to function correctly even if that specific failure occurs).

-- Comments: -p ips remains at around 200 MB/s, because the bottleneck is the automaton itself, processing byte by byte. So it stays without fixed text. With -i: the pre-filter uses a slow search method, so using -i with a regex offers little gain (1.3 s vs. 1.1 s). These are things I didn't improve, wasn't actually worth it.

### 09/11/2026

- The C code is divided into modules, and the engine uses threads.
- `queries.json` and `gen_logs.py` do not change.
- `log_searcher.c` retains main(), while the rest resides in header files included in a single compilation unit, so there is no loss in speed. Using a single core, I benchmarked the new version (with -j 1) against the previous one: the execution times were the same (±5%).


| File | Content |
| :--- | :--- |
| `lg_regex.h` | standalone regex engine |
| `lg_pattern.h` | literal search |
| `lg_query.h` | what to look for and level classification |
| `lg_export.h` | writing of `.txt`, `.csv`, and `.json` files |
| `lg_scan.h` | reading, blocks, and threads |
| `lg_thread.h` /<br>`lg_platform.h` | threads for Windows and Linux, and common constants |

- Each worker searches for 4 MiB blocks using its own automaton. The main thread collects these in order, corrects the line numbers, and writes the output, ensuring that the result remains consistent regardless of the number of threads used. This functionality is only activated if the file is memory-mapped, exceeds 16 MiB in size, and the `-m` flag is not used. By default, it employs one thread per CPU core (up to a maximum of 16); you can also specify the number of threads using `-j N` (in the C version) or `--threads N` (in `loggrep.py`).

### Verification:

- Compared to the previous version: approximately 3,600 test runs using the `-j` flag (with values ​​from 1 to 5), varying block sizes (1 and 64 bytes), and covering literals, regex, nesting levels, and exports—with no discrepancies found. Testing was also performed using the thread sanitizer (confirming the absence of data races) and memory sanitizers.
- Large files: Processing `big.log` with `-j 8` and `-j 20` yields the same results as the single-threaded execution, including an output of 2.5 million lines (241 MB).
- `selftest.py`: This suite now includes 444 checks and compiles its own version of the program using tiny block sizes to test threading. I intentionally broke the threading logic four times; the suite detected three of these instances. The fourth case—skipping a block—causes the program to hang rather than fail.

### Pay attention to the compilation step.
> On Windows, the command remains the same as always. On Linux or macOS, you need to add -pthread
> > python loggrep.py big.log -p ips --count --threads n

-- Comments: The comparison that interests me most is `--threads 1` versus 4, 8, 12—and, on my home PC, 20—across two types of searches: `-p ips` (CPU-intensive, should scale well) and `-e RARE_NEEDLE_3` on a large log file (memory-bound, so it will scale poorly). Based on these timings, I determined the default maximum number of threads—currently set to 16, though without any concrete justification.

### 10/11/2026

#### This day has been code testing and supervision

- The acceleration of the pre-filter using `-i` and the implementation of continuous block scanning for regex patterns lacking a fixed string remain as pending tasks.

- My results with multithreading are very impressive. For `ips`, the execution time drops from 1.32 seconds with a single thread to 0.18 seconds with 12 threads—a 7.3x speedup—and the automatic mode yields the same result as `--threads 12`. This confirms that the CPU workload scales almost linearly with the number of cores. On my home PC, which has 20 cores, the time should decrease even further, though it’s hard to say by how much—it might eventually approach the memory bandwidth limit.

This shifts the perspective on the two pending improvements, as multithreading already addresses much of what they were intended to achieve:

- Continuous block scanning for regex patterns without a fixed string: While this could potentially nearly double the speed of an individual thread, the execution time for `ips` on my machine is already below 0.2 seconds. This optimization would likely only be significant on systems with fewer cores. Something that I'm considering
- Pre-filtering with `-i`: Currently, a regex operation using `-i` takes about 1.1 seconds on a single thread in the small test environment. With multithreading, this would also drop to the 0.1–0.2 second range, meaning the absolute gain would be minimal.

#### Just found another problem, Python as a bottleneck:

With the C implementation taking 0.1–0.2 seconds, the overhead of starting up Python and reading `queries.json` can end up being more significant than the search itself when dealing with small files. It makes sense to measure this.

I'll be working on this last bottleneck problem and then, I'll implement two improvements more: Speed ​​up the pre-filter using `-i`, and process blocks in one go—avoiding line breaks (`\r`) within regex patterns that lack fixed text—which could potentially double the `ips` speed. This could leave the entire engine available for systems with few cores.

### 11/11/2026

- Five files are changed: loggrep.py, log_searcher.c, lg_query.h, lg_scan.h, and selftest.py. The other seven lg_*.h modules remain unchanged.
- When you redirect the output, printing lines no longer goes through Python. In the case of terminal colors, however, Python continues to handle the formatting, as it is responsible for highlighting matches. Regarding startup time, the only measurable gains were a few milliseconds here and there; I implemented other changes as well
- The C program has a new option, `-f`, which writes each line using the same format as Python (without colors)—for example: `7 | [ERROR] text`. When colors are disabled and no Python-based export is requested, `loggrep.py` uses this option, allowing the C program to write directly to the output. In this case, Python only reads the final totals.
- loggrep.py no longer launches an extra process with -k before each regex search. It now executes the C-based engine, and if that engine returns exit code 3—indicating it does not support the expression—it re-runs the search using Python. When using --engine c, it continues to provide the same clear error message as before.
- I removed `pathlib`, `shutil`, and the `csv` import (which is now only loaded if Python performs an export). I replaced `os.system("")`—which, on Windows, launches an entire `cmd.exe` instance with every execution—with a direct call to the console API, triggered only when colors are used.

For this one I used a Linux enviroment instead of Windows

| Case | Before | Now |
| :--- | :--- | :--- |
| 1M lines, `-p errors`, 118,000 lines printed | 341 ms | 110 ms (3.1×) |
| 1M lines, `-e Request`, 494,000 lines printed | 1,127 ms | 214 ms (5.3×) |
| Small file, `-p errors --count` | 39 ms | 34 ms |
| Small file, regex `-p ips --count` | 39.5 ms | 37 ms |
> For a small search, the overhead from Python—beyond the interpreter itself—amounts to about 11 ms (5 ms for imports, 3 ms for `argparse`, and 2.5 ms to invoke the C code); so, there isn’t much room for further optimization without rewriting the CLI.

#### Checks:

- The redirected output is identical to that of the previous version across 8 large searches, as is the summary.
- When using a real terminal (pty), the color-coded output is identical to the previous version.
- When piped to `head`, it terminates without errors in approximately 50 ms.
- `selftest.py` now covers 445 checks, including verification that both the Python and C implementations produce identical output when handling invalid UTF-8 sequences and `\r` characters.
- The C implementation has once again passed regression testing involving threads, tiny blocks, and the thread sanitizer (2,000 comparisons, with no discrepancies found).

On Windows, C writes `\r\n` in this mode—just like Python’s `print`—and the autotest will verify this in the cmd.

Now, using windows, printing to a file (the main change). my command `-p errors --no-color > output.txt` writes 594,050 lines in 0.29–0.35 seconds. In my environment, formatting each line in Python took about 2.4 µs; for that many lines, formatting alone would have taken over 1.4 seconds—not even counting the search process. My machine is faster than other I used, but it's highly unlikely that it could drop below 1 second using that approach; therefore, my result suggests that the C code is writing the lines directly. In the Linux environment, I measured a 3- to 5-fold improvement, depending on the number of lines; the improvement in my case on Windows should be similar—although that is my own estimate, not a measurement I've taken.

--count (no change, as expected). With --count on big.log, you’re still at 0.10 s—the same as the 0.09–0.10 s I was already seeing when using threads. This phase didn’t involve the search process or the threads, so it couldn’t have improved that. And with 12 threads on test.log, I reach 0.03–0.04 s, or about 2.5 GB/s.

- The output is correct and looks good, though there is a nuance regarding where the time is actually being spent.

- Confirmation of the output: I used python loggrep.py big.log -p errors --no-color > salida.txt, then powershell -command "Measure-Command { python loggrep.py test.log -p errors --count | Out-Null }", and `salida.txt` contains 594,050 lines—exactly the 594,050 matches reported in the summary. The C program writes the entire file, and no data is lost.

Where the time goes: In the second measurement, `Measure-Command` reports a total execution time of 136 ms, while the summary indicates that the search itself took 0.03 s. The remaining ~105 ms account for everything other than the search: starting the Python interpreter, handling imports, launching `log_searcher.exe`, and collecting the results. In the first measurement, the total time was 196 ms, with 0.07 s spent on the search (the first run is typically slower due to caching and antivirus activity). In other words, for a file with 1 million lines, the search process now accounts for only a quarter of the total time taken by the command.

For now I'm using:
powershell -command "Measure-Command { python -c pass | Out-Null }"
powershell -command "Measure-Command { python loggrep.py --list-profiles | Out-Null }"

The first measurement provides a baseline—the overhead of having Python on your system, before doing anything else. The difference between the second and first measurements represents the cost of `loggrep.py` itself, prior to the actual search process. To determine the gains from this phase, I would need to repeat these measurements using a previous version of `loggrep.py` (which I could retrieve from Git—for instance, by using `git stash` or checking out the file from an earlier commit).

As for what this means moving forward: if Python’s startup time on my machine is in the 50–80 ms range, there isn’t much room left for optimization within Python, as the bulk of that time is simply the cost of launching the interpreter. Reducing it further would require moving the logic into C—having it read `queries.json` and handle the interface directly—effectively moving away from Python for day-to-day use. This would fundamentally alter the project’s design, so it’s only worth pursuing if shaving off those few milliseconds is truly a priority. For now, no changes are necessary.

For now, There are two things to look at: the initial executions and what lies beneath.

The initial executions should be disregarded. The first run of each command takes significantly longer: 288 ms versus 43 ms for the interpreter, and 543 ms versus 108 ms for `--list-profiles`. This is a typical Windows effect—due to a cold cache and antivirus software scanning files—rather than an issue with the program itself. The second execution of each command provides a more representative result.


| What | Time | Share of command |
| :--- | :--- | :--- |
| Starting the Python interpreter (`python -c pass`) | 43 ms | ~32% |
| What `loggrep.py` does before searching (imports, `argparse`, loading `queries.json`) | ~65 ms (108 - 43) | ~48% |
| Launching `log_searcher.exe` and searching | ~28 ms | ~20% |


That accounts for the 136 ms you measured for the entire command. In other words, on your machine, about 80% of the time spent searching through 1 million lines is taken up by Python starting up.

-- Comments: Windows takes even longer for the same process. On my the Linux mv I used, `loggrep.py` adds about 21 ms on top of the interpreter’s startup time, whereas on my Windows system it’s around 65 ms—three times as much. Every module that gets imported requires reading files from the disk, and that’s where Windows—especially with antivirus software—is significantly slower. That is why this area offers the most room for further improvement.

### 12/11/2026

I used python -X importtime loggrep.py --list-profiles 2> imports.txt

My data reveals a lot. The heaviest components aren't `json` or `subprocess`; rather, they are `shutil` (11.4 ms) and `_colorize` (20 ms). In your version of Python, these are loaded by `argparse` when the parser is instantiated (the list including `compression.zstd`, `annotationlib`, and `_colorize` is specific to Python 3.14). That’s about 31 ms spent just on reading the options. For now, I'll remove `argparse` from the standard execution path—I’ll implement a custom options reader, keeping `argparse` only as a fallback for `--help`, error handling, and any non-standard use cases.

My data pointed to a specific culprit, and I’ve now removed it: it’s `argparse`, which, in your Python environment, loads `shutil` and `_colorize` as soon as the parser is created. Together, these two add about 31 ms to the import time—just for reading the options. I only need to modify one file: `loggrep.py`.

Here’s how it works now: the options are defined in a single table, which is used both by a custom reader and by `argparse`. The custom reader handles standard formats (e.g., `-p errors`, `--engine=c`, or a value provided in the following argument). For anything else—such as `--help`, shorthand flags like `--no-col` or `-m5`, usage errors, or the specification of a second file—control is handed over to `argparse`. In those cases, the behavior remains exactly as it was before. As a result, `argparse`, `shutil`, `gettext`, `bz2`, and `lzma` are no longer loaded during a standard search.

#### Checks:

- Compared against `argparse`: 120,000 randomized command lines—including valid options, noise, abbreviations, empty values, and values ​​starting with `-`. The custom parser successfully processed approximately 39,400 of these, yielding the exact same results as `argparse` in every single case, with no discrepancies whatsoever. The remaining inputs were passed on to `argparse`.
- `--help` and error handling: these continue to be managed by `argparse`, maintaining the standard output text and an exit code of 2.
- `selftest.py`: 445 out of 445 tests passed.

-- Comments: Seems I need to check again due to a file conflict, but everything is going normal. For now I'll be busy, but this project is almost done. The Python project would be done the moment I test his functions and look at the results.

### 19/11/2026

This time it is the correct file, and the definitive test confirms it. The final `findstr` command outputs nothing, which means `argparse`, `shutil`, and `_colorize` are no longer being loaded.

| Metric | Before | Now |
| :--- | :---: | :---: |
| `--list-profiles` | 108 ms | 58.9 ms |
| `-p errors --count`, 1M lines (full command) | 136 ms | 88.4 ms |

That’s 49 ms less for `--list-profiles` (nearly half) and 48 ms less for the full command—a 35% improvement. This aligns with what I estimated based on your imports (about 31 ms from `shutil` and `_colorize`, plus the rest of what they pulled in), so this time the estimate was reasonable.

Here is the breakdown for the 88 ms full command:

| What | Time | Share |
| :--- | :---: | :---: |
| Starting the Python interpreter (your previously measured 43 ms) | ~43 ms | ~49% |
| What `loggrep.py` does before searching | ~16 ms (59 - 43) | ~18% |
| Launching C and searching | ~29 ms | ~33% |

Half of the time is taken up by Python’s own startup process, which is independent of our code. The time contributed by `loggrep.py` has dropped from about 65 ms to around 16 ms.

What’s left to do in Python? Very little: those ~16 ms are accounted for by the imports of `json`, `subprocess`, and `re`, and removing them would cost more than the benefit they provide. The only way to achieve a significant reduction in time would be to move away from Python—specifically, by implementing the design change I mentioned (having the C code read `queries.json` and display the summary). That would bring the execution time for a command like this down from ~88 ms to about 30–40 ms; however, I have to decide whether it’s worth duplicating the interface and keeping both versions synchronized. For large files, it’s no longer relevant: the search process dominates the runtime, and with multithreading, that takes only 0.03 seconds.

As far as I’m concerned, this phase is complete. The repository is up to date, the automated tests are passing (445 out of 445), and the data supports these results.

What remains is step 2—the only item on the list I haven’t addressed yet. It involves having `log_searcher.exe` read `queries.json` and generate the summary itself, eliminating the need for Python in day-to-day use. This is essentially what I was planning to when I said the Python phase could be considered complete.

Here’s what that would entail:

Benefit: On my machine, a command like `-p errors --count` run against 1 million lines would drop from ~88 ms to about 30–35 ms. This estimate is based on my own measurements (the ~29 ms it already takes for the C program to launch and perform the search, excluding the ~43 ms overhead from Python). For large files like `big.log`, there would be no change, as the search process itself is the dominant factor.
Cost: It would require implementing a JSON parser in C (roughly 300 lines of code), along with logic to handle the `-p` flag, `queries.json`, and the summary generation. Features like color highlighting, regex patterns not supported by the C implementation, and Python-based exports would still require `loggrep.py`. This would result in two ways to run the program—both producing the same output—which would need to be kept in sync. Automated testing would help ensure this, just as it does now.

My take: This is only worthwhile if latency matters to you when working with small or medium-sized files—for instance, if I use it as a daily command-line tool where 88 ms is noticeable. If I'm working with large log files, the execution time is already in the 0.03–0.3 s range, making the improvement virtually imperceptible. The project can be considered fully complete even without this step.

But for now, I'll be doing it

### 01/12/2026

- Step 2 is done: `loggrep` is now a native program (`loggrep.c`). It reads `queries.json` and prints the same summary as `loggrep.py` without starting Python. New files: `loggrep.c`, `lg_json.h` (strict JSON reader), `lg_run.h` and `lg_delegate.h`. Whatever it does not cover is handed over to `loggrep.py`, so the answer is always the one `loggrep.py` would give.
- Coloured output now exists in C (`lg_scan.h`): dimmed line number, level colour, and every `-e` match in bold inverse video. With a regular expression and colours, the command still goes to Python.
- `selftest.py` grew from 445 to 525 checks: it now compares the native `loggrep` with `loggrep.py` (console, summary, exports, handed-over commands, command-line mistakes) and compares the coloured output of both inside a pseudo-terminal. On Windows there is no pty, so those 8 checks are skipped and it reports 517/517.
- Not everything arrived at once. The first delivery of this step left out the colour code in `lg_scan.h`, so on my side `loggrep` printed plain text in a terminal. The new self-test catches it (6 failures with the old file, none with the new one), and that part was rebuilt.

#### Checks:

- Windows: both programs compile with no warnings using `gcc -O2 -Wall -Wextra`, `selftest.py` passes 517/517, and the colours show correctly in `cmd` (red `ERROR`, bold red `CRITICAL`, matches in inverse video).
- Linux: 14 coloured commands compared byte by byte with `loggrep.py` in a pseudo-terminal, no differences. Both programs also cross-compile for Windows with MinGW with no warnings.

#### Times on my Windows PC (12 cores):

| Command | Python engine | C engine |
| :--- | :--- | :--- |
| `test.log` (1M lines) `-p errors --count` | 0.85 s | 0.02 s |
| `big.log` (5M lines) `-p errors --count` | 4.34 s | 0.08 s |
| `test.log` `-p ips --count` | | 0.04 s |
| `big.log` `-p ips --count` | | 0.16 s |

- The whole `-p errors --count` command on `test.log`, measured with `Measure-Command`, takes 30 to 41 ms. It was 88 ms when Python started first, so the estimate of 30 to 40 ms made on 19/11 was right.

-- Comments: This closes the project as it was planned. What was left over, such as speeding up `-i` with regexes and scanning regex blocks without fixed text in one go, stays as a possible improvement: with threads those searches already take tenths of a second. The only thing left is this README with the build guide and the benchmarks.
