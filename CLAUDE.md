# CLAUDE.md — Guide for an AI maintaining/extending the LeakGuard project

**Project name: LeakGuard.**

This file was written to explain the project to an AI assistant (Claude
or another model) working in this repo. Assumption: the model reading
this has no history with the project, but can read Python and follow
instructions step by step. **Apply every step, in order, without
skipping.**

---

## 1. WHAT this project is, WHAT it is for

**What it does:** A fully offline toolkit — static analysis (plus
limited runtime analysis) — for auditing the security of your own
company's Java applications compiled with GraalVM into native-image
(ELF binaries), fat/shaded JARs, and RPM packages.

**Purpose:** Answer the question "what information could leak out of
this distribution package?" — API keys, private keys/certificates,
internal hostnames/IPs, messaging broker addresses, internal
class/package/architecture names, debug symbols, config files that look
"encrypted" but whose key is actually embedded inside the binary.

**Who uses it:** An engineer/team auditing the security of their own
software. It is **NEVER** used to analyze software you don't own, crack
licensing/DRM, or gain unauthorized access to a production environment.

### Boundaries (do NOT make a change that VIOLATES these)

- These tools only do **static analysis** (+ optional runtime analysis,
  against the user's OWN authorized test process). They never:
  - send data to a remote server (NO network calls — never add one;
    every module must stay fully offline),
  - try to BREAK an encryption/license/DRM mechanism (searching for a
    key = "is this key sitting in the binary in plain sight?", NEVER
    "brute-force this cipher"),
  - write/modify anything (read-only; even `runtime_leak_test.sh` only
    takes a READ-ONLY memory dump via `gdb`, it never kills/modifies the
    process).
- `runtime_leak_test.sh` attaches to a running process with `gdb`. Do
  NOT make ANY change to this script that weakens its
  authorization/consent flow (e.g. do NOT add a feature like
  "automatically find and attach to every java process in production" —
  this easily turns into unauthorized access).
- `runtime_discover.sh` (the layer that finds a PID from a name) **stops
  by default and asks the user to pass `--all`** when multiple processes
  match — do NOT change this to "silently attach to all of them". When
  adding a new mode that broadens matching (e.g. "search across all
  containers"), keep the same "find, LIST, only act on all of them if
  explicitly asked" pattern.
- Real/live secrets or credentials (a real password, a real API key,
  real customer data) must **never** be embedded in code, tests, sample
  files, or commit messages. Tests always use FAKE/synthetic data (see
  §5).

---

## 2. File map

```
LeakGuard/
├── README.md                     # For the (human) user, English (default)
├── README.tr.md                  # For the (human) user, Turkish
├── CLAUDE.md                     # This file: for the AI maintainer
├── tools/
│   ├── analyze.py                 # MASTER CLI — single entry point, combines everything else
│   ├── secret_scanner.py          # Generic string+entropy+regex scanning (library + CLI)
│   ├── graalvm_config_audit.py    # GraalVM native-image config (reflect/resource-config.json) audit
│   ├── elf_pure.py                 # Pure-Python ELF section-header parser (NO external tools)
│   ├── rpm_pure.py                 # Pure-Python RPM lead/header/cpio parser (NO external tools)
│   ├── elf_inspect.sh              # RHEL: DEEP ELF analysis based on readelf/objdump/objcopy
│   ├── rpm_inspect.sh              # RHEL: FULL RPM analysis based on the real rpm/rpm2cpio (zstd included)
│   ├── runtime_leak_test.sh        # RHEL: memory/syscall analysis for a GIVEN PID (root, gdb, strace)
│   └── runtime_discover.sh         # RHEL: AUTOMATICALLY finds the PID from an RPM/JAR/binary/service
│                                    #       NAME, triggers runtime_leak_test.sh + cross-checks config files
├── samples/                        # Kept EMPTY — put temporary test fixtures here, DELETE after testing
└── reports/                        # Kept EMPTY — analysis output goes here (JSON/Markdown), should be in .gitignore
```

### Dependency graph (who imports whom)

```
analyze.py
  ├── secret_scanner.py        (scan_bytes, shannon_entropy, MIN_*_DEFAULT)
  ├── graalvm_config_audit.py  (CONFIG_FILENAMES, analyze_resource_config, analyze_class_list_config)
  ├── elf_pure.py              (ElfFile, ElfError, ELF_MAGIC)
  └── rpm_pure.py              (RpmPackage, RpmError, LEAD_MAGIC)
```

`secret_scanner.py` and `graalvm_config_audit.py` are **independent** of
each other and of `elf_pure`/`rpm_pure` (zero cross-dependencies) — each
one also runs standalone (it has its own `if __name__ == "__main__"`
CLI). `analyze.py` is the single file that imports and combines ALL of
them. **When adding a new format analyzer, follow this isolation rule**:
the new module must also be runnable on its own; `analyze.py` should
just "plug it in".

The same isolation rule applies to the shell scripts — with one
exception:
```
runtime_discover.sh  ──(calls as a subprocess)──>  runtime_leak_test.sh
```
`runtime_discover.sh` keeps its PID-finding logic to itself but passes
the PID it found to `runtime_leak_test.sh` as a PARAMETER (it does not
copy its source / `source` it). Keep this pattern when adding a new
"find PID from X" mode: don't touch `runtime_leak_test.sh` itself, just
add a new branch to the `case "$MODE" in ... esac` block in
`runtime_discover.sh`.

---

## 3. MANDATORY coding rules

A change that violates these rules is considered **wrong**, even if it
passes tests:

1. **At the very top of every `tools/*.py` file** (right after the
   docstring, BEFORE every other `import`), this line must be present:
   ```python
   from __future__ import annotations
   ```
   **Why:** RHEL 8/9's default `python3` is usually **3.9** (sometimes
   older on some RHEL8 installs). Modern type hints like `float | None`,
   `dict[str, int]` **crash with a TypeError at import time** on Python
   versions before 3.10, without this line. We made this exact mistake
   and fixed it ourselves in this project (in `secret_scanner.py` and
   `graalvm_config_audit.py`) — don't repeat it. Don't forget this when
   adding a new file, and put the line **truly at the very top of the
   file** (if you put it after an `import` line you get `SyntaxError:
   from __future__ imports must occur at the beginning of the file` —
   we hit that one too).

2. **Standard library only.** Never make a package that needs `pip
   install` a hard dependency (this would break the offline/air-gapped
   guarantee). Exception: an **optional** third-party import, wrapped in
   try/except, with a clear error message if missing (like the zstd
   support in `rpm_pure.py`), is acceptable — but it must never be
   mandatory.

3. **No module makes network requests.** Importing/using `urllib`,
   `requests`, `socket` (for outgoing connections, not listening) is a
   hard red line in this project.

4. **Path-separator normalization.** When joining a file/archive path as
   a string, ALWAYS use `/`, never the OS-dependent `os.sep` or the raw
   string that `Path.relative_to()` returns — on Windows it returns `\`,
   which SILENTLY breaks `"/"`-based parsing like `rsplit("/", 1)` (we
   hit this exact bug in `graalvm_config_audit.py`: see §6 "Known past
   bugs"). Rule: when producing a label/path, write
   `str(p.relative_to(root)).replace("\\", "/")`, never bare
   `str(p.relative_to(root))`.

5. **Turkish docstrings/comments, English identifiers.** Follow the
   existing style in the source files: function/variable names in
   English, explanatory text in Turkish. This is a deliberate,
   established convention for the source code — do not change it (this
   is separate from the Markdown documentation files, which are English
   by default with a Turkish translation; see README.md/README.tr.md).

6. **Every finding must carry a "severity"**: `high` / `medium` / `low`
   / `info`. When adding a new rule/analysis, add it to `analyze.py`'s
   `SEVERITY_MAP` (for secret_scanner rules) or to the relevant analysis
   function's own `severity` field (graalvm_config_audit style). When
   choosing severity, ask: "if I see this, do I need to look at it RIGHT
   AWAY (high/medium), or is it just a hint (low/info)?"

7. **Add a magic-byte check to `detect_kind()` in `analyze.py` for every
   new file type** — don't rely on the extension (a binarized file may
   have the wrong/missing extension).

---

## 4. STEPS TO FOLLOW when adding something new

### 4.1. Adding a new "leak rule" (regex) — the EASIEST change

1. Add a line to the `RULES` list in `tools/secret_scanner.py`:
   `("rule_name", re.compile(rb"..."))`.
   - The regex must be a **bytes** pattern (`rb"..."` or `b"..."`),
     because scanning happens over the raw byte stream.
   - The rule name should be `snake_case` and descriptive (e.g.
     `internal_vpn_host`).
2. Add a severity for this rule to the `SEVERITY_MAP` dict in
   `tools/analyze.py` (if you don't, it defaults to `"info"` — sometimes
   that's the right call, but usually make it a deliberate choice).
3. **Test it** (see §5) — PROVE on a real synthetic sample that the rule
   actually matches; don't settle for "the code compiled".

### 4.2. Adding a new file FORMAT analyzer (e.g. .deb, .tar, .class bytecode)

1. Write a NEW, INDEPENDENT module named `tools/<format>_pure.py` (it
   must not depend on any other `tools/*.py` file — stdlib only).
   - Put the `from __future__ import annotations` line from §3.1 at the
     top of the file.
   - Write its own `if __name__ == "__main__": main()` CLI (follow the
     argparse layout of the other `*_pure.py` files).
   - Expose functions/classes usable when the module is imported
     (side-effect-free), e.g. `class DebPackage: ...` /
     `def parse_deb(data: bytes) -> DebPackage`.
2. Update `tools/analyze.py`:
   - Add the new module to the `import` block at the top.
   - Define the format's magic bytes as a constant (e.g. `DEB_MAGIC =
     b"!<arch>\n"`) and add an `elif` branch to `detect_kind()`.
   - Write a function named `analyze_<format>_blob(data, label, ctx,
     depth)` (use the existing `analyze_elf_blob`/`analyze_rpm_blob` as
     a TEMPLATE): parse it, on error record it with `ctx.add(...,
     "info", {"error": str(e)})` and `return`, on success feed the
     content to `run_secret_scan()` and, if there are nested files, to
     `analyze_blob()` (RECURSIVELY, with `depth + 1`).
   - Add the new `kind` to the main `if/elif` chain in `analyze_blob()`.
3. Produce a synthetic test file (see §5), scan it with `analyze.py`,
   verify the expected findings appear, DELETE the test file.
4. Add the new module to the tool table in README.md/README.tr.md and
   to the file map in CLAUDE.md §2.

### 4.3. Tuning severity thresholds / entropy thresholds

- `secret_scanner.py` → `MIN_ENTROPY_DEFAULT` (string-based, local
  entropy; default 4.3).
- `analyze.py` → the `7.0` threshold inside `check_whole_file_entropy()`
  (over the ENTIRE file, the "this is probably an encrypted/compressed
  block" heuristic). **Before changing this threshold, re-run the
  entropy calibration test in §5** — on small samples (< 1KB), even
  genuinely random data can't reach the theoretical maximum (8.0) — this
  is a statistical fact (see §6) — so don't blindly raise the threshold.

---

## 5. Testing method — APPLY AFTER EVERY CHANGE

This project does NOT and should NOT contain any **real**
customer/company binary. So verify every change with **synthetic**
files built by hand in Python. Procedure:

1. Open a temporary, easily recognizable folder under `samples/`, named
   with an underscore prefix like `_test_` or `_e2e_`.
2. Build a fake file (in a separate `heredoc`/script, using Python) that
   produces the scenario you want to test:
   - **Fake JAR:** with `zipfile.ZipFile`, writing a `.properties` file
     containing a fake secret and/or a fake
     `META-INF/native-image/**/*.json`.
   - **Fake ELF:** build a minimal ELF64 header + section header table +
     `.rodata` section by hand with `struct.pack` (this is the method
     used to test `elf_pure.py` in this project — if you need an
     example, it's in the git history/conversation log; otherwise from
     scratch: 64-byte ELF64 header, then section data, then shstrtab,
     then the section header table).
   - **Fake RPM:** lead (96 bytes, magic `\xed\xab\xee\xdb`) + signature
     header (empty, `nindex=0, hsize=0`, padded to an 8-byte boundary) +
     main header (tag/value pairs: NAME/VERSION/RELEASE/ARCH/
     PAYLOADCOMPRESSOR/PAYLOADFORMAT/PREIN/POSTIN/BASENAMES/DIRNAMES/
     DIRINDEXES — **do NOT pad the main header**, only the signature
     header is padded, this is an RPM format rule) +
     `gzip.compress(cpio_bytes)` payload. cpio "newc" format: each entry
     is `"070701"` + 13 fields × 8 hex characters (110-byte header) +
     name (NUL-terminated, padded to 4 bytes) + content (padded to 4
     bytes); the last entry is named `"TRAILER!!!"`, size 0.
3. Run the relevant tool (`python tools/analyze.py <test-file> ...` or
   `secret_scanner.py`/`graalvm_config_audit.py`/`elf_pure.py`/
   `rpm_pure.py` directly) and PROVE from the console/JSON output that
   the expected finding actually appears (just "it didn't error" is not
   enough — check "did it find the RIGHT thing").
4. When done testing, DELETE the `samples/_test_*` and `reports/_test_*`
   folders (this repo doesn't keep test fixtures permanently — generate
   fresh synthetic data every time).
5. Regression check: run at least these three commands and make sure
   none of them error/traceback:
   ```powershell
   python tools\secret_scanner.py tools\secret_scanner.py
   python -c "import sys; sys.path.insert(0,'tools'); import analyze, graalvm_config_audit, elf_pure, rpm_pure; print('OK')"
   ```
6. For the shell scripts (`*.sh`), if you don't have RHEL access, at
   least run a syntax check with `bash -n tools/elf_inspect.sh` (and the
   others) — this works from Git Bash on Windows too.

**Never** say "it probably works" and leave it untested. This project is
a security tool; a silent wrong answer (a false negative) is more
dangerous than not working at all.

---

## 6. Known past bugs (DO NOT REPEAT)

Bugs that were actually made and fixed while developing this project —
don't make them again:

1. **Windows path separator:** in `graalvm_config_audit.py`,
   `str(p.relative_to(root))` returns `\` on Windows, which SILENTLY
   broke the `"/"`-based `rsplit` matching (the file was found but no
   finding was ever produced). Fix: the normalization rule in §3.4.
2. **GraalVM pattern strings carry their own regex anchors:** the
   `pattern` field inside `resource-config.json` (e.g. `".*\\.jks$"`) is
   GraalVM's OWN regex; us writing a meta-regex with a `$` anchor asking
   "does this string END with .jks" collided with the pattern's own
   literal `$` character, and the match was missed. Fix: do NOT use
   `$`/`^` anchors in the meta-regex, use `\b` (word boundary) or plain
   substring search instead.
3. **The RPM main header is NOT padded:** only the signature header is
   padded to an 8-byte boundary (an RPM format rule). If you also pad
   the main header, extra zero bytes end up between the computed `pos`
   and the payload's real start, and gzip/xz decompression fails with a
   "corrupt data" error.
4. **Name collision between container and children in dump-dir:**
   trying to dump an RPM/ZIP's RAW bytes to `dump_dir/<label>` while
   also writing its contents to `dump_dir/<label>/<inner-path>` causes a
   "same name can't be both a file and a directory" error on Windows
   (WinError 183). Fix: do NOT dump the container's (RPM/ZIP) own raw
   bytes; only dump leaf files and (for ELF specifically, using a `::`
   separator and non-colliding names) sections.
5. **Entropy doesn't reach the theoretical maximum on small samples:** a
   genuinely random 300-byte sample statistically measures (because the
   sample is small) around ~7.2-7.4 entropy, not 8.0. A fixed threshold
   (e.g. 7.5) can miss small "encrypted" files. Fix: calibrate the
   threshold safely above what plain text/base64 can reach (~6.0) but
   below what small-sample random data reaches (~7.2+) — currently 7.0.
6. **`from __future__ import annotations` must be TRULY at the top of
   the file:** putting it AFTER an `import` line gives you
   `SyntaxError: from __future__ imports must occur at the beginning of
   the file`. It must come right after the docstring, before every
   `import`.

---

## 7. Quick health check (run after finishing a change)

```powershell
cd <project-folder>
python -c "import sys; sys.path.insert(0,'tools'); import analyze, secret_scanner, graalvm_config_audit, elf_pure, rpm_pure; print('All modules OK')"
python tools\secret_scanner.py tools\secret_scanner.py
```

Both commands must run error-free; the second one should print at least
one finding (the rules matching their own definition text). If you see
an error/traceback, do NOT consider the change finished.
