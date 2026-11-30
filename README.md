# LeakGuard

*[Türkçe](README.tr.md)*

A **fully offline** toolkit for auditing your own GraalVM native-image
binaries, fat/shaded JARs, and RPM packages. Goal: systematically answer
the question "what information could leak out of this distribution
package (API keys, internal hostnames, messaging topic names, encryption
keys, internal class/package architecture, etc.)?"

> **Scope:** These tools are designed to be used only on software you
> **own / are authorized to test**. `runtime_leak_test.sh` attaches to a
> running process with `gdb` — only run it against your own process in
> your own test environment.
>
> **Offline guarantee:** every Python tool under `tools/` uses ONLY the
> standard library — no internet access or `pip install` required. This
> works even on an air-gapped analysis workstation. The shell scripts use
> system packages already installed on RHEL (rpm, binutils, gdb, strace),
> which also require no internet access.

---

## Quick start — `analyze.py` (single entry point)

Whether you've been handed a JAR, an RPM, a bare native-image binary, or
a whole distribution folder containing all of the above, start with
**one command**:

```powershell
python tools\analyze.py C:\any\file-or-folder --out reports\report.json --md reports\report.md --dump-dir reports\dump
```

This command **automatically**:
- detects the file type from magic bytes (ELF / JAR-ZIP / RPM / plain file),
- descends into JARs, nested JARs (`BOOT-INF/lib/*.jar`), RPM payloads,
  and **ELF binaries embedded inside RPMs**,
- runs secret/entropy scanning and GraalVM config auditing at every layer,
- flags suspicious high-entropy blocks that look "encrypted/compressed",
- produces a single JSON + Markdown report, sorted by **severity**
  (high/medium/low/info),
- with `--dump-dir`, also writes every scanned layer (nested jar
  contents, files extracted from RPMs, ELF sections) to disk — for later
  manual review / Ghidra, etc.

**Recommended first command — point it at your real distribution folder:**

```powershell
python tools\analyze.py <distribution-folder> --out reports\full.json --md reports\full.md --dump-dir reports\dump
```

Read the report via `reports\full.md` first (high/medium findings as a
table), then check `reports\full.json` for detail.

### Key options

| Option | Description |
|---|---|
| `--min-entropy` | High-entropy threshold (default 4.3; for string-based scanning) |
| `--max-depth` | Limit on descending into nested archives/binaries (default 6) |
| `--max-file-size-mb` | Files larger than this are skipped (default 500 — memory risk); use the RHEL `.sh` tools for large files (disk-based/streaming) |
| `--dump-dir` | Also physically write every layer to disk |

---

## Tools (detailed / individual usage)

| Tool | Runs on | What it does |
|---|---|---|
| **[`tools/analyze.py`](tools/analyze.py)** | Windows / Linux (stdlib Python 3.9+) | **Master CLI** — the quick start above. Combines every other module. |
| [`tools/secret_scanner.py`](tools/secret_scanner.py) | Windows / Linux | String + Shannon-entropy + regex scanning over ELF/JAR/ZIP/plain files/directories (API keys, private keys, JDBC/AMQP/Kafka URIs, internal IPs, password assignments...) |
| [`tools/graalvm_config_audit.py`](tools/graalvm_config_audit.py) | Windows / Linux | Finds `META-INF/native-image/**/*.json` (reflect/resource/serialization-config) files inside a JAR or extracted directory, reporting secret-file patterns that may get embedded in the binary and exposed internal class names |
| [`tools/elf_pure.py`](tools/elf_pure.py) | Windows / Linux (**no external tools needed**) | Parses the ELF section header table in pure Python, checks for debug sections, dumps sections as `.bin` files |
| [`tools/rpm_pure.py`](tools/rpm_pure.py) | Windows / Linux (**no external tools needed**) | Parses the RPM lead/signature/header in pure Python (metadata, scriptlets, file list), decompresses the payload (gzip/xz/bzip2; optional `zstandard` package for zstd) and extracts the cpio contents |
| [`tools/elf_inspect.sh`](tools/elf_inspect.sh) | RHEL 8/9 (binutils) | More complete ELF analysis using `readelf`/`objdump`/`objcopy` (segment table, dynamic links, disassembly prep) |
| [`tools/rpm_inspect.sh`](tools/rpm_inspect.sh) | RHEL 8/9 (rpm, cpio) | Full RPM analysis with the real `rpm`/`rpm2cpio` (all compression types including zstd, signature verification) |
| [`tools/runtime_leak_test.sh`](tools/runtime_leak_test.sh) | RHEL 8/9 (gdb, strace), root | For a **given PID**: environment variables, open files/sockets, dump of writable memory regions, short syscall observation |
| [`tools/runtime_discover.sh`](tools/runtime_discover.sh) | RHEL 8/9 (rpm/pgrep/systemctl), root | **Automatically finds** the PID of the running process from an **RPM package name / JAR path / binary name / systemd service name**, cross-checks whether the RPM's config/key/certificate files are actually open at runtime, then triggers `runtime_leak_test.sh` against that PID |

**When is `analyze.py` enough, and when should you move to the `.sh` scripts?**
- `analyze.py` is always enough for initial triage, and works from Windows too.
- If `rpm_pure.py` can't open a **zstd**-compressed RPM (some RHEL9
  packages use zstd by default), or if `elf_pure.py` can't answer a
  question that needs segment/dynamic-symbol-level detail, switch to the
  RHEL `.sh` scripts (real `rpm2cpio`/`readelf`).
- Real disassembly (function logic, license checks, etc.) always needs
  Ghidra/radare2/objdump — these tools don't provide that, only prepare
  the raw data (section dumps) that feeds into it.

---

## Recommended workflow (step by step, if you want to do it manually)

If you don't know the config encryption mechanism, the ordering below is
built around answering **"is the key inside the binary?"** first (which
`analyze.py` already does in one pass — the steps below show what it
does "under the hood"):

### 1. JAR/config scanning

```powershell
python tools\secret_scanner.py app.jar --out reports\app_secrets.json
python tools\graalvm_config_audit.py app.jar --out reports\app_graalcfg.json
```

If `graalvm_config_audit.py` reports **"high"** severity findings (e.g.
a `pattern` in `resource-config.json` matching `*.jks`, `*.pem`,
`secret`), it means those files are likely **embedded inside the binary
during the native-image build**.

### 2. Open the RPM

From Windows (offline, no external tools):
```powershell
python tools\rpm_pure.py package.rpm --extract-dir reports\rpm_extract --out reports\rpm_meta.json
python tools\secret_scanner.py reports\rpm_extract --out reports\rpm_secrets.json
```

On RHEL (full, including zstd and signature verification):
```bash
chmod +x tools/*.sh
./tools/rpm_inspect.sh package.rpm reports/rpm_out
python3 tools/secret_scanner.py reports/rpm_out/extracted --out reports/rpm_secrets.json
```

Also read the `scriptlets.txt`/scriptlet output **manually** — these are
free-form shell files and the regex rules may not catch every pattern.

### 3. Inspect the native-image ELF binary

From Windows (offline):
```powershell
python tools\elf_pure.py native-image-binary --dump-dir reports\elf_sections --out reports\elf_meta.json
python tools\secret_scanner.py reports\elf_sections --out reports\elf_secrets.json --no-recurse-archives
```

On RHEL (full, including disassembly prep):
```bash
./tools/elf_inspect.sh /path/to/native-image-binary reports/elf_out
```

If you need deeper disassembly:
```bash
objdump -d /path/to/binary > reports/elf_out/disasm.txt
r2 -A /path/to/binary        # radare2
ghidra                        # GUI, import as a project and analyze
```

### 4. (Optional, most sensitive step) Runtime memory test

Only in **your own test environment**, against a process **you
started and are authorized to test**.

**If you don't already know the PID** (usually the case — you have an
RPM package name, JAR path, or systemd service name, not a PID), start
with `runtime_discover.sh` — it finds the PID automatically:

```bash
chmod +x tools/*.sh

# From an RPM package name (uses the systemd service if one exists,
# otherwise matches the file list against running processes; also shows
# whether the package's config/key/certificate files are OPEN at
# runtime):
sudo ./tools/runtime_discover.sh --rpm my-application

# From a JAR file path/name:
sudo ./tools/runtime_discover.sh --jar /opt/app/app.jar

# From a native-image binary:
sudo ./tools/runtime_discover.sh --binary /opt/app/bin/native_app

# From a systemd service name (most reliable):
sudo ./tools/runtime_discover.sh --service my-application.service
```

This triggers `runtime_leak_test.sh` for you, with the correct PID. **If
you already know the PID**, go directly:

```bash
sudo ./tools/runtime_leak_test.sh <PID> reports/runtime_out 15
python3 tools/secret_scanner.py reports/runtime_out/mem_dumps --out reports/runtime_secrets.json --no-recurse-archives --min-entropy 4.6
```

This step answers: **"the config is encrypted on disk, but is it sitting
decrypted in memory?"** and (in `--rpm` mode) **"which config/key file in
the package is actually used at runtime, and which is just sitting on
disk unused?"**

---

## Moving to RHEL and first run (if you don't have access to that environment yet)

Everything in this folder is a plain text file (Python + Bash scripts) —
there is NO compiled/platform-specific binary. So **copying the whole
folder as-is** is enough; no extra install/build step is needed.

### 1. Transfer the folder to the RHEL machine

Since your environment is offline, pick whatever method fits your
organization's data-transfer procedure. Common options:

- **USB/external drive** (most likely for air-gapped environments) —
  run it through your organization's file-scanning/approval process.
- **`scp`/`rsync`/WinSCP** — if there's any internal network path
  between this Windows machine and the RHEL box (even without internet):
  ```powershell
  scp -r LeakGuard user@rhel-host:/home/user/
  ```
- **An internal Git/artifact server** — push there and pull from RHEL.

For convenience, I can also prepare a single `.zip` file — one file is
enough to carry over.

### 2. First checks on RHEL (do these in order)

```bash
cd LeakGuard

# 1) Check the Python version — this matters:
python3 --version
```

**If the output is `Python 3.6.x`** (some RHEL8 installs still ship
Python 3.6 as `python3`, and that version doesn't support
`from __future__ import annotations` — the Python tools will fail at
import time):

```bash
# RHEL8/9 can usually install a newer version via the module stream:
sudo dnf module list python3*        # see available versions
sudo dnf module enable python39      # or python311/python312, if available
sudo dnf install python39            # or: python3.9, python3.11, etc.
python3.9 --version                  # verify, and use 'python3.9' instead of 'python3' below
```

Any version 3.7 and up works safely (3.9+ recommended).

```bash
# 2) Make the scripts executable (copying/unzipping may have reset
#    permissions):
chmod +x tools/*.sh

# 3) Health check (same as CLAUDE.md §7):
python3 -c "import sys; sys.path.insert(0,'tools'); import analyze, secret_scanner, graalvm_config_audit, elf_pure, rpm_pure; print('All modules OK')"
python3 tools/secret_scanner.py tools/secret_scanner.py
```

Both commands should run without errors; the second one should print at
least one finding (the rules matching their own definition text — that's
normal, not a real leak, just proof the tool works).

### 3. Real analysis — recommended order (low-risk to higher-risk)

1. **Read-only/static analysis first** (touches nothing on the system):
   ```bash
   python3 tools/analyze.py /path/to/app.jar --out reports/app.json --md reports/app.md
   ```
2. **Then deep RHEL-specific static analysis** (with the real
   `rpm`/`readelf` tools, still read-only):
   ```bash
   ./tools/rpm_inspect.sh /path/to/package.rpm reports/rpm_out
   ./tools/elf_inspect.sh /path/to/native-image-binary reports/elf_out
   ```
3. **Finally, only if needed, runtime analysis** (needs root, briefly
   attaches to a running process with `gdb` — try it against a harmless
   test process first, not directly against prod):
   ```bash
   sudo ./tools/runtime_discover.sh --service my-application.service
   ```

If you hit an error or unexpected output at any step, paste the output
back — we can debug it together (I don't have RHEL access here, so I can
only work from the output you share).

---

## For an AI asked to maintain / extend this project

See [`CLAUDE.md`](CLAUDE.md) — it covers the codebase map, how to add
new rules/analyzers, the testing method, and the security/ethics
boundaries.

---

## Next steps / extension ideas

- **Custom regex rules**: if you share your company's real internal
  domain pattern, messaging broker naming convention, license server URL
  template, etc., I can add targeted rules to `secret_scanner.py`'s
  `RULES` list (lowering the false-positive rate).
- **CFR/Vineflower decompile automation**: if a distribution still
  contains plain `.class` files, automatic decompiling + a readability
  report could be added.
- **CI integration**: a step could be added to your build pipeline that
  automatically runs every release RPM/JAR through `analyze.py` and
  fails the build on a "high" finding.
- **Key-management recommendations**: if steps 1–3 confirm "the key is
  embedded in the binary", we can work together on the alternatives
  (environment variable + separately distributed key, HSM/Vault
  integration, excluding the config at build time via native-image's
  `-H:-IncludeResources`).

Tell me which artifact you want to start with (JAR, RPM, native binary)
and we can work through your real file together.
