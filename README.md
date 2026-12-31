# Hybrid DOD Static Security Auditor (Zig + Python)

A low-overhead static taint-analysis and secret-exposure pipeline built with mechanical sympathy—designed to run fast on constrained hardware (zero local GPU, minimal RAM) while staying within free-tier LLM rate limits.

## Architecture Overview

Sending entire repositories to an LLM is slow, expensive, and noisy. This tool solves that by splitting static auditing into a three-stage deterministic-to-semantic funnel:

```text
GitHub REST API ─► [scout.py] ──► seen.tsv (O(1) pushed_at deduplication)
                       │
                       ▼ (Stage 1: gitleaks + artifact/entropy scan)
                 [scanner.zig] ──► Comptime 256-byte dispatch + O(1) 256 KB read buffer
                       │
                       ▼ (Stage 2: 9-byte SoA MultiArrayList -> JSONL stream)
                 [auditor.py]  ──► Sink prioritization + OpenRouter :free failover
                       │
                       ▼ (Stage 3: 31-line context window taint check)
          targets/<repo>_report.json  |  watchlist.jsonl
```

1. **Stage 1 — Discovery, Deduplication & Exposure Triage (`scout.py`):**
   - Queries the GitHub REST API for recently updated repositories matching custom scope filters.
   - Maintains an append-only `seen.tsv` (`full_name` + `pushed_at`) lookup table to skip unchanged repositories in `O(1)` before cloning or spending LLM requests.
   - Runs `gitleaks` alongside deterministic filesystem checks for forgotten `.env` files, local SQLite databases, debug logs, and Jupyter notebooks (`.ipynb`) containing saved execution outputs.

2. **Stage 2 — Data-Oriented Hot-Path Scanner (`scanner.zig`):**
   - Written in **Zig 0.16** using **Data-Oriented Design (DOD)** principles.
   - Uses `std.MultiArrayList` (**Structure of Arrays — SoA**) to store candidate hits (`file_idx`, `line_num`, `kind` — 9 bytes per record) in contiguous memory arrays, maximizing CPU cache locality and eliminating struct alignment padding.
   - Normalizes relative file paths into a flat contiguous string pool + `u32` offset table (6NF-inspired deduplication) and reuses a **single 256 KB file read buffer** (`O(1)` file-read memory regardless of repository size).
   - Evaluates source lines in a single pass using a **compile-time 256-entry first-byte dispatch table** (`DISPATCH_TABLE` in `.rodata`), skipping minified bundles, test directories, and comments before emitting JSONL over `stdout`.

3. **Stage 3 — Semantic Taint Analysis (`auditor.py`):**
   - Reads the JSONL stream from the Zig binary, prioritizes high-impact sinks (`exec_proc` → `eval_code` → `deserialization` → `sql_query` → `file_io`), and caps requests per file/repository.
   - Extracts a 31-line context window around each flagged sink and queries OpenRouter `:free` models via native `curl` pipes (`--data-binary @-`).
   - Strips `<think>` reasoning blocks and automatically rotates across multiple model families (`gemma-4-26b-a4b-it:free`, `gemma-4-31b-it:free`, `glm-5.3:free`, `flint-v1.1:free`, `particle-1:free`, `openrouter/free`) on HTTP `429`/`502`/`503`/`504` responses.
   - Retains repositories with `HIGH`/`MEDIUM` confidence findings or secret exposures, while logging `LOW` confidence signals to `watchlist.jsonl` and purging clean clones automatically.

## Requirements

- **Zig** (`0.16+`)
- **Python** (`3.11+`, standard library only — zero third-party `pip` dependencies)
- **curl** & **git**
- **gitleaks** _(optional, recommended for commit-history secret scanning)_
- A free **GitHub Personal Access Token** (`GITHUB_TOKEN`) for repository discovery
- A free **OpenRouter API Key** (`PROCESS_TOKEN`) for LLM taint verification

## Quick Start

1. **Compile the Zig DOD scanner with native CPU optimizations:**

   ```bash
   zig build-exe scanner.zig -O ReleaseFast -mcpu=native
   ```

2. **Provide `GITHUB_TOKEN` and `PROCESS_TOKEN` to the process environment:**
   Inject both variables using your preferred secret manager, session export, or encrypted keyring:

   ```bash
   export GITHUB_TOKEN="your_github_token_here"
   export PROCESS_TOKEN="your_openrouter_api_key_here"
   ```

   _(For quick local testing only, the scripts also fall back to reading a local `.env` file—keep in mind that plaintext dotfiles on disk carry inherent exposure risks compared to ephemeral or keyring-backed injection)._

3. **Run the automated scout & audit pipeline:**

   ```bash
   python scout.py "mcp server language:Python language:TypeScript size:<5000 stars:>40"
   ```

   Or audit a local repository directly:

   ```bash
   python auditor.py /path/to/local/repo
   ```

## Output Artifacts

- `targets/<owner>__<repo>_report.json`: Detailed exposure and taint-flow report for repositories with `HIGH`/`MEDIUM` signals (local clone is retained for manual PoC verification).
- `watchlist.jsonl`: Lightweight append-only log of repositories exhibiting `LOW` input-sanitization hygiene signals (local clone is automatically purged to save disk space).
- `seen.tsv`: Append-only scan state (`repo\tpushed_at\tstatus`) preventing duplicate clones and redundant LLM calls across runs.

## Disclaimer

This tool is intended strictly for authorized security research, code review, and educational purposes. Never test discovered credentials against live infrastructure or disclose vulnerabilities publicly before coordinating with maintainers.
