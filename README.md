# Hybrid DOD Static Security Auditor (Zig + Python)

A low-overhead static taint-analysis and secret-exposure pipeline built to run on constrained hardware (zero local GPU, minimal RAM) while staying within free-tier LLM rate limits.

## Architecture Overview

Sending entire repositories to an LLM is slow, expensive, and noisy. This tool solves that by splitting static auditing into a three-stage deterministic-to-semantic funnel:

1. **Stage 1 — Exposure & Artifact Triage (`scout.py`):**
   - Queries the GitHub REST API for recently updated repositories matching custom scope filters.
   - Runs `gitleaks` alongside deterministic filesystem checks for forgotten `.env` files, local SQLite databases, debug logs, and Jupyter notebooks (`.ipynb`) containing saved execution outputs.
2. **Stage 2 — Data-Oriented Hot-Path Scanner (`scanner.zig`):**
   - Written in **Zig 0.16** using **Data-Oriented Design (DOD)** principles.
   - Uses `std.MultiArrayList` (**Structure of Arrays — SoA**) to store candidate hits (`file_idx`, `line_num`, `kind`) in contiguous memory arrays, maximizing CPU cache locality and avoiding struct alignment padding.
   - Normalizes file paths into an indexed table (6NF-inspired deduplication) and allocates everything inside a single `ArenaAllocator` for zero heap fragmentation.
   - Evaluates lines against a compile-time static rule table (`SINK_RULES`), skipping minified bundles, test directories, and commented lines before emitting JSONL over `stdout`.
3. **Stage 3 — Semantic Taint Analysis (`auditor.py`):**
   - Reads the JSONL stream from the Zig binary, extracts a tight context window around each flagged sink, and queries free-tier LLM endpoints via native `curl` pipes (`--data-binary @-`).
   - Automatically rotates across multiple model families (`Llama-3.3-70B-Instruct`, `gpt-4o-mini`, `Codestral-2501`) upon HTTP `429` rate limits.
   - Retains repositories with `HIGH`/`MEDIUM` confidence findings or secret exposures, while logging `LOW` confidence code-hygiene signals to `watchlist.jsonl` for manual architectural review.

## Requirements

- **Zig** (`0.16+`)
- **Python** (`3.11+`, standard library only — zero third-party `pip` dependencies)
- **curl** & **git**
- **gitleaks** _(optional, recommended for commit-history secret scanning)_
- A free GitHub Personal Access Token (`GITHUB_TOKEN`) with access to GitHub Models

## Quick Start

1. **Compile the Zig DOD scanner with native CPU optimizations:**

   ```bash
   zig build-exe scanner.zig -O ReleaseFast -mcpu=native
   ```

2. **Provide your `GITHUB_TOKEN` to the process environment:**
   Inject the variable using your preferred secret manager, session export, or encrypted keyring:

   ```bash
   export GITHUB_TOKEN="your_github_token_here"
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

## Disclaimer

This tool is intended strictly for authorized security research, code review, and educational purposes. Never test discovered credentials against live infrastructure or disclose vulnerabilities publicly before coordinating with maintainers.
