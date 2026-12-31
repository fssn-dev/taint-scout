import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Load local .env automatically if present
env_file = BASE_DIR / ".env"
if env_file.exists():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.strip().split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

API_HOST = ".".join(["api", "github", "com"])

IGNORE_PARTS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "docs",
    "examples",
    "test",
    "tests",
    "_tests_",
    "__tests__",
    "spec",
}

CODE_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".c",
    ".cpp",
    ".h",
    ".zig",
    ".rb",
    ".php",
}

SENSITIVE_FILE_PATTERN = re.compile(
    r"(^\.env(\..+)?$|\.pem$|\.key$|\.p12$|\.pfx$|\.sqlite3?$|\.db$|"
    r"(^|[._-])(secret|secrets|credential|credentials|dump|backup)s?\.(json|yaml|yml|toml|ini|xml|txt|sql|bak|csv)$|"
    r"notes?\.txt$|id_rsa|id_ed25519)",
    re.IGNORECASE,
)

# High-entropy token prefixes only (avoids documentation/placeholder false positives)
SECRET_TOKEN_PATTERN = re.compile(
    r"(sk-(?:proj-|live-)?[a-zA-Z0-9]{24,}|ghp_[a-zA-Z0-9]{30,}|"
    r"AIza[0-9A-Za-z\-_]{35}|eyJ[a-zA-Z0-9_\-]{15,}\.eyJ[a-zA-Z0-9_\-]{15,})"
)


def load_seen_repos(seen_file: Path) -> dict[str, str]:
    """Loads {full_name: last_pushed_at} from append-only seen.tsv."""
    seen: dict[str, str] = {}
    if not seen_file.exists():
        return seen
    for line in seen_file.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0]:
            seen[parts[0]] = parts[1]
    return seen


def record_seen_repo(seen_file: Path, full_name: str, pushed_at: str, status: str):
    """Appends a single TSV record in O(1) without rewriting the file."""
    with seen_file.open("a", encoding="utf-8") as f:
        f.write(f"{full_name}\t{pushed_at}\t{status}\n")


def search_repositories(query: str, per_page: int = 15) -> list[dict]:
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("Error: GITHUB_TOKEN is not set in environment.", file=sys.stderr)
        sys.exit(1)

    params = urllib.parse.urlencode(
        {"q": query, "sort": "updated", "order": "desc", "per_page": min(per_page, 100)}
    )
    url = f"https://{API_HOST}/search/repositories?{params}"

    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "dod-static-auditor",
        },
    )

    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("items", [])


def scan_exposures(target_path: Path) -> tuple[list[str], list[str]]:
    """Returns (confirmed_leaks, suspicious_filenames)."""
    confirmed_leaks = []
    suspicious_files = []
    leak_report = BASE_DIR / "gitleaks_tmp.json"
    leak_report.unlink(missing_ok=True)

    # 1. Run gitleaks if installed on host
    if shutil.which("gitleaks"):
        subprocess.run(
            [
                "gitleaks",
                "detect",
                "--source",
                str(target_path),
                "--report-format",
                "json",
                "--report-path",
                str(leak_report),
                "--exit-code",
                "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if leak_report.exists():
            try:
                leaks = json.loads(leak_report.read_text(encoding="utf-8")) or []
                for leak in leaks:
                    f_path = leak.get("File", "")
                    if not any(p in Path(f_path).parts for p in IGNORE_PARTS):
                        confirmed_leaks.append(
                            f"Gitleaks [{leak.get('RuleID')}]: {f_path}:{leak.get('StartLine')}"
                        )
            except Exception:
                pass
            finally:
                leak_report.unlink(missing_ok=True)

    # 2. Check for forgotten local DBs, .env files, debug notes, or saved notebook outputs
    for path in target_path.rglob("*"):
        if any(part in IGNORE_PARTS for part in path.parts) or not path.is_file():
            continue

        rel = str(path.relative_to(target_path))

        if (
            path.suffix.lower() not in CODE_EXTENSIONS
            and SENSITIVE_FILE_PATTERN.search(path.name)
            and not path.name.endswith((".example", ".sample", ".template"))
        ):
            suspicious_files.append(f"Sensitive/Debug file: {rel}")

        if (
            path.suffix.lower() in {".ipynb", ".txt", ".log", ".json", ".env"}
            and path.stat().st_size < 1_000_000
        ):
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                if SECRET_TOKEN_PATTERN.search(content):
                    confirmed_leaks.append(
                        f"High-entropy token pattern in {path.suffix}: {rel}"
                    )
            except Exception:
                pass

    return confirmed_leaks, suspicious_files


def run_pipeline(query: str, limit: int = 5):
    print(f"[*] Querying GitHub API for targets: {query}")
    repos = search_repositories(query, per_page=max(limit * 4, 20))
    work_dir = BASE_DIR / "targets"
    work_dir.mkdir(exist_ok=True)

    auditor_script = BASE_DIR / "auditor.py"
    report_file = BASE_DIR / "audit_report.json"
    watchlist_file = BASE_DIR / "watchlist.jsonl"
    seen_file = BASE_DIR / "seen.tsv"

    seen = load_seen_repos(seen_file)
    audited_count = 0

    for repo in repos:
        if audited_count >= limit:
            break

        full_name = repo["full_name"]
        pushed_at = repo.get("pushed_at") or repo.get("updated_at", "")
        clone_url = repo["clone_url"]
        html_url = repo["html_url"]
        stars = repo["stargazers_count"]

        if repo.get("archived"):
            continue

        if seen.get(full_name) == pushed_at:
            print(f"[=] Skipping unchanged repo: {full_name} (pushed {pushed_at})")
            continue

        audited_count += 1
        safe_name = full_name.replace("/", "__")
        target_path = work_dir / safe_name

        print(
            f"\n=== Target [{audited_count}/{limit}]: {full_name} ({stars} stars) ==="
        )
        if target_path.exists():
            shutil.rmtree(target_path)

        subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, str(target_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

        # Stage 1: Deterministic exposure check (gitleaks + forgotten artifacts)
        confirmed_leaks, suspicious_files = scan_exposures(target_path)
        if confirmed_leaks:
            print(f"[!] CONFIRMED LEAK ({len(confirmed_leaks)}): {confirmed_leaks[0]}")
        elif suspicious_files:
            print(
                f"[~] Suspicious filename ({len(suspicious_files)}): {suspicious_files[0]}"
            )

        # Stage 2: Hybrid Zig + LLM static taint audit
        report_file.unlink(missing_ok=True)
        subprocess.run(
            [sys.executable, str(auditor_script), str(target_path)], check=False
        )

        findings = []
        if report_file.exists():
            findings = json.loads(report_file.read_text(encoding="utf-8"))

        high_med = [f for f in findings if f.get("confidence") in ("HIGH", "MEDIUM")]

        if high_med or confirmed_leaks:
            saved_report = work_dir / f"{safe_name}_report.json"
            final_data = {
                "confirmed_leaks": confirmed_leaks,
                "suspicious_files": suspicious_files,
                "code_findings": high_med,
            }
            saved_report.write_text(json.dumps(final_data, indent=2), encoding="utf-8")
            report_file.unlink(missing_ok=True)
            status = "retained"
            print(
                f"[+] Target retained at {target_path} "
                f"(leaks={len(confirmed_leaks)}, code={len(high_med)})"
            )
        elif findings or suspicious_files:
            with watchlist_file.open("a", encoding="utf-8") as wl:
                wl.write(
                    json.dumps(
                        {
                            "repo": full_name,
                            "url": html_url,
                            "low_signals": len(findings),
                            "suspicious_files": suspicious_files[:5],
                            "sample_titles": [f.get("title") for f in findings[:3]],
                        }
                    )
                    + "\n"
                )
            report_file.unlink(missing_ok=True)
            shutil.rmtree(target_path)
            status = "low"
            print(
                f"[~] Low signals ({len(findings)} code, {len(suspicious_files)} files) "
                f"logged to watchlist.jsonl. Clone purged."
            )
        else:
            report_file.unlink(missing_ok=True)
            shutil.rmtree(target_path)
            status = "clean"
            print("[-] Clean target. Clone purged.")

        record_seen_repo(seen_file, full_name, pushed_at, status)
        seen[full_name] = pushed_at


if __name__ == "__main__":
    default_query = (
        "mcp server language:Python language:TypeScript size:<5000 stars:>40"
    )
    q = sys.argv[1] if len(sys.argv) > 1 else default_query
    run_pipeline(q, limit=5)
