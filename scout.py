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

SENSITIVE_FILE_PATTERN = re.compile(
    r"(\.env$|\.pem$|\.key$|\.sqlite3?$|\.db$|secret|credential|notes?\.txt|dump|debug)",
    re.IGNORECASE,
)

# High-entropy token prefixes only (avoids documentation/placeholder false positives)
SECRET_TOKEN_PATTERN = re.compile(
    r"(sk-(?:proj-|live-)?[a-zA-Z0-9]{24,}|ghp_[a-zA-Z0-9]{30,}|"
    r"AIza[0-9A-Za-z\-_]{35}|eyJ[a-zA-Z0-9_\-]{15,}\.eyJ[a-zA-Z0-9_\-]{15,})"
)


def search_repositories(query: str, limit: int = 5) -> list[dict]:
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("Error: GITHUB_TOKEN is not set in environment.", file=sys.stderr)
        sys.exit(1)

    params = urllib.parse.urlencode(
        {"q": query, "sort": "updated", "order": "desc", "per_page": limit}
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


def scan_exposures(target_path: Path) -> list[str]:
    exposures = []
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
                        exposures.append(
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

        if SENSITIVE_FILE_PATTERN.search(path.name) and not path.name.endswith(
            (".example", ".sample", ".template")
        ):
            exposures.append(f"Sensitive/Debug file: {rel}")

        if (
            path.suffix in {".ipynb", ".txt", ".log", ".json"}
            and path.stat().st_size < 1_000_000
        ):
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
                if SECRET_TOKEN_PATTERN.search(content):
                    exposures.append(
                        f"High-entropy token pattern in {path.suffix}: {rel}"
                    )
            except Exception:
                pass

    return exposures


def run_pipeline(query: str, limit: int = 5):
    print(f"[*] Querying GitHub API for targets: {query}")
    repos = search_repositories(query, limit=limit)
    work_dir = BASE_DIR / "targets"
    work_dir.mkdir(exist_ok=True)

    auditor_script = BASE_DIR / "auditor.py"
    report_file = Path("audit_report.json")
    watchlist_file = BASE_DIR / "watchlist.jsonl"

    for repo in repos:
        full_name = repo["full_name"]
        clone_url = repo["clone_url"]
        html_url = repo["html_url"]
        stars = repo["stargazers_count"]
        safe_name = full_name.replace("/", "__")
        target_path = work_dir / safe_name

        print(f"\n=== Target: {full_name} ({stars} stars) ===")
        if target_path.exists():
            shutil.rmtree(target_path)

        subprocess.run(
            ["git", "clone", "--depth", "1", clone_url, str(target_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

        # Stage 1: Deterministic exposure check (gitleaks + forgotten artifacts)
        exposures = scan_exposures(target_path)
        if exposures:
            print(f"[!] EXPOSURE DETECTED ({len(exposures)}): {exposures[0]}")

        # Stage 2: Hybrid Zig + LLM static taint audit
        subprocess.run(
            [sys.executable, str(auditor_script), str(target_path)], check=False
        )

        findings = []
        if report_file.exists():
            findings = json.loads(report_file.read_text(encoding="utf-8"))

        high_med = [f for f in findings if f.get("confidence") in ("HIGH", "MEDIUM")]

        if high_med or exposures:
            saved_report = work_dir / f"{safe_name}_report.json"
            final_data = {"exposures": exposures, "code_findings": high_med}
            saved_report.write_text(json.dumps(final_data, indent=2), encoding="utf-8")
            report_file.unlink(missing_ok=True)
            print(
                f"[+] Target retained at {target_path} (exposures={len(exposures)}, code={len(high_med)})"
            )
        elif findings:
            with watchlist_file.open("a", encoding="utf-8") as wl:
                wl.write(
                    json.dumps(
                        {
                            "repo": full_name,
                            "url": html_url,
                            "low_signals": len(findings),
                            "sample_titles": [f.get("title") for f in findings[:3]],
                        }
                    )
                    + "\n"
                )
            report_file.unlink(missing_ok=True)
            shutil.rmtree(target_path)
            print(
                f"[~] {len(findings)} LOW signals logged to watchlist.jsonl. Clone purged."
            )
        else:
            report_file.unlink(missing_ok=True)
            shutil.rmtree(target_path)
            print("[-] Clean target. Clone purged.")


if __name__ == "__main__":
    default_query = (
        "mcp server language:Python language:TypeScript size:<5000 stars:>40"
    )
    q = sys.argv[1] if len(sys.argv) > 1 else default_query
    run_pipeline(q, limit=5)
