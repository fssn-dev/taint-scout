from collections import defaultdict
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Load local .env automatically if present
env_file = BASE_DIR / ".env"
if env_file.exists():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.strip().split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

API_HOST = ".".join(["openrouter", "ai"])
ENDPOINT = f"https://{API_HOST}/api/v1/chat/completions"


MODELS = [
    "google/gemma-4-26b-a4b-it:free",
    "google/gemma-4-31b-it:free",
    "z-ai/glm-5.3:free",
    "recursive/flint-v1.1:free",
    "particle-ai/particle-1:free",
    "openrouter/free",
]


SINK_PRIORITY = {
    "exec_proc": 0,
    "eval_code": 1,
    "deserialization": 2,
    "sql_query": 3,
    "file_io": 4,
}

MAX_HITS_PER_FILE = 2
MAX_HITS_PER_REPO = 10

SYSTEM_PROMPT = """You are a senior security code reviewer auditing open-source software for input validation flaws.
Review the code snippet and determine if untrusted external input reaches a sensitive function without proper sanitization.
Ignore hardcoded constants or internal-only values.
Output ONLY a raw JSON object (no markdown fences) matching this schema:
{"is_vulnerable": bool, "confidence": "HIGH"|"MEDIUM"|"LOW", "cwe": "string", "title": "string", "data_flow": "string", "poc_idea": "string"}"""


def extract_json(text: str) -> dict | None:
    if not text:
        return None
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned.strip())
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1:
        try:
            return json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


def prioritize_and_cap(raw_hits: list[dict]) -> list[dict]:
    sorted_hits = sorted(
        raw_hits,
        key=lambda h: (
            SINK_PRIORITY.get(h.get("kind", ""), 99),
            h.get("file", ""),
            h.get("line", 0),
        ),
    )
    per_file_counts: dict[str, int] = defaultdict(int)
    selected = []

    for hit in sorted_hits:
        rel_path = hit.get("file", "")
        if per_file_counts[rel_path] >= MAX_HITS_PER_FILE:
            continue
        per_file_counts[rel_path] += 1
        selected.append(hit)
        if len(selected) >= MAX_HITS_PER_REPO:
            break

    return selected


def query_llm(
    code_context: str,
    file_path: str,
    line_num: int,
    model_idx: int = 0,
    attempts: int = 0,
) -> tuple[dict | None, int]:
    token = os.getenv("PROCESS_TOKEN")
    if not token:
        print("Error: PROCESS_TOKEN is not set in environment.", file=sys.stderr)
        sys.exit(1)

    model = MODELS[model_idx % len(MODELS)]
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 500,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": f"File: {file_path} (line {line_num})\n\n{code_context}",
            },
        ],
    }

    cmd = [
        "curl",
        "-sS",
        "--max-time",
        "60",
        "--retry",
        "2",
        "--retry-delay",
        "5",
        "-w",
        "\n%{http_code}",
        ENDPOINT,
        "-H",
        f"Authorization: Bearer {token}",
        "-H",
        "Content-Type: application/json",
        "-X",
        "POST",
        "--data-binary",
        "@-",
    ]

    try:
        proc = subprocess.run(
            cmd,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=75,
        )
        if proc.returncode != 0:
            print(
                f"[!] curl error ({proc.returncode}): {proc.stderr.strip()}",
                file=sys.stderr,
            )
            time.sleep(5)
            return None, model_idx

        stdout_clean = proc.stdout.rstrip("\r\n")
        parts = stdout_clean.rsplit("\n", 1)
        raw_body = parts[0] if len(parts) == 2 else ""
        status_code = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 0

        if status_code in (429, 502, 503, 504) or (
            status_code == 200 and raw_body.strip() == "OK"
        ):
            if attempts >= len(MODELS) * 2:
                print(
                    "[!] All models rate-limited or unavailable. Skipping candidate.",
                    file=sys.stderr,
                )
                return None, model_idx
            next_idx = model_idx + 1
            next_model = MODELS[next_idx % len(MODELS)]
            print(
                f"[!] Model {model} unavailable/rate-limited (HTTP {status_code}). Switching to {next_model} and waiting 10s...",
                file=sys.stderr,
            )
            time.sleep(10)
            return query_llm(code_context, file_path, line_num, next_idx, attempts + 1)

        if status_code != 200 or not raw_body.strip():
            print(
                f"[!] HTTP {status_code} ({model}) at {file_path}:{line_num}: {raw_body[:200]!r}",
                file=sys.stderr,
            )
            return None, model_idx

        try:
            data = json.loads(raw_body)
        except json.JSONDecodeError:
            print(
                f"[!] Non-JSON response (HTTP {status_code}, {model}): {raw_body[:200]!r}",
                file=sys.stderr,
            )
            return None, model_idx

        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        return extract_json(content), model_idx
    except Exception as exc:
        print(f"[!] Unexpected request error: {exc}", file=sys.stderr)
        return None, model_idx


def audit_repository(target_dir: str):
    root = Path(target_dir).resolve()
    scanner_bin = BASE_DIR / "scanner"

    if not scanner_bin.exists():
        print(
            "Error: ./scanner binary not found. Compile scanner.zig first.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Execute Data-Oriented Zig scanner and parse JSONL output
    proc = subprocess.run(
        [str(scanner_bin), str(root)],
        capture_output=True,
        text=True,
        check=False,
    )

    if proc.returncode != 0:
        print(f"[!] Zig scanner failed: {proc.stderr}", file=sys.stderr)
        return

    raw_hits = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    hits = prioritize_and_cap(raw_hits)
    print(
        f"[*] Zig scanner flagged {len(raw_hits)} candidate sinks "
        f"(auditing top {len(hits)})."
    )

    file_cache: dict[str, list[str]] = {}
    findings = []
    model_idx = 0

    for i, hit in enumerate(hits, 1):
        rel_path = hit["file"]
        line_num = hit["line"]
        kind = hit["kind"]

        if rel_path not in file_cache:
            try:
                file_cache[rel_path] = (
                    (root / rel_path)
                    .read_text(encoding="utf-8", errors="ignore")
                    .splitlines()
                )
            except Exception:
                continue

        lines = file_cache[rel_path]
        start = max(0, line_num - 16)
        end = min(len(lines), line_num + 15)
        snippet = "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(start, end))

        print(f"[{i}/{len(hits)}] Auditing {rel_path}:{line_num} ({kind})...")
        result, model_idx = query_llm(snippet, rel_path, line_num, model_idx)
        if result and result.get("is_vulnerable") is True:
            result["file"] = rel_path
            result["line"] = line_num
            result["sink_kind"] = kind
            findings.append(result)
            print(
                f"  >>> SIGNAL ({result['confidence']}): {result['title']} [{result['cwe']}]"
            )
        time.sleep(2)

    out_file = BASE_DIR / "audit_report.json"
    out_file.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    print(
        f"\n[+] Audit complete. {len(findings)} signals saved to {out_file.resolve()}"
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python auditor.py <target_repository_path>")
        sys.exit(1)
    audit_repository(sys.argv[1])
