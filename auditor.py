import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

# Load local .env automatically if present
env_file = Path(__file__).resolve().parent / ".env"
if env_file.exists():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.strip().split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

API_HOST = ".".join(["models", "github", "ai"])
ENDPOINT = f"https://{API_HOST}/inference/chat/completions"

MODELS = [
    "meta/Llama-3.3-70B-Instruct",
    "openai/gpt-4o-mini",
    "mistral-ai/Codestral-2501",
]

SYSTEM_PROMPT = """You are a senior security code reviewer auditing open-source software for input validation flaws.
Review the code snippet and determine if untrusted external input reaches a sensitive function without proper sanitization.
Ignore hardcoded constants or internal-only values.
Output ONLY a raw JSON object (no markdown fences) matching this schema:
{"is_vulnerable": bool, "confidence": "HIGH"|"MEDIUM"|"LOW", "cwe": "string", "title": "string", "data_flow": "string", "poc_idea": "string"}"""


def extract_json(text: str) -> dict | None:
    if not text:
        return None
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1:
        try:
            return json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


def query_llm(
    code_context: str, file_path: str, line_num: int, model_idx: int = 0
) -> tuple[dict | None, int]:
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        print("Error: GITHUB_TOKEN is not set in environment.", file=sys.stderr)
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

        parts = proc.stdout.rsplit("\n", 1)
        raw_body = parts[0] if len(parts) == 2 else ""
        status_code = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 0

        if status_code == 429:
            next_idx = model_idx + 1
            next_model = MODELS[next_idx % len(MODELS)]
            print(
                f"[!] Rate limited (429) on {model}. Switching to {next_model} and waiting 15s...",
                file=sys.stderr,
            )
            time.sleep(15)
            return query_llm(code_context, file_path, line_num, next_idx)

        if status_code != 200 or not raw_body.strip():
            print(
                f"[!] HTTP {status_code} ({model}) at {file_path}:{line_num}: {raw_body[:100]}",
                file=sys.stderr,
            )
            return None, model_idx

        data = json.loads(raw_body)
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        return extract_json(content), model_idx
    except Exception as exc:
        print(f"[!] Unexpected request error: {exc}", file=sys.stderr)
        return None, model_idx


def audit_repository(target_dir: str):
    root = Path(target_dir).resolve()
    scanner_bin = Path(__file__).resolve().parent / "scanner"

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
    print(f"[*] Zig scanner flagged {len(raw_hits)} candidate sinks.")

    file_cache: dict[str, list[str]] = {}
    findings = []
    model_idx = 0

    for i, hit in enumerate(raw_hits, 1):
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

        print(f"[{i}/{len(raw_hits)}] Auditing {rel_path}:{line_num} ({kind})...")
        result, model_idx = query_llm(snippet, rel_path, line_num, model_idx)
        if result and (
            result.get("is_vulnerable") or result.get("confidence") == "LOW"
        ):
            result["file"] = rel_path
            result["line"] = line_num
            result["sink_kind"] = kind
            findings.append(result)
            print(
                f"  >>> SIGNAL ({result['confidence']}): {result['title']} [{result['cwe']}]"
            )
        time.sleep(6)

    out_file = Path("audit_report.json")
    out_file.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    print(
        f"\n[+] Audit complete. {len(findings)} signals saved to {out_file.resolve()}"
    )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python auditor.py <target_repository_path>")
        sys.exit(1)
    audit_repository(sys.argv[1])
