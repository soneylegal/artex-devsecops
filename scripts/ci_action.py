#!/usr/bin/env python3
"""GitHub composite action driver for ARTEX CI integration."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
sys.path.insert(0, str(ROOT / "scripts"))
try:
    from gateway import evidence_bundle
except Exception:
    evidence_bundle = None
import ci_pipeline


def sanitize(text, secrets_values=()):
    text = "" if text is None else str(text)
    for value in secrets_values:
        if value:
            text = text.replace(value, "<redacted>")
    if evidence_bundle is not None:
        try:
            text, _ = evidence_bundle.redact_text(text)
        except Exception:
            pass
    return "".join(ch if ch in ("\n", "\t") or ord(ch) >= 32 else " " for ch in text)


def _append(path_value, text):
    if not path_value:
        return
    path = Path(path_value)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")


def _write_outputs(path_value, outputs):
    if not path_value:
        return
    lines = []
    for key, value in outputs.items():
        text = str(value if value is not None else "").replace("\r", " ").replace("\n", " ")[:2000]
        lines.append(f"{key}={text}")
    _append(path_value, "\n".join(lines) + "\n")


def _safe_id(value, fallback_prefix):
    cleaned = re.sub(r"[^A-Za-z0-9._:-]", "-", str(value or "")).strip("-")
    if len(cleaned) < 8:
        cleaned = fallback_prefix + cleaned
    if len(cleaned) > 127:
        cleaned = cleaned[:63] + "-" + hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:32]
    return cleaned


def _compute_diff_files(base, workspace, diff_path):
    candidates = []
    if base:
        if not base.startswith("origin/"):
            candidates.append("origin/" + base)
        candidates.append(base)
    for candidate in candidates:
        proc = subprocess.run(
            ["git", "-C", str(workspace), "diff", "--name-only", f"{candidate}...HEAD"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if proc.returncode == 0:
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            diff_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            return lines, ""
    return None, "diff base unavailable; refusing full scan on pull request"


def run_action(env=None):
    env = dict(os.environ if env is None else env)
    token = env.get("INPUT_TOKEN", "") or env.get("ARTEX_CONTROL_TOKEN", "")
    control_url = env.get("INPUT_CONTROL_URL", "").strip()
    policy = env.get("INPUT_POLICY", "").strip()
    target = env.get("INPUT_TARGET", "").strip()
    mode = env.get("INPUT_MODE", "quick").strip() or "quick"
    fail_on = env.get("INPUT_FAIL_ON", "low").strip() or "low"
    output_dir = Path(env.get("INPUT_OUTPUT_DIR", "artex-results") or "artex-results")
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / "summary.md"
    event_name = env.get("GITHUB_EVENT_NAME", "")
    diff_patch_file = env.get("INPUT_DIFF_PATCH_FILE", "").strip()
    openapi_file = env.get("INPUT_OPENAPI_FILE", "").strip()
    sbom_file = env.get("INPUT_SBOM_FILE", "").strip()
    scope_input = (env.get("INPUT_SCOPE_FROM_DIFF", "auto") or "auto").strip().lower()
    scope_diff = (event_name in ("pull_request", "pull_request_target")) if scope_input in ("auto", "") else scope_input in ("true", "1", "yes")
    run_id = env.get("GITHUB_RUN_ID", "0")
    attempt = env.get("GITHUB_RUN_ATTEMPT", "1")
    job = env.get("GITHUB_JOB", "artex")
    idempotency = env.get("INPUT_IDEMPOTENCY_KEY", "").strip() or _safe_id(f"gh-{run_id}-{attempt}-{job}", "gh-")
    correlation = _safe_id(env.get("INPUT_CORRELATION_ID", "").strip() or f"gh-{run_id}-{attempt}", "gh-")
    wait_seconds = env.get("INPUT_WAIT_SECONDS", "120") or "120"
    exit_code = 1
    error = ""
    diff_file = None
    changed_files = []
    if not token or not control_url or not policy or not target:
        error = "missing required inputs (control-url, token, policy, target)"
    elif scope_diff:
        explicit_diff = env.get("INPUT_DIFF_FILES_FILE", "").strip()
        if explicit_diff:
            candidate = Path(explicit_diff)
            if not candidate.is_file():
                error = "diff files input unavailable"
            else:
                diff_file = output_dir / "diff-files.txt"
                lines = [line.strip() for line in candidate.read_text(encoding="utf-8").splitlines() if line.strip()]
                changed_files = lines
                diff_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        else:
            workspace = env.get("GITHUB_WORKSPACE", os.getcwd())
            base = env.get("INPUT_DIFF_BASE", "").strip() or env.get("GITHUB_BASE_REF", "").strip()
            diff_file = output_dir / "diff-files.txt"
            lines, diff_error = _compute_diff_files(base, workspace, diff_file)
            if lines is None:
                error = diff_error
                diff_file = None
            else:
                changed_files = lines
    if not error:
        pipeline_args = [
            sys.executable, str(ROOT / "scripts" / "ci_pipeline.py"),
            "--control-url", control_url, "--policy", policy, "--target", target,
            "--mode", mode, "--fail-on", fail_on, "--output-dir", str(output_dir),
            "--summary-file", str(summary_path), "--idempotency-key", idempotency,
            "--correlation-id", correlation, "--wait-seconds", str(wait_seconds), "--no-print",
        ]
        if diff_file is not None:
            pipeline_args += ["--diff-files-file", str(diff_file)]
        if diff_patch_file:
            pipeline_args += ["--diff-patch-file", diff_patch_file]
        if openapi_file:
            pipeline_args += ["--openapi-file", openapi_file]
        if sbom_file:
            pipeline_args += ["--sbom-file", sbom_file]
        proc_env = dict(env)
        proc_env["ARTEX_CONTROL_TOKEN"] = token
        try:
            proc = subprocess.run(pipeline_args, capture_output=True, text=True, timeout=max(float(wait_seconds) + 180, 300), check=False, env=proc_env)
            exit_code = proc.returncode
            error = sanitize((proc.stderr or "").strip(), [token])[:400]
        except Exception as exc:
            error = f"pipeline execution failed: {type(exc).__name__}"
            exit_code = 1
    report = None
    report_path = output_dir / "scan-report.json"
    if report_path.is_file():
        try:
            parsed = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                report = parsed
        except (OSError, json.JSONDecodeError):
            report = None
    if not summary_path.is_file() or error and not report:
        if not summary_path.is_file():
            summary_path.write_text(
                ci_pipeline.render_summary(report, scan_exit=exit_code, final_exit=exit_code, mode=mode, fail_on=fail_on, target=target, policy_path=policy, artifacts=ci_pipeline._artifact_meta([report_path, output_dir / "findings.sarif", output_dir / "scan-report.md", output_dir / "egress.ocsf.jsonl", output_dir / "source-context.json"]), error=error, context="github-action") + "\n",
                encoding="utf-8",
            )
    summary_text = sanitize(summary_path.read_text(encoding="utf-8") if summary_path.is_file() else "", [token])
    _append(env.get("GITHUB_STEP_SUMMARY", ""), summary_text)
    sarif_path = output_dir / "findings.sarif"
    markdown_path = output_dir / "scan-report.md"
    ocsf_path = output_dir / "egress.ocsf.jsonl"
    source_context_path = output_dir / "source-context.json"
    source_ctx = (report or {}).get("source_context") if isinstance(report, dict) else None
    source_coverage = (source_ctx or {}).get("coverage") if isinstance(source_ctx, dict) else {}
    source_routes = source_coverage.get("justified_routes", len((source_ctx or {}).get("scope_justification") or [])) if isinstance(source_ctx, dict) else 0
    source_ratio = source_coverage.get("coverage_ratio", 0) if isinstance(source_coverage, dict) else 0
    outputs = {
        "scan-id": (report or {}).get("scan_id", ""),
        "status": (report or {}).get("status", "error" if error else ""),
        "exit-code": exit_code,
        "findings-count": (report or {}).get("summary", {}).get("findings_count", 0) if isinstance(report, dict) else 0,
        "sarif-available": "true" if sarif_path.is_file() else "false",
        "sarif-file": str(sarif_path.resolve()) if sarif_path.is_file() else "",
        "report-file": str(report_path.resolve()) if report_path.is_file() else "",
        "summary-file": str(summary_path.resolve()) if summary_path.is_file() else "",
        "artifact-dir": str(output_dir.resolve()),
        "correlation-id": correlation,
        "diff-files-count": len(changed_files),
        "source-context-file": str(source_context_path.resolve()) if source_context_path.is_file() else "",
        "source-context-routes": source_routes,
        "source-context-coverage": source_ratio,
    }
    _write_outputs(env.get("GITHUB_OUTPUT", ""), outputs)
    print(summary_text)
    if error and not report:
        print(f"ARTEX: {sanitize(error, [token])}", file=sys.stderr)
    return 0


def main():
    try:
        return run_action()
    except Exception as exc:
        print(f"error: ARTEX action failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
