#!/usr/bin/env python3
"""Shared CI pipeline runner: scan -> report/SARIF/OCSF -> redacted summary."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
try:
    from gateway import evidence_bundle
except Exception:
    evidence_bundle = None

EXIT_OK = 0
EXIT_OPERATIONAL = 1
EXIT_USAGE = 2
EXIT_FINDINGS = 3
EXIT_POLICY = 4
EXIT_APPROVAL = 5
SEVERITIES = ("critical", "high", "medium", "low", "info")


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
    text = "".join(ch if ch in ("\n", "\t") or ord(ch) >= 32 else " " for ch in text)
    return text


def _write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _run_cli(args, *, token, env_extra=None, timeout=180):
    env = dict(os.environ)
    env["ARTEX_CONTROL_TOKEN"] = token
    if env_extra:
        env.update(env_extra)
    cmd = [sys.executable, str(ROOT / "scripts" / "artex_cli.py")] + list(args)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    return proc.returncode, sanitize(proc.stdout, [token]), sanitize(proc.stderr, [token])


def _escape(value, limit=300):
    text = sanitize(value)
    text = text.replace("|", "\\|").replace("\n", " ").strip()
    return text[:limit]


def _exit_label(code):
    return {
        0: "Passed (no findings at/above gate; operational OK)",
        1: "Operational failure (auth/network/runner/artifact) — not a findings result",
        2: "Usage/configuration error",
        3: "Findings at/above policy gate (operational execution OK)",
        4: "Policy/scope error — scan refused/fail-closed",
        5: "Human approval required by policy — pipeline blocked",
    }.get(code, f"Unknown exit code {code}")


def _artifact_meta(paths):
    items = {}
    for path in paths:
        if path.is_file():
            data = path.read_bytes()
            items[path.name] = {
                "file": str(path),
                "bytes": len(data),
                "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
            }
    return items


def render_summary(report, *, scan_exit, final_exit, mode, fail_on, target, policy_path, artifacts, error="", context=""):
    lines = [f"# ARTEX {mode} scan", ""]
    lines.append(f"- **Result:** exit `{final_exit}` — {_exit_label(final_exit)}")
    lines.append(f"- **Scan exit:** `{scan_exit}`")
    lines.append(f"- **Mode:** `{_escape(mode, 32)}` | **Fail on:** `{_escape(fail_on, 32)}`")
    lines.append(f"- **Target:** `{_escape(target, 300)}`")
    lines.append(f"- **Policy:** `{_escape(policy_path, 300)}`")
    if context:
        lines.append(f"- **Context:** {_escape(context, 300)}")
    if error:
        lines.append(f"- **Error:** {_escape(error, 400)}")
    if isinstance(report, dict):
        lines.append(f"- **Scan ID:** `{_escape(report.get('scan_id'), 128)}`")
        lines.append(f"- **Status:** `{_escape(report.get('status'), 64)}`")
        lines.append(f"- **Correlation:** `{_escape(report.get('correlation_id'), 128)}`")
        lines.append(f"- **Policy digest:** `{_escape(report.get('policy_digest'), 128)}`")
        lines.append(f"- **Scope digest:** `{_escape(report.get('scope_digest'), 128)}`")
        diff = report.get("diff_scope") or {}
        mapped = ", ".join(diff.get("mapped_paths") or []) or "none"
        lines.append(
            f"- **Diff scope:** {'enabled' if diff.get('enabled') else 'disabled'} "
            f"(changed_files={diff.get('changed_files_count', 0)}, mapped_paths={_escape(mapped, 300)})"
        )
        source = report.get("source_context") if isinstance(report.get("source_context"), dict) else {}
        if source.get("enabled"):
            coverage = source.get("coverage") or {}
            lines.append(
                f"- **Source context:** enabled (changed_files={source.get('changed_files_count', 0)}, "
                f"justified_routes={coverage.get('justified_routes', 0)}, probed={coverage.get('probed', 0)}, "
                f"coverage={coverage.get('coverage_ratio', 0)}, skipped_by_policy={coverage.get('skipped_by_policy', 0)}, "
                f"skipped_by_diff={coverage.get('skipped_by_diff', 0)}, unsupported_methods={coverage.get('unsupported_methods', 0)})"
            )
            justification = source.get("scope_justification") or []
            if justification:
                lines.append(f"- **Scope justification:** {len(justification)} route(s); artifacts incluem source-context.json mínimo (sem código-fonte)")
            llm_ctx = source.get("llm_context") or {}
            privacy = llm_ctx.get("privacy") if isinstance(llm_ctx, dict) else {}
            if isinstance(privacy, dict):
                lines.append(f"- **LLM context privacy:** source_code_included={str(bool(privacy.get('source_code_included'))).lower()}, raw_diff_included={str(bool(privacy.get('raw_diff_included'))).lower()}")
        summary = report.get("summary") or {}
        lines.append(
            f"- **Findings:** {summary.get('findings_count', len(report.get('findings') or []))} "
            f"(gate_failed={'yes' if summary.get('gate_failed') else 'no'}, skipped_by_policy={summary.get('skipped_by_policy', 0)}, "
            f"skipped_by_diff={summary.get('skipped_by_diff', 0)})"
        )
        counts = summary.get("by_severity") or {}
        if counts:
            lines.append("- **By severity:** " + ", ".join(f"{key}={int(counts.get(key) or 0)}" for key in SEVERITIES))
        lines.extend(["", "## Findings", "", "| Severity | Verification | Title | Fingerprint |", "|---|---|---|---|"])
        findings = report.get("findings") or []
        if findings:
            for item in findings[:100]:
                lines.append(
                    f"| {_escape(item.get('severity'), 32)} | {_escape(item.get('verification_status'), 32)} | "
                    f"{_escape(item.get('title'), 300)} | {_escape(item.get('fingerprint'), 128)} |"
                )
        else:
            lines.append("| - | - | No findings | - |")
    else:
        lines.extend(["", "No scan report was produced (fail-closed)."])
    lines.extend(["", "## Artifacts", ""])
    if artifacts:
        for name, meta in sorted(artifacts.items()):
            lines.append(f"- `{_escape(name, 128)}` ({meta['bytes']} bytes, `{meta['sha256']}`)")
    else:
        lines.append("- No artifacts produced.")
    lines.append("")
    return "\n".join(lines)


def run_pipeline(argv=None):
    parser = argparse.ArgumentParser(description="ARTEX CI pipeline runner (scan, artifacts, redacted summary)")
    parser.add_argument("--control-url", default=os.environ.get("ARTEX_CONTROL_URL", ""))
    parser.add_argument("--policy", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--mode", choices=("quick", "deep", "root", "discover"), default="quick")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical", "none", "info"), default="low")
    parser.add_argument("--diff-files-file", default=None)
    parser.add_argument("--diff-patch-file", default=None)
    parser.add_argument("--openapi-file", default=None)
    parser.add_argument("--sbom-file", default=None)
    parser.add_argument("--diff-base", default=None)
    parser.add_argument("--diff-head", default="HEAD")
    parser.add_argument("--repo-dir", default=".")
    parser.add_argument("--output-dir", default="artex-results")
    parser.add_argument("--summary-file", default=None)
    parser.add_argument("--idempotency-key", default=None)
    parser.add_argument("--correlation-id", default=None)
    parser.add_argument("--wait-seconds", type=float, default=120)
    parser.add_argument("--no-print", action="store_true")
    args = parser.parse_args(argv)
    token = os.environ.get("ARTEX_CONTROL_TOKEN", "")
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = Path(args.summary_file) if args.summary_file else output_dir / "summary.md"
    if not token:
        summary = render_summary(None, scan_exit=1, final_exit=1, mode=args.mode, fail_on=args.fail_on, target=args.target, policy_path=args.policy, artifacts={}, error="ARTEX_CONTROL_TOKEN is required", context="ci_pipeline")
        summary_path.write_text(summary, encoding="utf-8")
        if not args.no_print:
            print(summary)
        return EXIT_OPERATIONAL
    report_path = output_dir / "scan-report.json"
    sarif_path = output_dir / "findings.sarif"
    markdown_path = output_dir / "scan-report.md"
    ocsf_path = output_dir / "egress.ocsf.jsonl"
    artifacts_path = output_dir / "artifacts.json"
    scan_args = [
        "scan", "--url", args.control_url, "--policy", args.policy, "--target", args.target,
        "--mode", args.mode, "--fail-on", args.fail_on, "--format", "json", "--output", str(report_path),
        "--wait-seconds", str(args.wait_seconds),
    ]
    if args.idempotency_key:
        scan_args += ["--idempotency-key", args.idempotency_key]
    if args.correlation_id:
        scan_args += ["--correlation-id", args.correlation_id]
    if args.diff_files_file:
        scan_args += ["--diff-files-file", args.diff_files_file]
    if args.diff_patch_file:
        scan_args += ["--diff-patch-file", args.diff_patch_file]
    if args.openapi_file:
        scan_args += ["--openapi-file", args.openapi_file]
    if args.sbom_file:
        scan_args += ["--sbom-file", args.sbom_file]
    if args.diff_base:
        scan_args += ["--diff-base", args.diff_base, "--diff-head", args.diff_head, "--repo-dir", args.repo_dir]
    scan_rc, scan_out, scan_err = _run_cli(scan_args, token=token, timeout=max(args.wait_seconds + 60, 180))
    report = None
    if report_path.is_file():
        try:
            parsed = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                report = parsed
        except (OSError, json.JSONDecodeError):
            report = None
    if scan_out.strip():
        try:
            summary_json = json.loads(scan_out.strip().splitlines()[-1])
            if isinstance(summary_json, dict):
                (output_dir / "scan-summary.json").write_text(json.dumps(summary_json, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        except (ValueError, IndexError):
            pass
    final_exit = scan_rc
    error = ""
    warnings = []
    if scan_rc not in (0, EXIT_FINDINGS):
        error = (scan_err or scan_out).strip()[:400]
    if report is not None and scan_rc in (0, EXIT_FINDINGS):
        scan_id = report.get("scan_id")
        if scan_id:
            sarif_rc, _, sarif_err = _run_cli(["export", "--url", args.control_url, "--format", "sarif", "--scan-id", str(scan_id), "--output", str(sarif_path)], token=token, timeout=120)
            if sarif_rc != 0 or not sarif_path.is_file():
                final_exit = EXIT_OPERATIONAL
                error = "SARIF artifact generation failed"
                warnings.append(sanitize(sarif_err, [token])[:300])
            report_rc, _, report_err = _run_cli(["report", "--url", args.control_url, "--scan-id", str(scan_id), "--format", "markdown", "--output", str(markdown_path), "--fail-on", args.fail_on], token=token, timeout=60)
            if not markdown_path.is_file():
                warnings.append("Markdown report generation failed")
            if report.get("status") == "completed":
                ocsf_rc, _, ocsf_err = _run_cli(["export", "--url", args.control_url, "--format", "ocsf", "--scan-id", str(scan_id), "--output", str(ocsf_path)], token=token, timeout=60)
                if ocsf_rc != 0:
                    if ocsf_path.exists():
                        try:
                            ocsf_path.unlink()
                        except OSError:
                            pass
                    warnings.append("OCSF egress artifact unavailable (no egress ledger or export blocked)")
    elif report is None and scan_rc in (0, EXIT_FINDINGS):
        final_exit = EXIT_OPERATIONAL
        error = "scan report missing"
    source_context_path = output_dir / "source-context.json"
    if report is not None and isinstance(report.get("source_context"), dict):
        llm_context = report["source_context"].get("llm_context")
        if isinstance(llm_context, dict):
            _write_json(source_context_path, llm_context)
    artifact_paths = [report_path, sarif_path, markdown_path, ocsf_path, source_context_path, output_dir / "scan-summary.json"]
    artifact_meta = _artifact_meta(artifact_paths)
    if report is None and scan_err:
        error = error or sanitize(scan_err, [token])[:400]
    summary_text = render_summary(
        report if isinstance(report, dict) else None,
        scan_exit=scan_rc,
        final_exit=final_exit,
        mode=args.mode,
        fail_on=args.fail_on,
        target=args.target,
        policy_path=args.policy,
        artifacts=artifact_meta,
        error=error,
        context="ci_pipeline",
    )
    if warnings:
        summary_text += "\n## Warnings\n\n" + "\n".join(f"- {_escape(item, 300)}" for item in warnings) + "\n"
    summary_path.write_text(summary_text, encoding="utf-8")
    _write_json(artifacts_path, {
        "schema_version": "artex.ci-artifacts/v1",
        "scan_id": (report or {}).get("scan_id"),
        "status": (report or {}).get("status"),
        "mode": args.mode,
        "exit_code": final_exit,
        "scan_exit_code": scan_rc,
        "artifacts": _artifact_meta([report_path, sarif_path, markdown_path, ocsf_path, source_context_path, summary_path, output_dir / "scan-summary.json"]),
        "warnings": warnings,
    })
    if not args.no_print:
        print(summary_text)
    return final_exit


def main(argv=None):
    try:
        return run_pipeline(argv)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"error: ARTEX pipeline failed: {type(exc).__name__}", file=sys.stderr)
        return EXIT_OPERATIONAL


if __name__ == "__main__":
    raise SystemExit(main())
