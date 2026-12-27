#!/usr/bin/env python3
"""Validate skills/prompts and evaluate quality/cost/time plus prompt-injection regression."""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gw"))
from gateway import skill_eval as se

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_GATE = 3


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise se.SkillError(f"file unavailable: {Path(path).name}") from exc
    except json.JSONDecodeError as exc:
        raise se.SkillError(f"invalid JSON: {Path(path).name}") from exc


def _load_candidates(path):
    raw = Path(path).read_text(encoding="utf-8")
    stripped = raw.strip()
    if not stripped:
        raise se.SkillError("candidate file is empty")
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise se.SkillError("candidates must be a list")
        return data
    records = []
    for index, line in enumerate(stripped.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise se.SkillError(f"invalid candidate JSON at line {index}") from exc
        if not isinstance(item, dict):
            raise se.SkillError("candidate record must be an object")
        records.append(item)
    return records


def _cmd_validate(args):
    catalog = se.load_catalog(args.catalog, root=args.root)
    manifest = _read_json(args.manifest) if args.manifest else None
    cases = se.load_injection_cases(args.prompt_injection_cases) if args.prompt_injection_cases else None
    se.validate_catalog(catalog, manifest=manifest, injection_cases=cases)
    summary = {
        "schema_version": "artex.skill-catalog-validate/v1",
        "valid": True,
        "catalog_path": str(Path(args.catalog)),
        "catalog_sha256": catalog["_catalog_sha256"],
        "skills": [{"id": skill["id"], "version": skill["version"], "status": skill["status"], "category": skill["category"], "prompt_version": skill["prompt"]["version"], "prompt_sha256": skill["prompt_sha256"], "harborline_golden": skill["harborline"]["golden_ids"], "harborline_controls": skill["harborline"]["negative_controls"]} for skill in catalog["_skills"]],
        "count": len(catalog["_skills"]),
        "prompt_injection_cases": len(cases) if cases is not None else 0,
    }
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
    return EXIT_OK


def _cmd_evaluate(args):
    catalog = se.load_catalog(args.catalog, root=args.root)
    manifest = _read_json(args.manifest)
    cases = se.load_injection_cases(args.prompt_injection_cases) if args.prompt_injection_cases else None
    benchmark_doc = _read_json(args.benchmark_report) if args.benchmark_report else None
    candidates = _load_candidates(args.candidates) if args.candidates else None
    if benchmark_doc is None and candidates is None:
        raise ValueError("provide --benchmark-report or --candidates")
    baseline_report = _read_json(args.baseline_report) if args.baseline_report else None
    report = se.evaluate_skills(
        catalog, manifest, model=args.model, benchmark_doc=benchmark_doc,
        candidates=candidates, injection_cases=cases, baseline_report=baseline_report,
    )
    json_path, md_path = se.write_report(report, args.output_dir, json_name=args.report_name, md_name=args.markdown_name)
    lock_path = None
    if args.write_lock:
        lock = se.build_lock(catalog, report, json_path, model=args.model)
        lock_path = Path(args.write_lock)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.write_text(json.dumps(lock, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    if not args.no_print:
        print(json.dumps({
            "schema_version": report["schema_version"],
            "passed": report["passed"],
            "quality_gate_passed": report["quality_gate_passed"],
            "regression_passed": (report.get("regression") or {}).get("passed"),
            "adapter": report["adapter"],
            "model": report["model"],
            "behavior_fingerprint": report["behavior_fingerprint"],
            "skills": len(report["skills"]),
            "recommendations": report["recommendations"],
            "gaps": report["gaps"],
            "prompt_injection": {"passed": report["prompt_injection"]["passed"], "cases": report["prompt_injection"]["cases"], "passed_cases": report["prompt_injection"]["passed_cases"]},
            "report": str(json_path),
            "markdown": str(md_path),
            "lock": str(lock_path) if lock_path else None,
        }, ensure_ascii=False, sort_keys=True))
    return EXIT_OK if report["passed"] else EXIT_GATE


def _cmd_gate(args):
    catalog = se.load_catalog(args.catalog, root=args.root)
    manifest = _read_json(args.manifest)
    lock = _read_json(args.lock)
    report = _read_json(args.report)
    cases = se.load_injection_cases(args.prompt_injection_cases) if args.prompt_injection_cases else None
    result = se.gate_check(catalog, lock, report, args.report, manifest=manifest, injection_cases=cases, model=args.model)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return EXIT_OK if result["passed"] else EXIT_GATE


def _cmd_retire(args):
    data = _read_json(args.catalog)
    updated, changed = se.apply_retirement(data, list(args.skill), reason=args.reason)
    out = Path(args.output or args.catalog)
    out.write_text(json.dumps(updated, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(json.dumps({"schema_version": "artex.skill-retire/v1", "retired": changed, "reason": args.reason, "output": str(out), "requires_reevaluation": True}, ensure_ascii=False, sort_keys=True))
    return EXIT_OK


def main(argv=None):
    parser = argparse.ArgumentParser(description="ARTEX Lab skills/prompt/model evaluation and regression gate")
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate skills catalog, prompt hashes, attribution and Harborline tests")
    validate.add_argument("--catalog", default=str(ROOT / "skills" / "catalog.json"))
    validate.add_argument("--root", default=str(ROOT))
    validate.add_argument("--manifest", default=str(ROOT / "benchmark" / "harborline" / "manifest.json"))
    validate.add_argument("--prompt-injection-cases", default=str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json"))
    validate.set_defaults(func=_cmd_validate)

    evaluate = sub.add_parser("evaluate", help="evaluate quality/FP/cost/time per skill/prompt/model and prompt injection")
    evaluate.add_argument("--catalog", default=str(ROOT / "skills" / "catalog.json"))
    evaluate.add_argument("--root", default=str(ROOT))
    evaluate.add_argument("--manifest", default=str(ROOT / "benchmark" / "harborline" / "manifest.json"))
    evaluate.add_argument("--model", default="deterministic-probe-v1")
    evaluate.add_argument("--benchmark-report", default=None, help="Harborline benchmark report.json or baseline.json")
    evaluate.add_argument("--candidates", default=None, help="JSON/JSONL candidate outputs per skill")
    evaluate.add_argument("--prompt-injection-cases", default=str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json"))
    evaluate.add_argument("--baseline-report", default=None)
    evaluate.add_argument("--output-dir", default=str(ROOT / "skills" / "evaluation" / "out"))
    evaluate.add_argument("--write-lock", default=None)
    evaluate.add_argument("--report-name", default="report.json")
    evaluate.add_argument("--markdown-name", default="report.md")
    evaluate.add_argument("--no-print", action="store_true")
    evaluate.set_defaults(func=_cmd_evaluate)

    gate = sub.add_parser("gate", help="fail if prompts/model changed without a matching passed evaluation report/lock")
    gate.add_argument("--catalog", default=str(ROOT / "skills" / "catalog.json"))
    gate.add_argument("--root", default=str(ROOT))
    gate.add_argument("--manifest", default=str(ROOT / "benchmark" / "harborline" / "manifest.json"))
    gate.add_argument("--lock", default=str(ROOT / "skills" / "evaluation" / "lock.json"))
    gate.add_argument("--report", default=str(ROOT / "skills" / "evaluation" / "baseline-report.json"))
    gate.add_argument("--prompt-injection-cases", default=str(ROOT / "skills" / "evaluation" / "prompt-injection-cases.json"))
    gate.add_argument("--model", default=None)
    gate.set_defaults(func=_cmd_gate)

    retire = sub.add_parser("retire", help="mark a skill as retired (requires re-evaluation/updated lock)")
    retire.add_argument("--catalog", default=str(ROOT / "skills" / "catalog.json"))
    retire.add_argument("--skill", action="append", required=True)
    retire.add_argument("--reason", default="no measurable Harborline gain")
    retire.add_argument("--output", default=None)
    retire.set_defaults(func=_cmd_retire)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except se.SkillError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
