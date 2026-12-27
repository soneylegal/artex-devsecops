#!/usr/bin/env python3
import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "gw"))

from gateway import evidence_bundle


def build_parser():
    parser = argparse.ArgumentParser(
        description="Verificador offline de bundle de evidências ARTEX (artex.evidence-bundle/v1)"
    )
    parser.add_argument("bundle", help="arquivo ZIP do bundle")
    parser.add_argument("--sha256", default=None, help="SHA-256 externo confiável do ZIP (sha256:<hex> ou <hex>)")
    parser.add_argument("--json", action="store_true", help="saída JSON")
    parser.add_argument("--max-archive-bytes", type=int, default=evidence_bundle.BundleLimits().max_archive_bytes)
    parser.add_argument("--max-entries", type=int, default=evidence_bundle.BundleLimits().max_entries)
    parser.add_argument("--max-expanded-bytes", type=int, default=evidence_bundle.BundleLimits().max_expanded_bytes)
    parser.add_argument("--max-manifest-bytes", type=int, default=evidence_bundle.BundleLimits().max_manifest_bytes)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    limits = evidence_bundle.BundleLimits(
        max_archive_bytes=args.max_archive_bytes,
        max_entries=args.max_entries,
        max_manifest_bytes=args.max_manifest_bytes,
        max_expanded_bytes=args.max_expanded_bytes,
    )
    result = evidence_bundle.verify_bundle(args.bundle, expected_sha256=args.sha256, limits=limits)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))
    else:
        print(f"archive sha256: {result.sha256 or '(unavailable)'}")
        print(f"bundle id: {result.bundle_id or '(unknown)'} task: {result.task_id or '(unknown)'}")
        print(f"pin: {result.pin}")
        print(f"entries: {result.entries}")
        print(f"findings checked: {result.findings_checked} evidence checked: {result.evidence_checked}")
        print(f"result: {result.outcome}")
        if result.refusal:
            print(f"refusal: {result.refusal}")
        for error in result.errors[:20]:
            print(f"error: {error}")
    return evidence_bundle.EXIT_PASS if result.ok else evidence_bundle.EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
