import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from gateway import evidence_bundle as evb

ROOT = Path(__file__).resolve().parents[2]
VERIFY_SCRIPT = ROOT / "scripts" / "evidence_verify.py"
NOW = "2026-12-22T18:00:00.000000Z"


def _execution(task_id="task-1", project="proj-1"):
    execution = {
        "task_id": task_id,
        "project": project,
        "run_ids": ["run-1"],
        "provider": "openai",
        "model": "deepseek-flash",
        "prompt_hash": evb.sha256_digest(b"prompt example"),
        "scope_digest": "sha256:" + "a" * 64,
        "policy_sha256": evb.sha256_digest(b"policy"),
        "tool_versions": {"curl": "8.10.1", "python": "3.12"},
        "engine": dict(evb.ENGINE_INFO),
        "images": dict(evb.PINNED_IMAGES),
        "started_at": NOW,
        "finished_at": NOW,
        "created_at": NOW,
        "created_by": "admin",
        "metadata": {"source": "unit-test"},
    }
    execution["execution_manifest_hash"] = evb.execution_manifest_hash(execution)
    return execution


def _valid_bundle_bytes(task_id="task-1"):
    request = b"GET /api/health HTTP/1.1\r\nHost: target.test\r\nAuthorization: Bearer SECRET\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}\r\n"
    request_red, _ = evb.redact_bytes(request)
    response_red, _ = evb.redact_bytes(response)
    quotes = ["token=SECRET", "normal quote"]
    quotes_clean = [evb.redact_quote(q)[0] for q in quotes]
    quotes_hash = evb.sha256_json(quotes_clean)
    request_hash = evb.sha256_digest(request_red)
    response_hash = evb.sha256_digest(response_red)
    fingerprint = evb.finding_fingerprint(task_id, "1", "Synthetic finding")
    entries = []
    entries.append(
        evb.make_ledger_entry(
            task_id=task_id,
            seq=1,
            ts=NOW,
            event_type="finding.created",
            payload={
                "finding_id": "1",
                "version": 1,
                "title": "Synthetic finding",
                "severity": "high",
                "fingerprint": fingerprint,
                "snapshot_hash": "sha256:" + "1" * 64,
            },
            prev_hash=evb.GENESIS_HASH,
        )
    )
    entries.append(
        evb.make_ledger_entry(
            task_id=task_id,
            seq=2,
            ts=NOW,
            event_type="evidence.recorded",
            payload={
                "finding_id": "1",
                "evidence_id": "1",
                "version": 2,
                "role": "proof",
                "verification_status": "verified",
                "verification_note": "ok",
                "quotes_hash": quotes_hash,
                "request": {"sha256": request_hash, "size": len(request_red)},
                "response": {"sha256": response_hash, "size": len(response_red)},
                "redacted": True,
                "snapshot_hash": "sha256:" + "2" * 64,
            },
            prev_hash=entries[0]["event_hash"],
        )
    )
    entries.append(
        evb.make_ledger_entry(
            task_id=task_id,
            seq=3,
            ts=NOW,
            event_type="finding.verified",
            payload={
                "finding_id": "1",
                "version": 3,
                "verification_status": "verified",
                "verification_note": "ok",
                "fingerprint": fingerprint,
                "snapshot_hash": "sha256:" + "3" * 64,
            },
            prev_hash=entries[1]["event_hash"],
        )
    )
    ledger_bytes = evb.serialize_ledger(entries)
    head = {
        "schema_version": evb.LEDGER_SCHEMA,
        "task_id": task_id,
        "seq": 3,
        "event_hash": entries[-1]["event_hash"],
    }
    head_bytes = (evb.canonical_json(head) + "\n").encode("utf-8")
    finding = {
        "id": "1",
        "task_id": task_id,
        "project": "proj-1",
        "title": "Synthetic finding",
        "severity": "high",
        "description": "desc",
        "status": "open",
        "verification_status": "verified",
        "verification_note": "ok",
        "fingerprint": fingerprint,
        "version": 3,
        "created_at": NOW,
        "updated_at": NOW,
        "evidence": [
            {
                "id": "1",
                "finding_id": "1",
                "version": 2,
                "role": "proof",
                "request": {"path": "evidence/1/1/request.bin", "sha256": request_hash, "size": len(request_red)},
                "response": {"path": "evidence/1/1/response.bin", "sha256": response_hash, "size": len(response_red)},
                "quotes": quotes_clean,
                "quotes_hash": quotes_hash,
                "verification_status": "verified",
                "verification_note": "ok",
                "redacted": True,
                "created_at": NOW,
            }
        ],
    }
    manifest = {
        "schema_version": evb.BUNDLE_SCHEMA,
        "kind": evb.KIND,
        "bundle_id": "bnd-0123456789abcdef",
        "generated_at": NOW,
        "task_id": task_id,
        "project": "proj-1",
        "executions": [_execution(task_id)],
        "findings": [finding],
        "ledger": {
            "path": "evidence-ledger.jsonl",
            "head_path": "evidence-ledger.head",
            "sha256": evb.sha256_digest(ledger_bytes),
            "head_seq": 3,
            "head_hash": entries[-1]["event_hash"],
            "events": 3,
        },
        "artifacts": {"egress_ledger_head": None},
    }
    files = {
        "evidence/1/1/request.bin": request_red,
        "evidence/1/1/response.bin": response_red,
        "evidence-ledger.jsonl": ledger_bytes,
        "evidence-ledger.head": head_bytes,
    }
    raw, final_manifest, sha = evb.create_bundle_archive(manifest, files)
    return raw, final_manifest, sha, files


def _rewrite_zip(raw: bytes, replace=None, remove=None, extra=None):
    replace = replace or {}
    remove = remove or set()
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as source, zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as dest:
        for name in source.namelist():
            if name in remove:
                continue
            data = replace.get(name, source.read(name))
            dest.writestr(name, data)
        for name, data in (extra or {}).items():
            dest.writestr(name, data)
    return buffer.getvalue()


class RedactionTests(unittest.TestCase):
    def test_http_and_text_redaction_removes_secrets(self):
        raw = (
            b"GET /api?token=SECRET123 HTTP/1.1\r\n"
            b"Host: target.test\r\n"
            b"Authorization: Bearer SECRET123\r\n"
            b"Cookie: session=SECRET123\r\n"
            b"X-Api-Key: SECRET123\r\n"
            b"\r\n"
            b'{"password": "SECRET123", "note": "ok"}'
        )
        redacted, changed = evb.redact_bytes(raw)
        self.assertTrue(changed)
        text = redacted.decode()
        self.assertNotIn("SECRET123", text)
        self.assertIn("Authorization: [REDACTED]", text)
        self.assertIn("Cookie: [REDACTED]", text)
        self.assertIn('"password": "[REDACTED]"', text)
        self.assertIn("normal quote", evb.redact_quote("normal quote")[0])
        quote, qchanged = evb.redact_quote("Bearer SECRET123 e password=SECRET123")
        self.assertTrue(qchanged)
        self.assertNotIn("SECRET123", quote)

    def test_binary_latin1_roundtrip_redacts_ascii_secrets(self):
        raw = b"\xff\xfeAuthorization: Bearer SECRET123\r\nbody"
        redacted, changed = evb.redact_bytes(raw)
        self.assertTrue(changed)
        self.assertNotIn(b"SECRET123", redacted)


class LedgerAndBundleTests(unittest.TestCase):
    def test_ledger_chain_positive_and_tamper(self):
        raw, _, _, files = _valid_bundle_bytes()
        entries, head, errors = evb.parse_and_verify_ledger(files["evidence-ledger.jsonl"], expected_task_id="task-1")
        self.assertEqual(errors, [])
        self.assertEqual(head["seq"], 3)
        tampered = files["evidence-ledger.jsonl"].replace(b"Synthetic finding", b"Tampered finding")
        _, _, tamper_errors = evb.parse_and_verify_ledger(tampered, expected_task_id="task-1")
        self.assertTrue(tamper_errors)

    def test_valid_bundle_verifies_and_pin_works(self):
        raw, manifest, sha, _ = _valid_bundle_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            path.write_bytes(raw)
            result = evb.verify_bundle(path)
            self.assertTrue(result.ok, result.errors)
            self.assertEqual(result.outcome, "pass")
            self.assertEqual(result.findings_checked, 1)
            self.assertEqual(result.evidence_checked, 1)
            self.assertEqual(result.manifest_hash, evb.sha256_json(manifest))
            pinned = evb.verify_bundle(path, expected_sha256=sha)
            self.assertTrue(pinned.ok, pinned.errors)
            self.assertEqual(pinned.pin, "matched")
            mismatch = evb.verify_bundle(path, expected_sha256="sha256:" + "0" * 64)
            self.assertFalse(mismatch.ok)
            self.assertEqual(mismatch.pin, "mismatched")
            refused = evb.verify_bundle(Path(tmp) / "missing.zip")
            self.assertFalse(refused.ok)
            self.assertEqual(refused.outcome, "refused")

    def test_tampered_missing_extra_and_zip_limits_fail(self):
        raw, _, _, files = _valid_bundle_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            modified = _rewrite_zip(raw, replace={"evidence/1/1/response.bin": b"HTTP/1.1 200 OK\r\n\r\ntampered"})
            path.write_bytes(modified)
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertEqual(result.outcome, "fail")
            self.assertTrue(any("hash mismatch" in error for error in result.errors), result.errors)

            path.write_bytes(_rewrite_zip(raw, remove={"evidence/1/1/request.bin"}))
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertTrue(any("missing" in error for error in result.errors), result.errors)

            path.write_bytes(_rewrite_zip(raw, extra={"evil.txt": b"extra"}))
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertEqual(result.outcome, "refused")
            self.assertIn("unexpected", result.refusal)

            path.write_bytes(b"not a zip")
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertEqual(result.outcome, "refused")

            path.write_bytes(raw)
            result = evb.verify_bundle(path, limits=evb.BundleLimits(max_entries=1))
            self.assertFalse(result.ok)
            self.assertEqual(result.outcome, "refused")

    def test_bundle_rejects_unverified_finding_and_bad_execution(self):
        raw, manifest, _, files = _valid_bundle_bytes()
        bad_manifest = json.loads(json.dumps(manifest))
        bad_manifest.pop("files", None)
        bad_manifest["findings"][0]["verification_status"] = "unverified"
        files_bad = dict(files)
        rebuilt, _, _ = evb.create_bundle_archive(bad_manifest, files_bad)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            path.write_bytes(rebuilt)
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertTrue(any("verified" in error for error in result.errors), result.errors)

            bad_manifest = json.loads(json.dumps(manifest))
            bad_manifest.pop("files", None)
            bad_manifest["executions"][0]["engine"]["commit"] = "0" * 40
            rebuilt, _, _ = evb.create_bundle_archive(bad_manifest, files)
            path.write_bytes(rebuilt)
            result = evb.verify_bundle(path)
            self.assertFalse(result.ok)
            self.assertTrue(any("engine" in error for error in result.errors), result.errors)

    def test_verifier_cli_exit_codes(self):
        raw, _, sha, _ = _valid_bundle_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bundle.zip"
            path.write_bytes(raw)
            ok = subprocess.run([sys.executable, str(VERIFY_SCRIPT), str(path), "--json"], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            payload = json.loads(ok.stdout)
            self.assertEqual(payload["outcome"], "pass")
            self.assertEqual(payload["findings_checked"], 1)
            pinned = subprocess.run(
                [sys.executable, str(VERIFY_SCRIPT), str(path), "--sha256", sha], capture_output=True, text=True
            )
            self.assertEqual(pinned.returncode, 0, pinned.stdout + pinned.stderr)
            mismatch = subprocess.run(
                [sys.executable, str(VERIFY_SCRIPT), str(path), "--sha256", "0" * 64], capture_output=True, text=True
            )
            self.assertEqual(mismatch.returncode, 1)
            bad = subprocess.run([sys.executable, str(VERIFY_SCRIPT), str(Path(tmp) / "nope.zip")], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            usage = subprocess.run([sys.executable, str(VERIFY_SCRIPT)], capture_output=True, text=True)
            self.assertEqual(usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()
