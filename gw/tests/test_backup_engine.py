import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import backup_engine as be  # noqa: E402


class BackupEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="artex-backup-unit-"))
        self.repo = self.tmp / "repo"
        self.engine_data = self.repo / "engine-data"
        (self.engine_data / "data" / "tasks" / "task-1").mkdir(parents=True)
        (self.engine_data / "data" / "egress-audit" / "task-1").mkdir(parents=True)
        (self.engine_data / "control").mkdir(parents=True)
        (self.engine_data / "keys").mkdir(parents=True)
        (self.repo / "secrets").mkdir(parents=True)
        self.secret_files = {
            self.engine_data / "data" / "tasks" / "task-1" / "artifact.txt": b"SECRET_TASK_ARTIFACT",
            self.engine_data / "data" / "egress-audit" / "task-1" / "egress.jsonl": b"SECRET_EGRESS",
            self.engine_data / "control" / "control.jsonl": b"SECRET_CONTROL",
            self.engine_data / "keys" / "jwt.key": b"SECRET_JWT",
            self.engine_data / "keys" / "secret.key": b"SECRET_PANEL_KEY",
            self.repo / "secrets" / "deepseek.key": b"sk-SECRET_DEEPSEEK",
        }
        for path, data in self.secret_files.items():
            path.write_bytes(data)
        os.chmod(self.repo / "secrets" / "deepseek.key", 0o644)
        os.chmod(self.engine_data / "keys" / "jwt.key", 0o600)
        os.chmod(self.engine_data / "keys" / "secret.key", 0o600)
        (self.repo / ".env").write_text("POSTGRES_PASSWORD=SECRET_ENV_PASSWORD\n", encoding="utf-8")
        os.chmod(self.repo / ".env", 0o644)
        self.master_dir = self.tmp / "masters"
        be.init_keys(self.master_dir, repo_root=ROOT)
        self.data_key_file = self.master_dir / "backup-data.key"
        self.keys_key_file = self.master_dir / "backup-keys.key"
        self.backs = self.tmp / "backups"
        self.backup_id = "20261222T180000Z-aaaaaaaa"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _backup(self, backup_id=None, out=None):
        return be.create_backup(
            output_dir=out or self.backs,
            engine_data_dir=self.engine_data,
            env_file=self.repo / ".env",
            secrets_dir=self.repo / "secrets",
            data_key_file=self.data_key_file,
            keys_key_file=self.keys_key_file,
            use_docker_tar=False,
            db_dump_bytes=b"PGDMP\x01\x02SECRET_DB_DUMP_DATA",
            backup_id=backup_id or self.backup_id,
            repo_root=self.repo,
            quiesced=False,
        )

    def test_backup_is_encrypted_separates_keys_and_verifies(self):
        manifest = self._backup()
        backup_dir = self.backs / self.backup_id
        self.assertEqual(manifest["schema_version"], be.SCHEMA_VERSION)
        self.assertFalse(list(backup_dir.glob("*.key")))
        self.assertEqual(stat.S_IMODE(backup_dir.stat().st_mode), 0o700)
        for name in ("manifest.json", "manifest.mac", "db.dump.enc", "files.tar.enc", "keys.tar.enc", "config.tar.enc"):
            self.assertEqual(stat.S_IMODE((backup_dir / name).stat().st_mode), 0o600)
        for path in backup_dir.iterdir():
            raw = path.read_bytes()
            for marker in (b"SECRET_TASK_ARTIFACT", b"SECRET_CONTROL", b"SECRET_JWT", b"SECRET_PANEL_KEY", b"SECRET_ENV_PASSWORD", b"SECRET_DEEPSEEK", b"SECRET_DB_DUMP"):
                self.assertNotIn(marker, raw, f"plaintext marker leaked in {path.name}")
        report = be.verify_backup(backup_dir, be.read_key_file(self.data_key_file), be.read_key_file(self.keys_key_file))
        self.assertTrue(report["ok"])
        self.assertEqual(set(report["components"]), {"db.dump.enc", "files.tar.enc", "keys.tar.enc", "config.tar.enc"})
        data_key = be.read_key_file(self.data_key_file)
        keys_key = be.read_key_file(self.keys_key_file)
        with (backup_dir / "keys.tar.enc").open("rb") as handle:
            reader = be.DecryptingReader(handle, data_key, expected_backup_id=self.backup_id, expected_kind="keys.tar")
            with self.assertRaises(be.BackupAuthError):
                be.inspect_plaintext_artifact(reader, "keys.tar")
        with (backup_dir / "files.tar.enc").open("rb") as handle:
            reader = be.DecryptingReader(handle, data_key, expected_backup_id=self.backup_id, expected_kind="files.tar")
            counts = be.inspect_plaintext_artifact(reader, "files.tar")
        self.assertGreaterEqual(counts["files"], 3)
        self.assertNotIn("keys", counts)
        self.assertNotIn("secrets", counts)
        self.assertNotEqual(data_key, keys_key)

    def test_tamper_missing_extra_and_wrong_keys_fail_closed(self):
        self._backup()
        source = self.backs / self.backup_id
        data_key = be.read_key_file(self.data_key_file)
        keys_key = be.read_key_file(self.keys_key_file)

        tampered = self.tmp / "tampered" / self.backup_id
        tampered.parent.mkdir()
        shutil.copytree(source, tampered)
        p = tampered / "db.dump.enc"
        raw = bytearray(p.read_bytes())
        raw[-1] ^= 0x01
        p.write_bytes(raw)
        with self.assertRaises(be.BackupAuthError):
            be.verify_backup(tampered, data_key, keys_key)

        missing = self.tmp / "missing" / self.backup_id
        missing.parent.mkdir()
        shutil.copytree(source, missing)
        (missing / "manifest.mac").unlink()
        with self.assertRaises(be.BackupFormatError):
            be.verify_backup(missing, data_key, keys_key)

        extra = self.tmp / "extra" / self.backup_id
        extra.parent.mkdir()
        shutil.copytree(source, extra)
        (extra / "unexpected.txt").write_text("x")
        with self.assertRaises(be.BackupFormatError):
            be.verify_backup(extra, data_key, keys_key)

        wrong = bytearray(data_key)
        wrong[0] ^= 0xFF
        with self.assertRaises(be.BackupAuthError):
            be.verify_backup(source, bytes(wrong), keys_key)
        with self.assertRaises(be.BackupAuthError):
            be.verify_backup(source, keys_key, data_key)
        with self.assertRaises(be.BackupError):
            be.verify_backup(source, data_key, data_key)

    def test_manifest_tamper_fails_mac(self):
        self._backup()
        backup_dir = self.backs / self.backup_id
        manifest = json.loads((backup_dir / "manifest.json").read_text())
        manifest["drill_required"] = False
        (backup_dir / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(be.BackupAuthError):
            be.verify_backup(backup_dir, be.read_key_file(self.data_key_file), be.read_key_file(self.keys_key_file))

    def test_tar_traversal_symlink_and_unexpected_prefix_rejected(self):
        def tar_bytes(member_name, *, link=False):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                info = tarfile.TarInfo(member_name)
                if link:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    info.mode = 0o777
                    archive.addfile(info)
                else:
                    data = b"x"
                    info.size = len(data)
                    info.mode = 0o644
                    archive.addfile(info, io.BytesIO(data))
            return buffer.getvalue()

        for name in ("../evil", "/abs/evil", "keys/secret.key", "other/file"):
            with self.assertRaises(be.BackupFormatError, msg=name):
                be.inspect_plaintext_artifact(io.BytesIO(tar_bytes(name)), "files.tar")
        with self.assertRaises(be.BackupFormatError):
            be.inspect_plaintext_artifact(io.BytesIO(tar_bytes("data/link", link=True)), "files.tar")
        with self.assertRaises(be.BackupFormatError):
            be.inspect_plaintext_artifact(io.BytesIO(b"NOTPGDMP"), "db.dump")

    def test_restore_files_roundtrip_modes_and_refuses_nonempty_target(self):
        self._backup()
        backup_dir = self.backs / self.backup_id
        target = self.tmp / "restored"
        data_key = be.read_key_file(self.data_key_file)
        keys_key = be.read_key_file(self.keys_key_file)
        report = be.restore_files(backup_dir, target, data_key, keys_key)
        self.assertTrue(report["restored"])
        self.assertEqual((target / "engine-data" / "control" / "control.jsonl").read_bytes(), b"SECRET_CONTROL")
        self.assertEqual((target / "engine-data" / "keys" / "jwt.key").read_bytes(), b"SECRET_JWT")
        self.assertEqual(stat.S_IMODE((target / "engine-data" / "keys").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((target / "engine-data" / "keys" / "jwt.key").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((target / ".env").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((target / "secrets" / "deepseek.key").stat().st_mode), 0o644)
        self.assertEqual((target / ".env").read_text(), "POSTGRES_PASSWORD=SECRET_ENV_PASSWORD\n")
        with self.assertRaises(be.BackupError):
            be.restore_files(backup_dir, target, data_key, keys_key)

    def test_restore_failure_does_not_touch_target(self):
        self._backup()
        backup_dir = self.backs / self.backup_id
        data_key = bytearray(be.read_key_file(self.data_key_file))
        data_key[0] ^= 0x01
        target = self.tmp / "clean"
        with self.assertRaises(be.BackupAuthError):
            be.restore_files(backup_dir, target, bytes(data_key), be.read_key_file(self.keys_key_file))
        self.assertFalse(target.exists())
        tampered = self.tmp / "tampered-restore" / self.backup_id
        tampered.parent.mkdir()
        shutil.copytree(backup_dir, tampered)
        p = tampered / "files.tar.enc"
        raw = bytearray(p.read_bytes())
        raw[-1] ^= 0x01
        p.write_bytes(raw)
        with self.assertRaises(be.BackupAuthError):
            be.restore_files(tampered, target, be.read_key_file(self.data_key_file), be.read_key_file(self.keys_key_file))
        self.assertFalse(target.exists())

    def test_prune_keep_dry_run_and_invalid_entries(self):
        ids = ["20260101T000000Z-aaaaaaaa", "20260102T000000Z-bbbbbbbb", "20260103T000000Z-cccccccc"]
        for bid in ids:
            self._backup(backup_id=bid)
        (self.backs / "not-a-backup").mkdir()
        (self.backs / ".tmp-ignored").mkdir()
        dry = be.prune_backups(self.backs, 2, dry_run=True)
        self.assertEqual(dry["pruned"], [ids[0]])
        self.assertTrue((self.backs / ids[0]).exists())
        result = be.prune_backups(self.backs, 2, dry_run=False)
        self.assertEqual(result["pruned"], [ids[0]])
        self.assertEqual(result["kept"], [ids[2], ids[1]])
        self.assertFalse((self.backs / ids[0]).exists())
        self.assertTrue((self.backs / "not-a-backup").exists())
        self.assertTrue((self.backs / ids[1]).exists())

    def test_quiesce_refuses_active_tasks_and_restore_can_normalize_ownership(self):
        with mock.patch.object(be, "_active_task_containers", return_value=["artex-worker-task-1"]):
            with self.assertRaises(be.BackupError):
                be.quiesce_compose(self.tmp / "compose.yml", None)
        self._backup()
        target = self.tmp / "restored-owner"
        with mock.patch.object(be, "normalize_engine_data_ownership", return_value={"owner": "0:0"}) as helper:
            result = be.restore_files(
                self.backs / self.backup_id, target,
                be.read_key_file(self.data_key_file), be.read_key_file(self.keys_key_file),
                fix_ownership=True,
            )
        helper.assert_called_once_with(target)
        self.assertEqual(result["ownership"]["owner"], "0:0")

    def test_init_keys_refuses_overwrite_and_same_directory_inside_repo(self):
        with self.assertRaises(be.BackupError):
            be.init_keys(self.master_dir, repo_root=ROOT)
        with self.assertRaises(be.BackupError):
            be.init_keys(self.repo / "keys", repo_root=self.repo)
        data = be.read_key_file(self.data_key_file)
        keys = be.read_key_file(self.keys_key_file)
        self.assertEqual(len(data), 32)
        self.assertEqual(len(keys), 32)
        self.assertEqual(stat.S_IMODE(self.master_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.data_key_file.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
