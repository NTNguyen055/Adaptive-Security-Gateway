#!/usr/bin/env python3
"""Exercise actual retention shell operations on disposable synthetic files only.

Run as root in a disposable Linux container without Gateway volumes/network.
The process identity check is stubbed, and all storage paths are redirected.
No real OpenResty process, signal, credentials or log files are used.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import rotate_gateway_logs as rotation
import ec2_logs
from log_retention import parse_inventory


TAG = "20261130T153056Z-31ad32ff8fe9"
OLDER = "20261129T153056Z-31ad32ff8fe9"
OLDEST = "20261128T153056Z-31ad32ff8fe9"


class RetentionFilesystemTests(unittest.TestCase):
    def migrate(self, success):
        script = ec2_logs.PREPARE.replace('$(id -u gateway):$(id -g gateway)', '101:101')
        self.shell(script, success=success)

    def test_ec2_refuses_incomplete_rotation(self):
        self.L.mkdir()
        self.migrate(False)

    def test_ec2_refuses_links_without_changing_targets(self):
        self.legacy.unlink()
        self.legacy.symlink_to(self.p1)
        self.migrate(False)
        self.legacy.unlink()
        os.link(self.p1, self.legacy)
        self.migrate(False)
        self.assertEqual(self.p1.stat().st_mode & 0o777, 0o600)

    def test_ec2_existing_bind_migration(self):
        os.chown(self.t, 1000, 1000)
        self.t.chmod(0o775)
        os.chown(self.T, 0, 0)
        self.T.chmod(0o644)
        self.legacy.chmod(0o644)
        for _ in range(2):
            self.migrate(True)
            self.assertEqual(self.current, (self.inode(self.T), self.inode(self.A)))
            self.assertEqual(self.T.read_text(), "synthetic active\n")
            for path, uid, gid, mode in [(self.t, 0, 101, 0o750), (self.T, 101, 101, 0o640),
                                          (self.legacy, 0, 0, 0o600)]:
                meta = path.stat()
                self.assertEqual((meta.st_uid, meta.st_gid, meta.st_mode & 0o777), (uid, gid, mode))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="asg-retention-fixture-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.t = root / "telemetry"
        self.a = root / "audit"
        for directory in (self.t, self.a):
            directory.mkdir()
            os.chown(directory, 0, 101)
            directory.chmod(0o750)
        self.T = self.t / "security.v2.json.log"
        self.A = self.a / "security.events.json.log"
        self.L = self.a / ".rotation.lock"
        for path in (self.T, self.A):
            path.write_text("synthetic active\n", encoding="utf-8")
            os.chown(path, 101, 101)
            path.chmod(0o640)
        self.p1 = self.archive(self.T, OLDER)
        self.p2 = self.archive(self.A, OLDEST)
        self.legacy = self.t / "security.json.log"
        self.legacy.write_text("synthetic legacy", encoding="utf-8")
        self.legacy.chmod(0o600)
        self.current = (self.inode(self.T), self.inode(self.A))
        self.candidates = ("t", OLDER, self.inode(self.p1), "a", OLDEST, self.inode(self.p2))

    @staticmethod
    def archive(base, tag):
        path = base.with_name(base.name + ".rotated." + tag)
        path.write_text("synthetic archive\n", encoding="utf-8")
        path.chmod(0o600)
        return path

    @staticmethod
    def inode(path):
        st = path.stat()
        return f"{st.st_dev}:{st.st_ino}"

    def shell(self, script, *args, success=True):
        for original, target in (
            ("/usr/local/openresty/nginx/logs/security.v2.json.log", self.T),
            ("/var/log/asg-audit/security.events.json.log", self.A),
            ("/var/log/asg-audit/.rotation.lock", self.L),
        ):
            self.assertIn(original, script)
            script = script.replace(original, str(target))
        script, changed = re.subn(r"master\(\) \{\n.*?\n\}", "master() { :; }", script, flags=re.S)
        self.assertEqual(changed, 1)
        self.assertNotIn("/usr/local/openresty/", script)
        self.assertNotIn("/var/log/asg-audit/", script)
        self.assertNotIn("kill -USR1", script)
        command = ["busybox", "sh"] if shutil.which("busybox") else ["sh"]
        result = subprocess.run(
            [*command, "-s", "--", *args], input=script.encode("utf-8"), capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode == 0, success, result.stderr.decode("utf-8", errors="replace"))
        return result.stdout.decode("utf-8").strip()

    def lock(self):
        self.shell(rotation.LOCK, TAG)

    def assert_archives_preserved(self):
        self.assertEqual(self.p1.read_text(), "synthetic archive\n")
        self.assertEqual(self.p2.read_text(), "synthetic archive\n")

    def test_dry_run_inventory_no_mutation(self):
        _, archives = parse_inventory(self.shell(rotation.LIFECYCLE_INVENTORY, "dry-run"))
        self.assertEqual(len(archives), 2)
        self.assertFalse(self.L.exists())
        self.assert_archives_preserved()

    def test_exclusive_lock(self):
        self.lock()
        self.shell(rotation.LOCK, OLDER, success=False)
        self.assertEqual((self.L / "owner").read_text().strip(), TAG)

    def test_dry_run_refuses_occupied_lock(self):
        self.lock()
        self.shell(rotation.LIFECYCLE_INVENTORY, "dry-run", success=False)
        self.assert_archives_preserved()

    def test_entire_candidate_set_validated_before_deletion(self):
        self.lock()
        self.shell(rotation.PRUNE, TAG, *self.current, *self.candidates[:-1], "10:0", success=False)
        self.assert_archives_preserved()

    def test_bad_permissions_block_deletion(self):
        self.lock()
        self.p2.chmod(0o644)
        self.shell(rotation.PRUNE, TAG, *self.current, *self.candidates, success=False)
        self.assert_archives_preserved()

    def test_hard_link_blocks_deletion(self):
        self.lock()
        os.link(self.p2, self.a / "other")
        self.shell(rotation.PRUNE, TAG, *self.current, *self.candidates, success=False)
        self.assert_archives_preserved()

    def test_symlink_refuses_inventory(self):
        self.lock()
        (self.a / (self.A.name + ".rotated.bad")).symlink_to(self.p2)
        self.shell(rotation.LIFECYCLE_INVENTORY, TAG, success=False)
        self.assert_archives_preserved()

    def test_incomplete_transaction_blocks_prune_and_unlock(self):
        self.lock()
        (self.L / "transaction").write_text("pending")
        self.shell(rotation.PRUNE, TAG, *self.current, *self.candidates, success=False)
        self.shell(rotation.UNLOCK, TAG, success=False)
        self.assert_archives_preserved()

    def test_wrong_owner_tag_blocks_prune(self):
        self.lock()
        self.shell(rotation.PRUNE, OLDER, *self.current, *self.candidates, success=False)
        self.assert_archives_preserved()

    def test_exact_archive_deletion_preserves_active_and_legacy(self):
        self.lock()
        result = self.shell(rotation.PRUNE, TAG, *self.current, *self.candidates)
        self.assertEqual(result.splitlines(), [f"PRUNED t {OLDER}", f"PRUNED a {OLDEST}"])
        self.assertFalse(self.p1.exists() or self.p2.exists())
        self.assertEqual(self.T.read_text(), "synthetic active\n")
        self.assertEqual(self.A.read_text(), "synthetic active\n")
        self.assertEqual(self.legacy.read_text(), "synthetic legacy")

    def test_lock_release(self):
        self.lock()
        self.shell(rotation.UNLOCK, TAG)
        self.assertFalse(self.L.exists())
        self.assert_archives_preserved()


if __name__ == "__main__":
    if os.name != "posix" or os.geteuid() != 0:
        raise SystemExit("Run only in a disposable Linux container as root")
    unittest.main(verbosity=2)
