"""Reproduce main #17 with synthetic Docker state and extracted Jenkins shell."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import baseline as b


class Baseline(unittest.TestCase):
    def test_mixed_recovery_only_for_known_images(self):
        rev = (b.P0, b.P0, None)
        self.assertEqual(b.resolve(b.INCIDENT, b.LEGACY, rev, True), b.P0)
        self.assertEqual(b.resolve(b.P0, b.LEGACY, rev, False), b.P0)
        for head, ids, labels, recovery in (
            (b.INCIDENT, b.LEGACY, rev, False),
            ("a"*40, b.LEGACY, rev, True),
            (b.INCIDENT, (*b.LEGACY[:2], "different"), rev, True),
            (b.INCIDENT, b.LEGACY, (b.P0, b.INCIDENT, None), True),
        ):
            with self.assertRaises(SystemExit):
                b.resolve(head, ids, labels, recovery)
        self.assertEqual(b.resolve(b.INCIDENT, ("a", "b", "c"), (b.INCIDENT,)*3, False), b.INCIDENT)

    def test_capture_compare_and_active(self):
        state = dict(head=b.INCIDENT, rollback=b.P0, ids=list(b.LEGACY))
        with tempfile.TemporaryDirectory() as tmp, patch.object(b, "snapshot", return_value=state):
            path = Path(tmp)/"state"
            b.main("capture", path)
            self.assertEqual(json.loads(path.read_bytes()), state)
            b.main("compare", path)
            state["ids"][1] = "changed"
            with self.assertRaises(SystemExit):
                b.main("compare", path)
            with self.assertRaises(SystemExit):
                b.main("active", b.P0)

    def test_mount_mismatch(self):
        with patch.object(b, "run", return_value="[]"), self.assertRaisesRegex(SystemExit, "bind mount"):
            b.check_mounts()

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux deployment fixture")
    def test_migration_never_consumes_script_or_switches_checkout(self):
        raw = (Path(__file__).resolve().parents[2]/"Jenkinsfile").read_text(encoding="utf8")
        script = raw.split("def migrationScript = ", 1)[1].split("'''", 2)[1].replace("\\\n", "")
        self.assertNotIn("git checkout", script)
        self.assertIn('git archive "$SOURCE_COMMIT"', script)
        fixture = r"""
set -eu
APP_DIR=. ENV_PATH=dummy STAGE=. BASELINE=fake ORIGINAL_HEAD=old SOURCE_COMMIT=new SNAPSHOT=file
fail() { echo "$*"; exit 1; }
git() { echo old; }
python3() { echo compare >&2; [ "$mode" != drift ]; }
install() { echo snapshot; }
log() { echo "$*"; }
docker() {
    case "$*" in
        *'--interactive=false -T'*) ;;
        *) return 1 ;;
    esac
    if read -r unexpected; then return 1; fi
    [ "$mode" != error ]
}
""" + script[script.index("migration_status=0"):]
        for mode in ("success", "error", "drift"):
            res = subprocess.run(["bash", "-s"], input="mode="+mode+"\n"+fixture, text=True,
                                 capture_output=True)
            self.assertIn("compare", res.stderr)
            self.assertEqual(res.returncode == 0, mode == "success", res)
            self.assertEqual("snapshot" in res.stdout, mode == "success")
            self.assertEqual("DATABASE MIGRATION SUCCESSFUL" in res.stdout, mode == "success")
