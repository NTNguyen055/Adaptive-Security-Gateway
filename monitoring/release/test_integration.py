import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from pull_probe import validate
import render_profile as release


class Integration(unittest.TestCase):
    def test_probe_projection(self):
        data = ("asg_website_success 1\nasg_website_http_status_code 200\n"
                "asg_website_duration_seconds 0.24\nasg_website_checked_timestamp_seconds 1000\n")
        validate(data, 1150)
        validate(data.replace("success 1", "success 0").replace("200", "503"), 1100)
        for payload, now in [(data, 1151), (data, 999), (data+"extra 1\n", 1100),
                             (data.replace("200", "503"), 1100), (data.replace("0.24", "NaN"), 1100)]:
            with self.assertRaises(ValueError):
                validate(payload, now)

    @unittest.skipUnless(os.name == "posix", "Linux filesystem")
    def test_immutable_inheritance(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            old, new = [base/(k*40+".json") for k in "ab"]
            release.inherit(old, new)
            self.assertFalse(new.exists())
            old.write_text('{"events":true}')
            old.chmod(0o600)
            release.inherit(old, new)
            self.assertEqual(json.loads(new.read_text()), {"events": True})
            self.assertEqual(new.stat().st_mode & 0o777, 0o600)
            new.write_text("{}")
            release.inherit(old, new)
            self.assertEqual(new.read_text(), "{}")
            new.unlink()
            new.symlink_to(old)
            with self.assertRaises(ValueError):
                release.inherit(old, new)
            new.unlink()
            old.unlink()
            old.with_suffix("").mkdir()
            with self.assertRaises(ValueError):
                release.inherit(old, new)

    @unittest.skipUnless(os.name == "posix", "Jenkins Bash")
    def test_overlay_on_activation_and_rollback(self):
        source = (release.ROOT/"Jenkinsfile").read_text(encoding="utf8")
        functions = source[source.index("select_monitoring()"):source.index("do_rollback()")]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            manifests = base/"observability"
            manifests.mkdir(mode=0o700)
            old, new = [k*40 for k in "ab"]
            config = manifests/(old+".json")
            config.write_text('{"health":"https://host.asg.internal:9444","website":"https://website.asg.internal:9444","events":true}')
            config.chmod(0o600)
            fixture = """
set -euo pipefail
BASE_DIR=$1
PREV_COMMIT=$2
SOURCE_COMMIT=$3
BOOTSTRAP=0
ENV_PATH=fixture
git() { if [ "$1" = show ]; then cat monitoring/release/bridge.yml; else echo tree; fi; }
docker() { echo "$*"; }
python3() { if [ "$3" = --inherit ]; then command python3 "$@"; else echo events; fi; }
""" + functions.replace("/opt/asg-health/bridge.yml", "monitoring/release/bridge.yml")
            fixture += source[source.index('if { [ "$BOOTSTRAP" = 0 ]'):source.index("log '[6] Starting production")]
            fixture += '\nrelease_compose up\nselect_monitoring "$PREV_COMMIT"\nrelease_compose up\n'
            fixture = fixture.replace("python3 -B scripts/log_rotation/ec2_logs.py check-deploy", "true")
            result = subprocess.run(["bash", "-s", "--", str(base), old, new], text=True, input=fixture,
                                    cwd=release.ROOT, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count("monitoring/release/bridge.yml up"), 2)
            self.assertEqual(result.stdout.count("monitoring/events/compose.yml"), 3)
