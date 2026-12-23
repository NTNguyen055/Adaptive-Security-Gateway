"""Verify per-release configuration without a Docker daemon or credentials."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import render_profile as release


class Profiles(unittest.TestCase):
    def test_sources_and_uids(self):
        urls = {"website": "https://probe.internal", "health": "https://host.internal:9090"}
        for flags in ({}, {"events": True}, urls, {**urls, "events": True}):
            files = release.render(flags)
            dashboards = [json.loads(v) for k, v in files.items() if k.startswith("dashboards/")]
            self.assertEqual(len(dashboards), 5)
            self.assertEqual("datasources/events.yml" in files, bool(flags.get("events")))
            if "health" in flags:
                sources = json.loads(files["datasources/health.yml"])["datasources"]
                self.assertEqual({s["uid"] for s in sources}, {"asg-health", "asg-website"})
                self.assertTrue(all(not s["isDefault"] and s["access"] == "proxy" for s in sources))
            ids = {t["datasource"]["uid"] for d in dashboards for p in d["panels"] for t in p.get("targets", [])}
            self.assertEqual(ids, {"asg-prometheus", "asg-cloudwatch"} | {"asg-"+k for k in flags})

    def test_invalid(self):
        for config in ([], {"unknown": True}, {"events": "true"}, {"health": "http://host.local"},
                       {"health": "https://example.org:99999"}, {"website": "https://user@example.org"},
                       {"website": "https://example.org?x"}, {"website": "https://example.org:443",
                        "health": "https://example.org"}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                release.render(config)
        with self.assertRaises(ValueError):
            json.loads('{"events":false,"events":true}', object_pairs_hook=release.unique)

    def test_immutable_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / ("a"*40)
            files = release.render({})
            release.publish(folder, files)
            release.publish(folder, files)
            with self.assertRaises(ValueError):
                release.publish(folder, release.render({"events": True}))
            (folder / "datasources/extra.yml").write_bytes(b"")
            with self.assertRaises(ValueError):
                release.publish(folder, files)

    @unittest.skipUnless(os.name == "posix", "Linux ownership checks")
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / ("a"*40+".json")
            path.write_text("{}")
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                release.main(path)
            path.chmod(0o600)
            release.main(path)
            self.assertTrue(path.with_suffix("").is_dir())
            with self.assertRaises(ValueError):
                release.check_state(path)

    def test_release_selection(self):
        pipeline = (release.ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        deploy = pipeline.split("def deployScript = ", 1)[1].split("writeFile file:", 1)[0]
        self.assertIn('select_monitoring "$PREV_COMMIT"', deploy)
        self.assertIn('select_monitoring "$SOURCE_COMMIT"', deploy)
        self.assertEqual(deploy.count("release_compose up"), 2)
        self.assertEqual(deploy.count("release_compose down"), 2)
        self.assertLess(deploy.index("flock -n 9"), deploy.index("ec2_logs.py prepare"))
        self.assertNotIn("rotate-if-due", deploy)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux Bash deployment fixture")
    def test_deploy_commands(self):
        pipeline = (release.ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        for name in ("migrationScript", "deployScript"):
            script = pipeline.split("def "+name+" = ", 1)[1].split("'''", 2)[1]
            script = script.replace("\\\n", "")
            subprocess.run(["bash", "-n"], input=script, text=True, check=True)
        functions = script[script.index("select_monitoring()"):script.index("do_rollback()")]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            manifests = base / "observability"
            manifests.mkdir(mode=0o700)
            for key, config in (("a", {}), ("b", {"website": "https://probe.internal"})):
                manifest = manifests / (key*40+".json")
                manifest.write_text(json.dumps(config))
                manifest.chmod(0o600)
            fixture = r"""
set -eu
BASE_DIR=$1
ENV_PATH=fixture
git() { echo "provisioning-tree"; }
docker() { printf '%s\n' "$*"; }
""" + functions + r"""
select_monitoring "$2"
release_compose up
select_monitoring "$3"
release_compose down
select_monitoring "$2"
release_compose up
select_monitoring "$4"
release_compose up
"""
            result = subprocess.run(["bash", "-s", "--", str(base), "a"*40, "b"*40, "c"*40],
                                    cwd=release.ROOT, input=fixture, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = result.stdout.splitlines()
            self.assertEqual(rows[0], rows[2])
            self.assertIn("-f monitoring/release/compose.yml down", rows[1])
            self.assertEqual(rows[3], "compose --env-file fixture up")

            # Execute only the extracted rollback function with no repository, daemon or real binaries.
            rollback = script[script.index("do_rollback()"):script.index("log '[5] Activating")]
            fake = r"""
set -eu
PATH=/nonexistent
BASELINE=fixture
python3() { [ "$3" = active ] && [ "$4" = old ]; }
BASE_DIR=$1
PREV_COMMIT=old
BOOTSTRAP=0
APP_IMAGE=app GW_IMAGE=gateway ML_IMAGE=ml ML_IMAGE_TAG=new
PREV_APP_IMAGE_ID=app PREV_GW_IMAGE_ID=gateway PREV_ML_IMAGE_ID=ml
COMPOSE_TIMEOUT=10 ENV_PATH=fixture
log() { :; }
git() { :; }
running_image() {
    case "$1" in
        docapp_django) echo app ;;
        openresty_gateway) echo gateway ;;
        asg_ml_inference) echo ml ;;
    esac
}
docker() {
    case "$1" in
        tag) return 0 ;;
        image) echo "${5%:rollback}" ;;
        compose) echo "$ML_IMAGE_TAG $*" ;;
        *) return 1 ;;
    esac
}
""" + functions + rollback + "\ndo_rollback\n"
            result = subprocess.run(["bash", "-s", "--", str(base)], cwd=base,
                                    input=fake, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("rollback compose --env-file fixture up", result.stdout)
            mismatch = fake.replace("asg_ml_inference) echo ml", "asg_ml_inference) echo wrong")
            self.assertNotEqual(subprocess.run(["bash"], input=mismatch, cwd=base,
                                capture_output=True, text=True).returncode, 0)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux release fixture")
    def test_monitoring_failure_rolls_back_before_promotion(self):
        source = (release.ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        script = source.split("def deployScript = ", 1)[1].split("'''", 2)[1]
        section = script[script.index("verify_monitoring()"):script.index("log '[9] Updating")]
        fixture = """
set -eu
BASE_DIR=/fixture BOOTSTRAP=0 EVENTS_ENABLED=1
VERIFY_ARGS=(--manifest /fixture/test.json)
log() { :; }
fail() { exit 1; }
do_rollback() { echo rollback; }
release_compose() { [ "$mode" != write ] || return 1; echo 1750000000000000000; }
timeout() { echo "$*"; [ "$mode" != read ]; }
""" + section + "\necho promote\n"
        for mode in ("write", "read", "success"):
            res = subprocess.run(["bash"], input="mode="+mode+"\n"+fixture, text=True, capture_output=True)
            if mode == "success":
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("--manifest /fixture/test.json --marker 1750000000000000000", res.stdout)
                self.assertIn("promote", res.stdout)
            else:
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("rollback", res.stdout)
                self.assertNotIn("promote", res.stdout)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux release fixture")
    def test_running_images_and_revision(self):
        source = (release.ROOT / "Jenkinsfile").read_text(encoding="utf-8")
        script = source.split("def deployScript = ", 1)[1].split("'''", 2)[1].replace("\\\n", "")
        section = script[script.index("running_image()"):script.index("select_monitoring()")]
        fixture = """
set -eu
PREV_COMMIT=old APP_IMAGE=app GW_IMAGE=gateway ML_IMAGE=ml IMAGE_TAG=new SOURCE_COMMIT=abc
log() { :; }
fail() { echo "$*" >&2; exit 1; }
docker() {
    case "$1" in
        ps) [ "$mode" != offline ] || return 1
            if [ "$mode" != empty ]; then echo docapp_django; fi ;;
        inspect)
            case "$5" in
                docapp_django) printf 'sha256:%064d' 1 ;;
                openresty_gateway) printf 'sha256:%064d' 2 ;;
                asg_ml_inference) [ "$mode" != partial ] || return 1
                    if [ "$mode" != stopped ]; then printf 'sha256:%064d' 3; fi ;;
                *) return 1 ;;
            esac ;;
        tag) echo "$2 $3" ;;
        pull) : ;;
        image) if [ "$5" = ml:new ] && [ "$mode" = wrong ]; then echo stale; else echo abc; fi ;;
        *) return 1 ;;
    esac
}
""" + section + '\necho "bootstrap=$BOOTSTRAP"\n'
        for mode in ("running", "empty", "partial", "stopped", "wrong", "offline"):
            with self.subTest(mode=mode):
                res = subprocess.run(["bash"], input="mode="+mode+"\n"+fixture, text=True,
                                     capture_output=True)
                if mode == "running":
                    self.assertEqual(res.returncode, 0, res.stderr)
                    for n, image in enumerate(("app", "gateway", "ml"), 1):
                        self.assertIn(f"sha256:{n:064d} {image}:rollback", res.stdout)
                    self.assertIn("bootstrap=0", res.stdout)
                elif mode == "empty":
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(res.stdout, "bootstrap=1\n")
                else:
                    self.assertNotEqual(res.returncode, 0)
                    if mode == "wrong":
                        self.assertIn("Image source label mismatch: ml:new", res.stderr)
                    else:
                        self.assertNotIn(":rollback", res.stdout)
