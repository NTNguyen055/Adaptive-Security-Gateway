"""No Docker access. Validate the production-only identity and allowed operations."""
import unittest
from unittest.mock import Mock, patch

import ec2_logs as ec2


class Production(unittest.TestCase):
    def setUp(self):
        self.info = dict(id="a"*64, started="time", running=True, name="/openresty_gateway",
                         project=ec2.PROJECT, service="gateway", workdir=str(ec2.APP), mounts=[
            dict(Destination=ec2.TELEMETRY, Type="bind", RW=True, Source=str(ec2.APP/"logs/nginx")),
            dict(Destination=ec2.AUDIT, Type="volume", RW=True, Name=ec2.PROJECT+"_gateway_audit")])

    def test_only_production(self):
        self.assertEqual(ec2.identity(self.info), "a"*64+" time")
        for values in (dict(project="adaptive-security-local"), dict(project="asg-benchmark"),
                       dict(name="/other"), dict(id="short"), dict(service="app"),
                       dict(running=False), dict(workdir="/tmp"), dict(mounts=[])):
            with self.assertRaises(ec2.rot.RotationError):
                ec2.identity({**self.info, **values})

    def test_mount_identity(self):
        for n, change in ((0, dict(RW=False)), (0, dict(Source="/tmp")),
                          (1, dict(Name="other")), (1, dict(Type="bind"))):
            with patch.dict(self.info["mounts"][n], change), self.assertRaises(ec2.rot.RotationError):
                ec2.identity(self.info)

    def test_check_does_not_rotate_or_prune(self):
        for mode in ("check", "check-deploy", "prepare", "rotate-if-due"):
            docker = Mock()
            docker.shell.return_value = "fixture"
            with patch.object(ec2.rot, "inventory", return_value=({"t": Mock(), "a": Mock()}, [])), \
                    patch.object(ec2.rot, "probe"), patch.object(ec2.rot, "lifecycle") as lifecycle:
                ec2.run(docker, mode)
                self.assertEqual(lifecycle.call_args.kwargs,
                                 dict(dry_run=mode != "rotate-if-due", no_prune=True))
                self.assertEqual(any(c.args[1] == ec2.PREPARE for c in docker.shell.call_args_list),
                                 mode == "prepare")
