import argparse
import csv
import errno
import hashlib
import io
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aws_experiment as aws
from common import artifact_io, performance as perf
from common.artifact_io import read_json, write_json


def hosts():
    machine = lambda number: {"instance_id": f"i-{number:017x}", "private_ip": f"10.0.0.{number}", "public_ip": f"203.0.113.{number}"}
    return {"region": "us-west-2", "instance_type": "m5.xlarge", "experiment_id": "test",
            "remote_root": "/home/ubuntu/guppy-test", "subnet_id": "subnet-test",
            "controller": machine(1), "nodes": [{"node_id": i, **machine(i + 1)} for i in range(1, 6)]}


def report():
    return {"observed_unix_ms": time.time_ns() // 1_000_000, "valid_for_ms": 86400000,
            "max_clock_error_ms": 5, "measurement_uncertainty_ms": 0, "timer_resolution_ms": 1,
            "max_network_delay_ms": 100, "max_local_path_delay_ms": 100}


STOP_SCRIPT_LOCK = threading.Lock()


def stop_reply(arguments, execute):
    """Run the actual remote cleanup script, replacing only system commands that require sudo/systemd."""
    output = io.StringIO()
    def command(argv, **kwargs):
        try:
            return aws.subprocess.CompletedProcess(argv, 0, execute(argv), "")
        except Exception as error:
            return aws.subprocess.CompletedProcess(argv, 1, "", str(error))
    with STOP_SCRIPT_LOCK, patch.object(aws.subprocess, "run", side_effect=command), patch.object(
        sys, "argv", ["cleanup", *arguments[3:]]
    ), patch.object(sys, "stdout", output):
        exec(compile(arguments[2], "<node cleanup>", "exec"), {})
    return output.getvalue()


class AWSExperimentTests(unittest.TestCase):
    def test_configuration_preserves_defaults_and_explicit_overrides(self):
        args, remaining = aws.parse_args([
            "experiment", "--ami-id", "ami-test", "--subnet-id", "subnet-test",
            "--security-group-id", "sg-test", "--key-name", "test",
            "--ssh-key", "key", "--output", "out",
        ])
        self.assertEqual(args.nodes, 5)
        benchmark, protocols, sizes = aws.parse_remote_benchmark(remaining, args.nodes)
        self.assertEqual(protocols, ["guppy", "goldfish"])
        self.assertEqual(sizes, [100, 500, 1000])
        self.assertEqual(benchmark.repeats, 1)
        self.assertEqual((benchmark.warmup_blocks, benchmark.measure_blocks), (10, 50))
        self.assertEqual((benchmark.startup_timeout, benchmark.phase_timeout), (120, 600))
        self.assertEqual(benchmark.pending_blocks, 8)
        self.assertEqual(benchmark.case_retries, 0)
        benchmark, protocols, sizes = aws.parse_remote_benchmark([
            "--protocol", "guppy", "--block-sizes", "400", "200",
            "--measure-blocks", "20", "--pending-blocks", "6",
            "--phase-timeout", "900", "--repeats", "2",
        ], 5)
        self.assertEqual(protocols, ["guppy"])
        self.assertEqual(sizes, [400, 200])
        self.assertEqual(benchmark.measure_blocks, 20)
        self.assertEqual(benchmark.phase_timeout, 900)
        self.assertEqual(benchmark.repeats, 2)
        self.assertEqual(benchmark.pending_blocks, 6)

    def test_remote_run_rejects_node_binary_before_submission(self):
        with patch.object(aws, "load_hosts", return_value=hosts()), patch.object(
            aws, "SSH", side_effect=AssertionError("unexpected SSH setup")
        ), self.assertRaisesRegex(ValueError, "--node-binary"):
            aws.main(["run", "--hosts", "hosts.json", "--results", "results", "--ssh-key", "key",
                      "--node-binary", "/tmp/other-guppy-node"])

    def test_management_run_collects_results_and_preserves_remote_failures(self):
        for run_failed, download_failed in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(run_failed=run_failed, download_failed=download_failed), tempfile.TemporaryDirectory() as temporary:
                root, fleet = Path(temporary), hosts()
                write_json(root / "hosts.json", fleet)
                output = root / "collected"
                ssh = Mock()
                download_error = OSError("download failed")
                def remote(host, script, **kwargs):
                    self.assertTrue((root / "collected.job.json").is_file())
                    return f"ExitCode={7 if run_failed else 0}\n" if "systemctl show" in script else ""
                def download(host, source, destination):
                    if download_failed:
                        raise download_error
                    self.assertTrue(source.endswith(".tar.gz"))
                    with tarfile.open(destination, "w:gz") as archive:
                        data = b"controller diagnostic"
                        member = tarfile.TarInfo("controller.log")
                        member.size = len(data)
                        archive.addfile(member, io.BytesIO(data))
                ssh.script.side_effect, ssh.download.side_effect = remote, download
                with patch.object(aws, "SSH", return_value=ssh), patch.object(aws, "run") as controller_run:
                    arguments = ["run", "--hosts", str(root / "hosts.json"), "--ssh-key", str(root / "key"),
                                 "--results", str(output), "--protocol", "guppy", "--seed", "seed with spaces"]
                    if run_failed or download_failed:
                        with self.assertRaises(Exception) as raised:
                            aws.main(arguments)
                        if download_failed:
                            self.assertIs(raised.exception, download_error)
                            self.assertIn("collection failed", download_error.__notes__[0])
                        else:
                            self.assertIn("exit=7", str(raised.exception))
                    else:
                        self.assertEqual(aws.main(arguments), 0)
                controller_run.assert_not_called()
                ssh.download.assert_called_once()
                self.assertEqual(ssh.download.call_args.args[0], fleet["controller"])
                if not download_failed:
                    self.assertEqual((output / "controller.log").read_text(), "controller diagnostic")
                    self.assertTrue((root / "collected.tar.gz").is_file())
                else:
                    self.assertFalse(output.exists())
                script = ssh.script.call_args_list[0].args[1]
                self.assertIn("--protocol guppy --seed 'seed with spaces'", script)
                self.assertIn("controller.log", script)
                self.assertNotIn("--ssh-key", script)
                self.assertIn("systemd-run", script)
                self.assertIn("--service-type=exec", script)
                self.assertIn("exit-code.part", script)
                self.assertIn("tar -czf", ssh.script.call_args_list[-1].args[1])
                output.mkdir(exist_ok=True)
                ssh.reset_mock()
                with patch.object(aws, "SSH", return_value=ssh), self.assertRaisesRegex(ValueError, "already exists"):
                    aws.main(arguments)
                ssh.script.assert_not_called()
                ssh.download.assert_not_called()

    def test_detached_submission_keeps_job_on_unknown_ssh_outcome(self):
        for disconnected in (False, True):
            with self.subTest(disconnected=disconnected), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                write_json(root / "hosts.json", hosts())
                ssh = Mock()
                if disconnected:
                    ssh.script.side_effect = OSError("connection lost after submit")
                arguments = ["run", "--hosts", str(root / "hosts.json"), "--ssh-key", str(root / "key"),
                             "--results", str(root / "out"), "--detach"]
                with patch.object(aws, "SSH", return_value=ssh):
                    if disconnected:
                        with self.assertRaisesRegex(OSError, "connection lost"):
                            aws.main(arguments)
                    else:
                        aws.main(arguments)
                    job = read_json(root / "out.job.json")
                    self.assertIn("/runs/", job["remote"])
                    self.assertEqual(job["controller"], hosts()["controller"])
                    with self.assertRaises(FileExistsError):
                        aws.main(arguments)
                ssh.script.assert_called_once()
                ssh.download.assert_not_called()

    def test_job_status_and_collection_retry_do_not_resubmit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "job.json"
            job = {"controller": hosts()["controller"], "unit": "experiment",
                   "remote": "/home/ubuntu/job", "results": str(root / "results")}
            write_json(path, job)
            ssh = Mock()
            for response, expected in (("ActiveState=active\nSubState=running\n", "RUNNING"),
                                       ("ActiveState=failed\nExecMainStatus=9\n", "FAILED"),
                                       ("ActiveState=active\nSubState=exited\nExecMainStatus=0\n", "COMPLETE"),
                                       ("ActiveState=inactive\nExecMainStatus=0\n", "UNKNOWN"),
                                       ("ExitCode=0\n", "COMPLETE")):
                ssh.script.return_value = response
                self.assertEqual(aws.job_status(job, ssh)["status"], expected)
            args = argparse.Namespace(job=path, ssh_key=root / "key", results=None)
            ssh.script.return_value = "ActiveState=active\n"
            with patch.object(aws, "SSH", return_value=ssh), self.assertRaisesRegex(perf.BenchmarkError, "RUNNING"):
                aws.collect(args)
            ssh.download.assert_not_called()
            ssh.script.return_value = "ExitCode=0\n"
            attempt = 0
            def download(host, source, destination):
                nonlocal attempt
                attempt += 1
                with tarfile.open(destination, "w:gz") as archive:
                    member = tarfile.TarInfo("../escape" if attempt == 1 else "controller.log")
                    member.size = 2
                    archive.addfile(member, io.BytesIO(b"ok"))
            ssh.download.side_effect = download
            with patch.object(aws, "SSH", return_value=ssh):
                with self.assertRaises(tarfile.FilterError):
                    aws.collect(args)
                self.assertFalse((root / "results").exists())
                self.assertFalse((root / "escape").exists())
                aws.collect(args)
            self.assertEqual((root / "results/controller.log").read_text(), "ok")
            self.assertFalse(any("systemd-run" in call.args[1] for call in ssh.script.call_args_list))

    def test_experiment_builds_before_creating_and_reuses_existing_build(self):
        for reuse in (False, True):
            with self.subTest(reuse=reuse), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                built = root / "build"
                calls = []
                def compile(args):
                    calls.append("build")
                    args.output.mkdir()
                    (args.output / "guppy-node").write_text("built")
                if reuse:
                    compile(argparse.Namespace(output=built))
                    calls.clear()
                args = ["experiment", "--output", str(root), "--ssh-key", str(root / "key"),
                        "--ami-id", "ami-test", "--subnet-id", "subnet-test", "--security-group-id", "sg-test",
                        "--key-name", "key", "--detach", "--protocol", "guppy", "--repeats", "1"]
                if reuse:
                    args += ["--build-dir", str(built)]
                with patch.object(aws, "build", side_effect=compile), patch.object(
                    aws, "create", side_effect=lambda args: calls.append("create")
                ), patch.object(aws, "deploy", side_effect=lambda args: calls.append("deploy")) as deploy, patch.object(
                    aws, "run_remote", side_effect=lambda args, rest: calls.append("run")
                ) as run:
                    aws.main(args)
                self.assertEqual(calls, (["build"] if not reuse else []) + ["create", "deploy", "run"])
                self.assertEqual(deploy.call_args.args[0].hosts, root / "fleet/hosts.json")
                self.assertEqual(deploy.call_args.args[0].node_binary, built / "guppy-node")
                self.assertEqual(run.call_args.args[1], ["--protocol", "guppy", "--repeats", "1"])
                self.assertTrue(run.call_args.args[0].detach)

    def test_experiment_terminates_only_after_successful_attached_run(self):
        for detach, failure in ((False, None), (True, None), (False, "create"),
                                (False, "deploy"), (False, "run_remote")):
            with self.subTest(detach=detach, failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "guppy-node").write_text("built")
                args = argparse.Namespace(output=root, build_dir=root, nodes=5,
                                          detach=detach, profile="research")
                stages = Mock()
                error = RuntimeError("experiment failed")
                if failure:
                    getattr(stages, failure).side_effect = error
                with patch.object(aws, "create", stages.create), patch.object(
                    aws, "deploy", stages.deploy
                ), patch.object(aws, "run_remote", stages.run_remote), patch.object(
                    aws, "terminate", stages.terminate
                ):
                    if failure:
                        with self.assertRaises(RuntimeError) as raised:
                            aws.experiment(args, [])
                        self.assertIs(raised.exception, error)
                    else:
                        aws.experiment(args, [])
                if failure or detach:
                    stages.terminate.assert_not_called()
                else:
                    self.assertEqual([call[0] for call in stages.mock_calls],
                                     ["create", "deploy", "run_remote", "terminate"])
                    stages.terminate.assert_called_once_with(argparse.Namespace(
                        hosts=root / "fleet/hosts.json", profile="research"))

    def test_experiment_resumes_fleet_without_rebuilding_or_creating(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "build").mkdir()
            (root / "build/guppy-node").write_bytes(b"built")
            write_json(root / "fleet/hosts.json", hosts())
            write_json(root / "fleet/launch-request.json", {
                "ImageId": "ami-test", "KeyName": "key", "NetworkInterfaces": [
                    {"SubnetId": "subnet-test", "Groups": ["sg-test"]}]})
            args, remaining = aws.parse_args([
                "experiment", "--output", str(root), "--ssh-key", str(root / "key"),
                "--ami-id", "ami-test", "--subnet-id", "subnet-test",
                "--security-group-id", "sg-test", "--key-name", "key", "--detach"])
            with patch.object(aws, "build") as build, patch.object(aws, "create") as create, patch.object(
                aws, "refresh"
            ) as refresh, patch.object(aws, "deploy") as deploy, patch.object(aws, "run_remote") as run:
                aws.experiment(args, remaining)
                build.assert_not_called()
                create.assert_not_called()
                refresh.assert_called_once_with(root / "fleet/hosts.json", None)
                self.assertTrue(deploy.call_args.args[0].resume)
                run.assert_called_once()
                with self.assertRaisesRegex(ValueError, "parameters differ"):
                    aws.experiment(args, ["--repeats", "7"])
                run.assert_called_once()

    def test_experiment_existing_job_is_never_resubmitted(self):
        for detach in (False, True):
            with self.subTest(detach=detach), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                write_json(root / "job.json", {"controller": hosts()["controller"]})
                args = argparse.Namespace(output=root, nodes=5, detach=detach, profile=None,
                                          ssh_key=root / "key", build_dir=None)
                with patch.object(aws, "build") as build, patch.object(aws, "create") as create, patch.object(
                    aws, "deploy"
                ) as deploy, patch.object(aws, "run_remote") as run, patch.object(
                    aws, "collect"
                ) as collect, patch.object(aws, "terminate") as terminate, patch.object(
                    aws, "job_status", return_value={"status": "UNKNOWN"}
                ) as status:
                    aws.experiment(args, [])
                    for stage in (build, create, deploy, run):
                        stage.assert_not_called()
                    if detach:
                        status.assert_called_once()
                        collect.assert_not_called()
                        terminate.assert_not_called()
                    else:
                        self.assertTrue(collect.call_args.kwargs["wait"])
                        terminate.assert_called_once()

    def test_resumed_deployment_skips_ready_hosts_and_checks_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, fleet = Path(temporary), hosts()
            write_json(root / "hosts.json", fleet)
            (root / "node").write_bytes(b"node")
            ready = fleet["nodes"][0]
            write_json(root / "deployment-node-1.json", {"status": "READY", "host": ready})
            ssh = Mock()
            ssh.run.return_value = hashlib.sha256(b"node").hexdigest() + "  binary\n"
            args = argparse.Namespace(hosts=root / "hosts.json", ssh_key=root / "key",
                                      node_binary=root / "node", resume=True)
            with patch.object(aws, "SSH", return_value=ssh), patch.object(
                aws, "package_deployment", return_value=(root / "controller", root / "archive")
            ), patch.object(aws, "install_machine") as install, patch.object(aws, "configure_controller") as configure:
                aws.deploy(args)
                self.assertEqual(install.call_count, 5)
                self.assertFalse(any(call.args[0] == ready for call in install.call_args_list))
                self.assertTrue(all(call.kwargs["resume"] for call in install.call_args_list))
                configure.assert_called_once()
                install.reset_mock()
                configure.reset_mock()
                ssh.run.return_value = "wrong  binary\n"
                with self.assertRaisesRegex(perf.BenchmarkError, "deployed binary differs"):
                    aws.deploy(args)
                install.assert_not_called()
                configure.assert_not_called()

    def test_collected_experiment_resumes_cleanup_once_and_preserves_failures(self):
        for code in (0, 7):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                write_json(root / "job.json", {"controller": hosts()["controller"]})
                (root / "results").mkdir()
                (root / "results/exit-code").write_text(str(code))
                args = argparse.Namespace(output=root, nodes=5, detach=False, profile=None,
                                          ssh_key=root / "key", build_dir=None)
                with patch.object(aws, "terminate") as terminate, patch.object(aws, "run_remote") as run:
                    if code:
                        with self.assertRaisesRegex(perf.BenchmarkError, "exit=7"):
                            aws.experiment(args, [])
                        terminate.assert_not_called()
                    else:
                        aws.experiment(args, [])
                        aws.experiment(args, [])
                        terminate.assert_called_once()
                    run.assert_not_called()
                self.assertEqual((root / "results/exit-code").read_text(), str(code))

    @unittest.skipUnless(os.name == "posix", "requires Linux bash and ssh-keygen")
    def test_controller_setup_reuses_identity_and_deduplicates_authorization(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, fleet = Path(temporary), hosts()
            deployment = root / "deployment"
            deployment.mkdir()
            fleet["remote_root"] = str(deployment)
            class LocalSSH:
                def script(self, host, script, **unused):
                    home = root / host["instance_id"]
                    home.mkdir(exist_ok=True)
                    prefix = (
                        f"export HOME={aws.shlex.quote(str(home))}\n"
                        "python3() { mkdir -p .venv/bin; printf '#!/bin/sh\\nexit 0\\n' > .venv/bin/pip; chmod +x .venv/bin/pip; }\n"
                    )
                    return aws.command(["bash", "-se"], stdin=(prefix + script).encode())
                def run(self, host, arguments):
                    return aws.command(arguments)
            ssh = LocalSSH()
            aws.configure_controller(fleet, ssh)
            private = (deployment / "controller-key").read_bytes()
            public = (deployment / "controller-key.pub").read_text()
            aws.configure_controller(fleet, ssh)
            self.assertEqual((deployment / "controller-key").read_bytes(), private)
            for host in fleet["nodes"]:
                self.assertEqual((root / host["instance_id"] / ".ssh/authorized_keys").read_text(), public)
            (deployment / "controller-key.pub").unlink()
            with self.assertRaises(perf.BenchmarkError):
                aws.configure_controller(fleet, ssh)
            self.assertEqual((deployment / "controller-key").read_bytes(), private)

    @unittest.skipUnless(os.name == "posix", "requires Linux bash")
    def test_interrupted_install_resumes_only_its_marked_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "deployment with spaces"
            class LocalSSH:
                def wait_ready(self, host):
                    pass
                def script(self, host, script, **unused):
                    return aws.command(["bash", "-se"], stdin=(
                        "sudo() { return 0; }\nchronyc() { return 0; }\n" + script
                    ).encode())
                def upload(self, host, archive, destination):
                    raise perf.BenchmarkError("upload interrupted")
            ssh = LocalSSH()
            for _ in range(2):
                with self.assertRaisesRegex(perf.BenchmarkError, "upload interrupted"):
                    aws.install_machine(hosts()["controller"], ssh, str(root), Path("archive"), resume=True)
                self.assertTrue((root / ".deployment-started").is_file())
            (root / "preserved").write_text("existing data")
            (root / ".deployment-started").unlink()
            with self.assertRaises(perf.BenchmarkError):
                aws.install_machine(hosts()["controller"], ssh, str(root), Path("archive"), resume=True)
            self.assertEqual((root / "preserved").read_text(), "existing data")

    @unittest.skipUnless(os.name == "posix", "requires Linux bash/tar")
    def test_detached_job_shell_and_packed_collection_on_linux(self):
        # Run actual submission, background Bash, exit-code publication, tar, and extraction; mock only systemd/SSH.
        class LocalSSH:
            def script(self, host, script, **kwargs):
                prefix = """sudo() {
  [ "$1" = systemd-run ] || return 1
  while [ "$1" != bash ]; do shift; done
  "$@" >/dev/null 2>&1 </dev/null &
}
systemctl() { printf 'ActiveState=active\\nSubState=running\\n'; }
"""
                return aws.command(["bash", "-se"], stdin=(prefix + script).encode())
            def download(self, host, source, destination):
                shutil.copyfile(source, destination)
        for code in (0, 7):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                controller = root / "controller with spaces"
                (controller / ".venv/bin").mkdir(parents=True)
                (controller / ".venv/bin/python").symlink_to(sys.executable)
                (controller / "scripts").mkdir()
                (controller / "scripts/aws_experiment.py").write_text(
                    "import sys, time\nfrom pathlib import Path\ntime.sleep(0.1)\n"
                    "out = Path(sys.argv[sys.argv.index('--results') + 1])\nout.mkdir()\n"
                    "(out / 'summary.csv').write_text('sample')\nprint('finished')\n"
                    f"raise SystemExit({code})\n"
                )
                fleet = hosts()
                fleet["remote_root"] = str(controller)
                write_json(root / "hosts.json", fleet)
                args = ["run", "--hosts", str(root / "hosts.json"), "--ssh-key", str(root / "key"),
                        "--results", str(root / "out"), "--detach", "--seed", "seed\nGUPPY_RUN\nend"]
                with patch.object(aws, "SSH", return_value=LocalSSH()):
                    aws.main(args)
                    job = read_json(root / "out.job.json")
                    deadline = time.monotonic() + 5
                    while aws.job_status(job, LocalSSH())["status"] == "RUNNING" and time.monotonic() < deadline:
                        time.sleep(0.01)
                    collection = ["collect", "--job", str(root / "out.job.json"), "--ssh-key", str(root / "key")]
                    if code:
                        with self.assertRaisesRegex(perf.BenchmarkError, "exit=7"):
                            aws.main(collection)
                    else:
                        aws.main(collection)
                self.assertEqual((root / "out/results/summary.csv").read_text(), "sample")
                self.assertEqual((root / "out/exit-code").read_text().strip(), str(code))
                self.assertIn("finished", (root / "out/controller.log").read_text())
                self.assertTrue((root / "out.tar.gz").is_file())

    @unittest.skipUnless(os.name == "posix", "requires Linux bash")
    def test_batched_launch_stops_at_failed_node_or_missing_pid(self):
        for launch_code, pid in ((1, 42), (0, 0), (0, 42)):
            with self.subTest(launch_code=launch_code, pid=pid), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                calls = root / "calls"
                prefix = (
                    'sudo() {\n'
                    f"  printf '%s\\n' \"$3\" >> {aws.shlex.quote(str(calls))}\n"
                    f'  case "$3" in *-resources) return 0;; *) return {launch_code};; esac\n'
                    '}\n'
                    f"systemctl() {{ printf '{pid}\\n'; }}\n"
                )
                ssh = Mock()
                ssh.script.side_effect = lambda host, script: aws.command(
                    ["bash", "-se"], stdin=(prefix + script).encode()
                )
                cluster = aws.RemoteCluster(Mock(root=root), hosts(), ssh)
                if launch_code or not pid:
                    with self.assertRaises(perf.BenchmarkError):
                        cluster._launch_node((hosts()["nodes"][0], "validator"))
                    self.assertEqual(calls.read_text().splitlines(), ["validator"])
                else:
                    cluster._launch_node((hosts()["nodes"][0], "validator"))
                    self.assertEqual(calls.read_text().splitlines(), ["validator", "validator-resources"])
                ssh.script.assert_called_once()

    def test_remote_ports_use_actual_listeners_and_local_ports_keep_offsets(self):
        for public, p2p in ((1, 2), (65535, 65534)):
            with self.subTest(public=public, p2p=p2p):
                arguments = ["--protocol", "guppy", "--base-public-port", str(public), "--base-p2p-port", str(p2p)]
                benchmark, protocols, _ = aws.parse_remote_benchmark(arguments, 5)
                self.assertEqual(protocols, ["guppy"])
                with self.assertRaises(perf.BenchmarkError):
                    perf.validate_args(benchmark)
        for public, p2p in ((0, 29000), (28000, 28000), (65536, 29000)):
            with self.subTest(public=public, p2p=p2p), self.assertRaises(perf.BenchmarkError):
                aws.parse_remote_benchmark(["--base-public-port", str(public), "--base-p2p-port", str(p2p)], 5)

    def test_packaging_only_needs_node_binary_and_runtime_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "node").write_bytes(b"node")
            write_json(root / "hosts.json", hosts())
            args = argparse.Namespace(hosts=root / "hosts.json", node_binary=root / "node")
            with patch.object(aws, "command", side_effect=FileNotFoundError("no local toolchain")), patch.object(
                perf, "git_metadata", side_effect=FileNotFoundError("no local git")
            ):
                controller, validator = aws.package_deployment(args)
            with tarfile.open(controller) as bundle:
                files = set(bundle.getnames())
            self.assertTrue({"bin/guppy-node", "hosts.json"} <= files)
            self.assertNotIn("bin/guppy-client", files)
            self.assertNotIn("build.json", files)
            self.assertNotIn("Cargo.lock", files)
            self.assertTrue(controller.is_file() and validator.is_file())

    def test_all_ssh_entrypoints_share_bounded_connection_attempts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "archive.tar.gz"
            archive.write_bytes(b"archive")
            for private in (False, True):
                ssh = aws.SSH(root / "key", private=private)
                host = hosts()["controller"]
                operations = {
                    "run": lambda: ssh.run(host, ["true"]),
                    "script": lambda: ssh.script(host, "exit 0\n"),
                    "upload": lambda: ssh.upload(host, archive, "/remote"),
                    "download": lambda: ssh.download(host, "/remote/archive", root / "download"),
                    "probe": lambda: ssh.wait_ready(host),
                }
                for name, operation in operations.items():
                    with self.subTest(private=private, operation=name), patch.object(
                        aws, "command", return_value=""
                    ) as execute:
                        operation()
                        execute.assert_called_once()
                        argv = execute.call_args.args[0]
                        self.assertEqual(argv.count("ConnectionAttempts=3"), 1)
                        self.assertEqual(argv[argv.index("ConnectionAttempts=3") - 1], "-o")
                        address = host["private_ip" if private else "public_ip"]
                        self.assertTrue(any(value.startswith(f"ubuntu@{address}") for value in argv))

    def test_ssh_operation_errors_and_unknown_outcomes_are_not_replayed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "archive.tar.gz"
            archive.write_bytes(b"archive")
            ssh = aws.SSH(root / "key")
            host = hosts()["controller"]
            operations = {
                "script": lambda: ssh.script(host, "touch /remote/marker\n"),
                "upload": lambda: ssh.upload(host, archive, "/remote"),
                "download": lambda: ssh.download(host, "/remote/archive", root / "download"),
                "probe": lambda: ssh.wait_ready(host),
            }
            failures = (
                subprocess.CompletedProcess([], 7, b"", b"remote command failed"),
                subprocess.CompletedProcess([], 255, b"", b"Connection reset by peer"),
                subprocess.CompletedProcess([], 255, b"", b"Host key verification failed"),
                subprocess.TimeoutExpired(["ssh"], 120),
            )
            for name, operation in operations.items():
                for failure in failures:
                    with self.subTest(operation=name, failure=failure), patch.object(
                        aws.subprocess, "run", side_effect=failure if isinstance(failure, Exception) else None,
                        return_value=failure,
                    ) as execute:
                        with self.assertRaises(perf.BenchmarkError) as raised:
                            operation()
                        self.assertFalse(raised.exception.retryable)
                        execute.assert_called_once()

    @unittest.skipUnless(os.name == "posix" and shutil.which("ssh"), "requires local OpenSSH")
    def test_openssh_retries_refused_loopback_connection_exactly_twice(self):
        with tempfile.TemporaryDirectory() as temporary, socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            ssh = aws.SSH(Path(temporary) / "unused-key")
            ssh.options += ["-v", "-F", "none", "-o", f"Port={reserved.getsockname()[1]}"]
            with self.assertRaises(perf.BenchmarkError) as raised:
                ssh.run({"public_ip": "127.0.0.1"}, ["true"], timeout=8)
            self.assertEqual(str(raised.exception).count("Trying again"), 2)
            self.assertNotIn("Connection established", str(raised.exception))

    def test_failed_ssh_probe_prevents_installation(self):
        ssh = Mock()
        ssh.wait_ready.side_effect = perf.BenchmarkError("SSH unavailable")
        with self.assertRaisesRegex(perf.BenchmarkError, "SSH unavailable"):
            aws.install_machine(hosts()["controller"], ssh, "/remote", Path("archive"))
        ssh.script.assert_not_called()
        ssh.upload.assert_not_called()
        ssh.run.assert_not_called()

    def test_deployment_keeps_role_specific_packages_and_stops_after_install_failure(self):
        for failed_node in (None, 2):
            with self.subTest(failed_node=failed_node), tempfile.TemporaryDirectory() as temporary:
                root, fleet = Path(temporary), hosts()
                write_json(root / "hosts.json", fleet)
                elf = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00"
                (root / "node").write_bytes(elf + b"node")
                (root / "login-key").write_text("operator private key")
                ssh, uploads = Mock(), {}
                def install_script(host, script, **unused):
                    if "python3 -m venv" in script:
                        self.assertEqual(len(uploads), 6)
                    if "cloud-init" in script and host.get("node_id") == failed_node and failed_node is not None:
                        raise perf.BenchmarkError("install failed")
                    return "preflight evidence"
                def remote(host, arguments):
                    return "ssh-ed25519 AAAA controller\n"
                def upload(host, archive, destination):
                    with tarfile.open(archive) as bundle:
                        uploads[host["instance_id"]] = set(bundle.getnames())
                ssh.script.side_effect, ssh.run.side_effect, ssh.upload.side_effect = install_script, remote, upload
                args = argparse.Namespace(hosts=root / "hosts.json", ssh_key=root / "login-key",
                                          node_binary=root / "node")
                with patch.object(aws, "SSH", return_value=ssh):
                    if failed_node is None:
                        aws.deploy(args)
                    else:
                        with self.assertRaisesRegex(perf.BenchmarkError, "install failed"):
                            aws.deploy(args)
                for node in fleet["nodes"]:
                    if node["node_id"] != failed_node:
                        self.assertEqual(uploads[node["instance_id"]], {"bin/guppy-node"})
                        self.assertEqual(read_json(root / f"deployment-node-{node['node_id']}.json")["status"], "READY")
                controller_files = uploads[fleet["controller"]["instance_id"]]
                self.assertIn("bin/guppy-node", controller_files)
                self.assertNotIn("bin/guppy-client", controller_files)
                self.assertNotIn("login-key", controller_files)
                if failed_node is not None:
                    self.assertEqual(read_json(root / f"deployment-node-{failed_node}.json")["status"], "FAILED")
                    self.assertFalse(any("python3 -m venv" in call.args[1] for call in ssh.script.call_args_list))

    def test_linux_build_only_builds_and_copies_node(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "aws-performance").mkdir()
            (root / "aws-performance/guppy-node").write_bytes(b"node")
            with patch.object(aws.platform, "system", return_value="Linux"), patch.object(
                aws.platform, "machine", return_value="x86_64"
            ), patch.object(perf, "RELEASE", root / "release"), patch.object(aws.subprocess, "run") as compiler:
                aws.build(argparse.Namespace(output=root / "build", mode="performance"))
            compiler.assert_called_once()
            self.assertEqual(compiler.call_args.args[0], [
                "cargo", "build", "-p", "guppy-node", "--profile", "aws-performance", "--features", "performance", "--locked", "--offline",
            ])
            self.assertEqual((root / "build/guppy-node").read_bytes(), b"node")
            self.assertEqual({path.name for path in (root / "build").iterdir()}, {"guppy-node", "build-1.txt"})

    def test_resumed_build_preserves_previous_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "build").mkdir()
            (root / "build/build-1.txt").write_text("previous failure")
            (root / "aws-performance").mkdir()
            (root / "aws-performance/guppy-node").write_bytes(b"node")
            with patch.object(aws.platform, "system", return_value="Linux"), patch.object(
                aws.platform, "machine", return_value="x86_64"
            ), patch.object(perf, "RELEASE", root / "release"), patch.object(aws.subprocess, "run"):
                aws.build(argparse.Namespace(output=root / "build", mode="performance", resume=True))
            self.assertEqual((root / "build/build-1.txt").read_text(), "previous failure")
            self.assertTrue((root / "build/build-2.txt").exists())
            self.assertEqual((root / "build/guppy-node").read_bytes(), b"node")
            self.assertFalse((root / "build/guppy-node.part").exists())

    def test_debug_experiment_recompiles_and_launches_debug_nodes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "aws-performance").mkdir()
            (root / "aws-performance/guppy-node").write_bytes(b"node")
            args, remaining = aws.parse_args(["build", "--output", str(root / "build"), "--mode", "debug"])
            self.assertEqual(remaining, [])
            with patch.object(aws.platform, "system", return_value="Linux"), patch.object(
                aws.platform, "machine", return_value="x86_64"
            ), patch.object(perf, "RELEASE", root / "release"), patch.object(aws.subprocess, "run") as compiler:
                aws.build(args)
            self.assertIn("benchmark", compiler.call_args.args[0])
            benchmark, _, _ = aws.parse_remote_benchmark(["--mode", "debug"], 5)
            ssh = Mock()
            layout = perf.Layout(root, ["http://node"], 8, [])
            cluster = aws.RemoteCluster(layout, hosts(), ssh, mode=benchmark.mode)
            cluster._launch_node((hosts()["nodes"][0], "test-unit"))
            launch = ssh.script.call_args.args[1]
            self.assertIn("--debug", launch)
            self.assertNotIn("--performance", launch)

    def test_failed_linux_build_preserves_compiler_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "build"
            def compiler(arguments, **kwargs):
                kwargs["stdout"].write("compiler diagnostic\n")
                raise aws.subprocess.CalledProcessError(101, arguments)
            with patch.object(aws.platform, "system", return_value="Linux"), patch.object(
                aws.platform, "machine", return_value="x86_64"
            ), patch.object(aws.subprocess, "run", side_effect=compiler):
                with self.assertRaisesRegex(perf.BenchmarkError, "build-1.txt"):
                    aws.build(argparse.Namespace(output=output, mode="performance"))
            self.assertEqual((output / "build-1.txt").read_text(), "compiler diagnostic\n")

    def test_deployment_diagnostic_failure_preserves_install_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_json(root / "hosts.json", hosts())
            args = argparse.Namespace(hosts=root / "hosts.json", ssh_key=root / "key")
            failure = RuntimeError("install failed")
            with patch.object(aws, "package_deployment", return_value=(root / "controller", root / "node")), patch.object(
                aws, "install_machine", side_effect=failure
            ), patch.object(aws, "configure_controller") as configure, patch.object(
                artifact_io, "write_json", side_effect=OSError(errno.ENOSPC, "disk full")
            ), self.assertRaisesRegex(perf.BenchmarkError, "install failed") as raised:
                aws.deploy(args)
            configure.assert_not_called()
            self.assertIn("disk full", str(raised.exception))
            self.assertTrue(any("deployment-" in note for note in failure.__notes__))

    def test_packaging_failure_keeps_controller_exit_code_and_job_reference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            job = {"controller": hosts()["controller"], "unit": "experiment",
                   "remote": "/home/ubuntu/job", "results": str(root / "results")}
            write_json(root / "job.json", job)
            ssh = Mock()
            failure = OSError("remote tar failed")
            ssh.script.side_effect = ["ExitCode=7\n", failure]
            with patch.object(aws, "SSH", return_value=ssh), self.assertRaises(OSError) as raised:
                aws.collect(argparse.Namespace(job=root / "job.json", ssh_key=root / "key", results=None))
            self.assertIs(raised.exception, failure)
            self.assertIn("'exit_code': 7", failure.__notes__[0])
            self.assertIn(str(root / "job.json"), failure.__notes__[0])
            ssh.download.assert_not_called()
            self.assertFalse((root / "results").exists())

    @unittest.skipUnless(sys.platform == "linux", "requires Linux Unix sockets")
    def test_private_control_socket_leaves_room_for_openssh_temporary_suffix(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / ("guppy-guppy-" + "a" * 16)
            root.mkdir()
            ssh = aws.SSH(root / "controller-key", private=True)
            option = next(value for value in ssh.options if value.startswith("ControlPath="))
            path = option.removeprefix("ControlPath=").replace("%h", "10.255.255.255").replace("%C", "c" * 40)
            # OpenSSH appends a dot and a 16-character suffix when creating the listening socket, then publishes the final name.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path + "." + "b" * 16)

    def test_remote_config_has_five_validators_and_preserves_supplied_timing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "case"
            reports = {i: report() for i in range(1, 6)}
            addresses = [node["private_ip"] for node in hosts()["nodes"]]
            def node_command(arguments, *unused):
                if "--genesis-output" in arguments:
                    Path(arguments[-1]).write_bytes(b"canonical-genesis")
                return ""
            with patch.object(perf, "run_checked", side_effect=node_command) as commands, patch.object(perf.setup, "provision_threshold_keys"):
                layout = perf.prepare_case(root, "guppy", 1, 1, 100, 250, 8, 100, "seed", 28000, 29000,
                                           Path("node"), committee_size=5, node_addresses=addresses,
                                           worker_budget=(3, 2), timing_reports=reports)
            self.assertEqual(layout.endpoints, [f"http://{ip}:28000" for ip in addresses])
            for node in range(1, 6):
                config = tomllib.loads((root / f"node-{node}/node.toml").read_text())
                self.assertEqual(config["public_listen"], f"{addresses[node - 1]}:28000")
                self.assertEqual(config["resources"]["execution_workers"], 3)
                self.assertEqual(config["resources"]["runtime_workers"], 2)
                self.assertEqual(config["absolute_timing"]["report"], "timing.json")
                self.assertEqual(len(config["peers"]), 4)
                self.assertTrue(all(peer["tls_server_name"] == "localhost" for peer in config["peers"]))
                self.assertEqual(read_json(root / f"node-{node}/timing.json"), reports[node])
            self.assertFalse((root / "timing.json").exists())
            self.assertFalse(any("--check-config" in call.args[0] for call in commands.call_args_list))

    def test_local_configuration_errors_still_fail_before_startup(self):
        with tempfile.TemporaryDirectory() as temporary:
            def node_command(arguments, *unused):
                if "--genesis-output" in arguments:
                    Path(arguments[-1]).write_bytes(b"canonical-genesis")
                if "--check-config" in arguments:
                    raise perf.BenchmarkError("invalid local configuration")
                return ""
            with patch.object(perf, "run_checked", side_effect=node_command), patch.object(perf.setup, "provision_threshold_keys"):
                with self.assertRaisesRegex(perf.BenchmarkError, "invalid local configuration"):
                    perf.prepare_case(Path(temporary) / "case", "guppy", 1, 1, 100, 250, 8, 100,
                                      "seed", 28000, 29000, Path("node"), committee_size=5)

    def test_remote_configuration_errors_prevent_service_startup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "trusted-genesis.borsh").write_bytes(b"genesis")
            (root / "node").write_bytes(b"binary")
            ssh = Mock()
            def remote(host, script, **kwargs):
                if "--check-config" in script:
                    raise perf.BenchmarkError("invalid remote configuration")
                return ""
            ssh.script.side_effect = remote
            cluster = aws.RemoteCluster(perf.Layout(root, [], 800, []), hosts(), ssh)
            with patch.object(cluster, "_launch_node") as launch, patch.object(aws.subprocess, "Popen") as sampler:
                with self.assertRaisesRegex(perf.BenchmarkError, "invalid remote configuration"):
                    cluster.start(1)
            launch.assert_not_called()
            sampler.assert_not_called()

    def test_create_saves_six_ids_before_wait_and_keeps_request_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = argparse.Namespace(output=Path(temporary), nodes=5, profile=None,
                                      subnet_id="subnet-test", ami_id="ami-test", key_name="key", security_group_id="sg-test")
            calls = []
            def cloud(region, profile, *arguments, **kwargs):
                calls.append(arguments)
                if arguments[1] == "describe-subnets":
                    return {"Subnets": [{"AvailabilityZone": "us-west-2a", "AvailabilityZoneId": "usw2-az1", "VpcId": "vpc-test"}]}
                if arguments[1] == "describe-images":
                    return {"Images": [{"Architecture": "x86_64", "State": "available", "RootDeviceName": "/dev/sda1"}]}
                if arguments[1] == "run-instances":
                    request = read_json(args.output / "launch-request.json")
                    self.assertEqual(request["MinCount"], 6)
                    self.assertEqual(request["MaxCount"], 6)
                    self.assertEqual(request["Placement"], {"GroupName": "guppy-cluster"})
                    self.assertNotIn("SubnetId", request)
                    self.assertEqual(request["NetworkInterfaces"][0]["SubnetId"], "subnet-test")
                    return {"Instances": [{"InstanceId": f"i-{i:017x}"} for i in range(1, 7)]}
                if arguments[1] == "wait":
                    self.assertEqual(len(read_json(args.output / "hosts.json")["nodes"]), 5)
                    self.assertEqual(read_json(args.output / "hosts.json")["placement_group"], "guppy-cluster")
                    raise perf.BenchmarkError("wait failed")
                raise AssertionError(arguments)
            with patch.object(aws, "aws", side_effect=cloud):
                with self.assertRaisesRegex(perf.BenchmarkError, "wait failed"):
                    aws.create(args)
            self.assertTrue((args.output / "launch-response.json").is_file())
            saved = (args.output / "launch-request.json").read_bytes()
            # Unknown RunInstances outcome can be retried with the exact token.
            (args.output / "hosts.json").unlink()
            with patch.object(aws, "aws", side_effect=cloud):
                with self.assertRaises(perf.BenchmarkError):
                    aws.create(args)
            self.assertEqual((args.output / "launch-request.json").read_bytes(), saved)
            # Requests saved without the group must never be rewritten or relaunched.
            (args.output / "hosts.json").unlink()
            previous = read_json(args.output / "launch-request.json")
            previous.pop("Placement")
            write_json(args.output / "launch-request.json", previous)
            saved = (args.output / "launch-request.json").read_bytes()
            with patch.object(aws, "aws", side_effect=cloud) as cloud_calls:
                with self.assertRaisesRegex(ValueError, "saved launch request differs"):
                    aws.create(args)
                self.assertFalse(any(call.args[3] == "run-instances" for call in cloud_calls.call_args_list))
            self.assertEqual((args.output / "launch-request.json").read_bytes(), saved)

    def test_terminate_checks_tags_before_any_mutation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "hosts.json"
            fleet = hosts()
            write_json(path, fleet)
            items = [{"InstanceId": host["instance_id"], "Tags": [{"Key": "Experiment", "Value": "test"}]}
                     for host in [fleet["controller"], *fleet["nodes"]]]
            cloud = Mock(return_value={"Reservations": [{"Instances": items}]})
            args = argparse.Namespace(hosts=path, profile=None)
            items[-1]["Tags"][0]["Value"] = "another-experiment"
            with patch.object(aws, "aws", cloud):
                with self.assertRaisesRegex(ValueError, "tag mismatch"):
                    aws.terminate(args)
            self.assertEqual(cloud.call_count, 1)
            items[-1]["Tags"][0]["Value"] = "test"
            cloud.reset_mock()
            with patch.object(aws, "aws", cloud):
                aws.terminate(args)
            termination = cloud.call_args_list[-1].args
            self.assertEqual(set(termination[5:]), {host["instance_id"] for host in [fleet["controller"], *fleet["nodes"]]})

    def test_controller_cannot_be_a_validator_and_custom_paths_are_allowed(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "hosts.json"
            fleet = hosts()
            write_json(path, fleet)
            self.assertEqual(len(aws.load_hosts(path)["nodes"]), 5)
            fleet["nodes"][0]["private_ip"] = fleet["controller"]["private_ip"]
            write_json(path, fleet)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                aws.load_hosts(path)
            fleet = hosts()
            fleet["remote_root"] = "/home/ubuntu/custom-experiment"
            write_json(path, fleet)
            self.assertEqual(aws.load_hosts(path)["remote_root"], fleet["remote_root"])

    def test_reports_are_generated_from_each_protocol_without_mutating_presets(self):
        for protocol in perf.PROTOCOLS:
            with self.subTest(protocol=protocol), patch.object(perf.setup.time, "time", return_value=1700000000):
                reports = aws.timing_reports(protocol, 5)
            preset = perf.PROTOCOLS[protocol].preset["absolute_timing"]
            self.assertEqual(set(reports), set(range(1, 6)))
            self.assertTrue(all(item == {**preset, "observed_unix_ms": 1700000000000} for item in reports.values()))
            self.assertNotIn("observed_unix_ms", preset)
            reports[1]["max_clock_error_ms"] = 999
            self.assertEqual(reports[2]["max_clock_error_ms"], preset["max_clock_error_ms"])

    def test_ssh_script_stdin_and_arguments_are_not_shell_interpolated_locally(self):
        result = aws.command([sys.executable, "-c", "import sys; print(sys.stdin.read())"], stdin=b"hello")
        self.assertEqual(result.strip(), "hello")
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / "key with spaces"
            key.write_text("test")
            ssh = aws.SSH(key, private=True)
            with patch.object(aws, "command", return_value="") as execute:
                ssh.run(hosts()["nodes"][0], ["printf", "%s", "$(touch should-not-exist)"])
            argv = execute.call_args.args[0]
            self.assertIn("ubuntu@10.0.0.2", argv)
            self.assertIn("'$(touch should-not-exist)'", argv[-1])
            if aws.platform.system() == "Linux":
                self.assertIn("ControlMaster=auto", argv)
                self.assertIn("ControlPersist=60", argv)
                self.assertEqual((key.parent / "ssh-control").stat().st_mode & 0o777, 0o700)

    def test_partial_parallel_startup_waits_for_all_and_failure_cleans_up(self):
        calls = []
        def start(value):
            calls.append(value)
            if value == 2:
                raise ValueError("partial failure")
        with self.assertRaisesRegex(perf.BenchmarkError, "partial failure"):
            aws.parallel(start, [1, 2, 3])
        self.assertEqual(sorted(calls), [1, 2, 3])
        with tempfile.TemporaryDirectory() as temporary:
            cluster = aws.RemoteCluster(Mock(root=Path(temporary)), hosts(), Mock())
            with patch.object(cluster, "stop", return_value=["cleanup failure"]) as stop:
                with self.assertRaisesRegex(RuntimeError, "original failure"):
                    with cluster:
                        raise RuntimeError("original failure")
            stop.assert_called_once()
            self.assertTrue((Path(temporary) / "cleanup-errors.json").is_file())

    def test_resource_service_must_be_active_too(self):
        with tempfile.TemporaryDirectory() as temporary:
            ssh = Mock()
            ssh.run.return_value = "active\nfailed\n"
            cluster = aws.RemoteCluster(Mock(root=Path(temporary)), hosts(), ssh)
            cluster.units = [(hosts()["nodes"][0], "unit")]
            with self.assertRaisesRegex(perf.BenchmarkError, "resource state"):
                cluster.ensure_alive()

    def test_stop_exports_samples_and_state_before_transient_units_disappear(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stopped = []
            def remote(host, arguments, **kwargs):
                if arguments[0] == "python3":
                    return stop_reply(arguments, lambda argv: remote(host, argv))
                if arguments[:2] == ["systemctl", "show"]:
                    self.assertEqual(stopped, [])
                    return "ActiveState=active\nExecMainStatus=0\n"
                if arguments[:3] == ["sudo", "systemctl", "stop"]:
                    self.assertTrue((root / "raw-node-1.json").is_file())
                    stopped.append(arguments[3])
                if arguments[0] == "cat":
                    return "unix_ns,process_cpu_seconds\n1,0\n"
                return ""
            ssh = Mock()
            ssh.run.side_effect = remote
            cluster = aws.RemoteCluster(perf.Layout(root, ["http://node"], 800, []), hosts(), ssh)
            cluster.units = [(hosts()["nodes"][0], "unit")]
            with patch.object(perf, "json_get", return_value={"retention_floor_sequence": "1", "current_sequence": "1"}), patch.object(
                perf, "fetch_samples", return_value=[{"sequence": "1"}]
            ):
                self.assertEqual(cluster.stop(), [])
            self.assertEqual(stopped, ["unit-resources", "unit"])
            self.assertTrue((root / "resources.csv").is_file())

    def test_parallel_exports_all_finish_before_any_stop_even_on_failure(self):
        for failed_node in (None, 3):
            with self.subTest(failed_node=failed_node), tempfile.TemporaryDirectory() as temporary:
                root, fleet = Path(temporary), hosts()
                endpoints = [f"http://node-{i}" for i in range(1, 6)]
                cluster = aws.RemoteCluster(perf.Layout(root, endpoints, 800, []), fleet, Mock())
                cluster.units = [(node, f"unit-{node['node_id']}") for node in fleet["nodes"]]
                barrier = threading.Barrier(5, timeout=5)

                def fetch(endpoint, first, last, timeout):
                    barrier.wait()
                    self.assertEqual((first, last), (2, 4))
                    if endpoint == f"http://node-{failed_node}":
                        raise perf.BenchmarkError("export failed")
                    return [{"sequence": "3"}, {"sequence": "4"}]

                def stopped(*unused):
                    for node in range(1, 6):
                        suffix = "-error" if node == failed_node else ""
                        self.assertTrue((root / f"raw-node-{node}{suffix}.json").is_file())

                with patch.object(perf, "json_get", return_value={
                    "retention_floor_sequence": "3", "current_sequence": "4",
                }), patch.object(perf, "fetch_samples", side_effect=fetch), patch.object(
                    cluster, "_stop_controller_sampler", side_effect=stopped
                ), patch.object(cluster, "_stop_node", side_effect=stopped) as stop:
                    errors = cluster.stop()
                self.assertEqual(stop.call_count, 5)
                self.assertEqual(errors, [] if failed_node is None else ["raw-node-3: export failed"])

    def test_disk_full_does_not_skip_owned_services_or_mask_original_failure(self):
        for original in (None, RuntimeError("experiment failed")):
            with self.subTest(original=original), tempfile.TemporaryDirectory() as temporary:
                fleet, stopped = hosts(), []
                def remote(host, arguments, **kwargs):
                    if arguments[0] == "python3":
                        return stop_reply(arguments, lambda argv: remote(host, argv))
                    if arguments[:3] == ["sudo", "systemctl", "stop"]:
                        stopped.append(arguments[3])
                        if arguments[3] == "unit-2-resources":
                            raise perf.BenchmarkError("one stop failed")
                    return "ActiveState=active\n" if arguments[0] == "systemctl" else ""
                ssh = Mock(run=Mock(side_effect=remote))
                cluster = aws.RemoteCluster(perf.Layout(Path(temporary), ["http://node"] * 5, 800, []), fleet, ssh)
                cluster.units = [(node, f"unit-{node['node_id']}") for node in fleet["nodes"]]
                cluster.controller_monitor, cluster.controller_log = Mock(), Mock()
                disk_full = OSError(errno.ENOSPC, "No space left on device")
                cluster.controller_log.close.side_effect = disk_full
                if original is not None:
                    cluster.controller_monitor.terminate.side_effect = OSError("sampler stop failed")
                expected = type(original) if original is not None else perf.BenchmarkError
                with patch.object(perf, "json_get", return_value={"retention_floor_sequence": "1", "current_sequence": "1"}), patch.object(
                    perf, "fetch_samples", return_value=[]
                ), patch.object(aws, "write_json", side_effect=disk_full), patch.object(
                    Path, "write_text", side_effect=disk_full
                ), patch.object(aws, "write_csv", side_effect=disk_full):
                    with self.assertRaises(expected) as raised:
                        with cluster:
                            if original is not None:
                                raise original
                self.assertEqual(set(stopped), {name for i in range(1, 6) for name in (f"unit-{i}-resources", f"unit-{i}")})
                for i in range(1, 6):
                    self.assertLess(stopped.index(f"unit-{i}-resources"), stopped.index(f"unit-{i}"))
                cluster.controller_monitor.terminate.assert_called_once()
                cluster.controller_log.close.assert_called_once()
                if original is not None:
                    self.assertIs(raised.exception, original)
                    detail = "; ".join(original.__notes__)
                else:
                    detail = str(raised.exception)
                self.assertIn("cleanup-errors.json", detail)
                self.assertIn("resource aggregation", detail)
                self.assertIn("one stop failed", detail)

    def test_lost_batch_reply_still_attempts_both_owned_service_stops(self):
        with tempfile.TemporaryDirectory() as temporary:
            ssh = Mock()
            ssh.run.side_effect = [OSError("batch connection lost"), OSError("sampler stop failed"), ""]
            cluster = aws.RemoteCluster(Mock(root=Path(temporary)), hosts(), ssh)
            errors = []
            cluster._stop_node(hosts()["nodes"][0], "validator", errors)
            self.assertEqual([call.args[1] for call in ssh.run.call_args_list[1:]], [
                ["sudo", "systemctl", "stop", "validator-resources"],
                ["sudo", "systemctl", "stop", "validator"],
            ])
            self.assertEqual(len(errors), 2)

    def test_cpu_sampler_uses_monotonic_elapsed_time_during_wall_clock_corrections(self):
        for wall_times in ([2_000_000_000, 1_000_000_000], [1_000_000_000, 101_000_000_000]):
            with self.subTest(wall_times=wall_times):
                iteration = 0
                class FakePath:
                    def __init__(self, name):
                        self.name = name
                    def exists(self):
                        nonlocal iteration
                        iteration += 1
                        return iteration <= 2
                    def read_text(self):
                        if self.name == "/proc/stat":
                            return f"cpu {100 * iteration} 0 0 100 0 0 0 0\n"
                        if self.name == "/proc/net/dev":
                            return "header\nheader\n eth0: " + " ".join(["100"] * 16) + "\n"
                        fields = ["0"] * 24
                        fields[11], fields[21] = str(100 * iteration), "100"
                        return "1 (process with spaces) " + " ".join(fields)
                output = io.StringIO()
                with patch("pathlib.Path", FakePath), patch.object(sys, "argv", ["sampler", "1"]), patch.object(
                    sys, "stdout", output
                ), patch.object(os, "sysconf", side_effect=lambda name: 100 if name == "SC_CLK_TCK" else 4096, create=True), patch.object(
                    aws.time, "time_ns", side_effect=wall_times
                ), patch.object(aws.time, "monotonic_ns", side_effect=[1_000_000_000, 2_000_000_000]), patch.object(aws.time, "sleep"), patch.object(
                    aws.subprocess, "run", return_value=subprocess.CompletedProcess(
                        ["ethtool"], 0, "NIC statistics:\n     bw_out_allowance_exceeded: 7\n     tx_queue_0_packets: 9\n", ""),
                ) as ethtool:
                    exec(compile(aws.RESOURCE_SCRIPT, "<resource sampler>", "exec"), {})
                self.assertEqual(ethtool.call_args.args[0], ["ethtool", "-S", "eth0"])
                rows = list(csv.DictReader(io.StringIO(output.getvalue())))
                self.assertEqual([int(row["unix_ns"]) for row in rows], wall_times)
                self.assertEqual(rows[0]["process_cpu_percent"], "")
                self.assertEqual(float(rows[1]["process_cpu_percent"]), 100.0)
                self.assertEqual(rows[1]["bw_out_allowance_exceeded"], "7")
                self.assertEqual(rows[1]["bw_in_allowance_exceeded"], "")

    def test_ena_sampler_preserves_missing_fields_and_failed_queries(self):
        namespace = {}
        with patch.object(sys, "argv", ["sampler", "1"]), patch.object(sys, "stdout", io.StringIO()):
            exec(compile(aws.RESOURCE_SCRIPT.split("previous = None", 1)[0], "<resource sampler>", "exec"), namespace)
        keys = namespace["ENA_COUNTERS"]
        def reply(counters, returncode=0):
            return subprocess.CompletedProcess(["ethtool"], returncode,
                                               "\n".join(f"{key}: {value}" for key, value in counters.items()), "")
        complete = dict.fromkeys(keys, 0)
        partial = {"bw_out_allowance_exceeded": 7}
        blank = [""] * len(keys)
        for replies, expected in [
            ([reply(partial)], ["", 7, "", "", ""]),
            ([reply(complete)], [0] * len(keys)),
            ([reply({"tx_queue_0_packets": 9})], blank),
            ([reply(complete), reply(partial)], ["", 7, "", "", ""]),
            ([reply(dict.fromkeys(keys, 2)), reply(dict.fromkeys(keys, 3))], [5] * len(keys)),
            ([reply(partial), reply({}, 1)], blank),
            ([OSError("ethtool unavailable")], blank),
            ([subprocess.TimeoutExpired(["ethtool"], 2)], blank),
        ]:
            with self.subTest(replies=replies), patch.object(aws.subprocess, "run", side_effect=replies):
                self.assertEqual(namespace["ena_counters"]([f"eth{i}" for i in range(len(replies))]), expected)

    def test_remote_run_preserves_matrix_order_regardless_of_seed(self):
        expected = [
            (size, repeat, protocol)
            for repeat in range(1, 6)
            for size in (100, 500, 1000)
            for protocol in ("guppy", "goldfish")
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for seed in ("first", "second"):
                with self.subTest(seed=seed), patch.object(aws, "load_hosts", return_value=hosts()), patch.object(
                    aws.platform, "system", return_value="Linux"
                ), patch.object(perf, "performance_binary", return_value=root / "node"), patch.object(
                    aws, "validate_manifests"
                ), patch.object(aws, "SSH"), patch.object(aws, "execute_schedule") as execute:
                    args = argparse.Namespace(hosts=root / "hosts.json", results=root / seed)
                    aws.run(args, ["--seed", seed, "--repeats", "5"])
                    self.assertEqual(execute.call_args.args[-1], expected)
                    metadata = read_json(args.results / "metadata.json")
                    self.assertEqual(metadata["schedule"], [list(case) for case in expected])
                    self.assertEqual(metadata["status"], "COMPLETE")

    def test_remote_run_respects_one_protocol_and_preserves_failed_series(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fleet = hosts()
            path = root / "hosts.json"
            write_json(path, fleet)
            (root / "node").write_bytes(b"binary")
            (root / "controller-key").write_text("key")
            args = argparse.Namespace(hosts=path, results=root / "results")
            with patch.object(aws.platform, "system", return_value="Linux"), patch.object(
                aws.subprocess, "check_output", return_value=fleet["controller"]["private_ip"]
            ), patch.object(perf, "ROOT", root), patch.object(
                perf, "performance_binary", return_value=root / "node"
            ), patch.object(aws, "validate_manifests"), patch.object(perf, "validate_compiled_presets") as presets, patch.object(
                aws, "command", side_effect=AssertionError("unexpected environment inventory")
            ), patch.object(perf, "run_case", side_effect=RuntimeError("case failed")) as case:
                with self.assertRaisesRegex(RuntimeError, "case failed"):
                    aws.main(["run", "--hosts", str(path), "--results", str(args.results),
                              "--protocol", "guppy", "--block-sizes", "100", "--repeats", "1"])
                def diagnostic_write(path, value, **kwargs):
                    if path.name == "failures.json" or (path.name == "metadata.json" and value["status"] == "FAILED"):
                        raise OSError(errno.ENOSPC, "No space left on device")
                    write_json(path, value, **kwargs)
                args.results = root / "results-full-disk"
                with patch.object(artifact_io, "write_json", side_effect=diagnostic_write):
                    with self.assertRaisesRegex(RuntimeError, "case failed") as raised:
                        aws.run(args, ["--protocol", "guppy", "--block-sizes", "100", "--repeats", "1"])
                self.assertIs(raised.exception, case.side_effect)
                self.assertTrue(any("failures.json" in note for note in raised.exception.__notes__))
                self.assertTrue(any("metadata.json" in note for note in raised.exception.__notes__))
            self.assertEqual(case.call_count, 2)
            presets.assert_not_called()
            self.assertEqual(case.call_args.args[2], "guppy")
            self.assertTrue(case.call_args.kwargs["require_all_nodes"])
            self.assertEqual(case.call_args.kwargs["preparation"]["worker_budget"], (3, 2))
            self.assertEqual(set(case.call_args.kwargs["preparation"]["timing_reports"]), set(range(1, 6)))
            self.assertEqual(read_json(root / "results/metadata.json")["status"], "FAILED")
            self.assertIn("not measured", read_json(root / "results/metadata.json")["timing_evidence"])
            self.assertEqual(read_json(root / "results/failures.json")[0]["error"], "case failed")

    def test_shared_remote_case_waits_for_every_node_and_exports_before_stop(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = perf.parse_args(["--committee-size", "5", "--warmup-blocks", "0", "--measure-blocks", "2"])
            layout = perf.Layout(root, [f"node{i}" for i in range(5)], 7200, [])
            start = {"current_sequence": "0", "now_ns": "0"}
            end = {"current_sequence": "2", "now_ns": "21"}
            samples = [{"sequence": str(i), "height": str(i), "block_id": f"b{i}", "committed_at_ns": str(i * 10)} for i in (1, 2)]
            window = perf.Window([start] * 5, [end] * 5, 0, 200, 1, 2)
            cluster = Mock()
            def exit_cluster(*unused):
                self.assertTrue((root / "performance-samples.json").is_file())
                self.assertEqual(read_json(root / "performance-samples.json")["mode"], "PERFORMANCE")
                self.assertTrue((root / "chain-agreement.json").is_file())
            cluster_context = Mock()
            cluster_context.__enter__ = Mock(return_value=cluster)
            cluster_context.__exit__ = Mock(side_effect=exit_cluster)
            load_context = Mock()
            load_context.__enter__ = Mock(return_value=Mock())
            load_context.__exit__ = Mock(return_value=False)
            with patch.object(perf, "validate_compiled_presets") as presets, patch.object(perf, "prepare_case", return_value=layout), patch.object(
                perf, "PreparedLoad", return_value=load_context
            ) as prepared, patch.object(perf, "wait_until_primed"), patch.object(perf, "snapshots_at", return_value=[end] * 5), patch.object(
                perf, "wait_for_blocks", return_value=[end] * 5
            ) as warmup, patch.object(perf, "block_window_ends", return_value=[end] * 5), patch.object(
                perf, "measure_window", return_value=window
            ) as measure, patch.object(perf, "fetch_samples", return_value=samples), patch.object(
                perf, "summarize", return_value=({"valid": True, "invalid_reasons": ""}, [])
            ), patch.object(perf, "timeline_rows", return_value=[]), patch.object(perf.time, "sleep"):
                summary, _, _ = perf.run_case(args, Path("node"), "guppy", 1, 100, 1, "case", root, 1,
                                             cluster_factory=lambda *unused: cluster_context, require_all_nodes=True)
            self.assertEqual(warmup.call_args.args[6], 5)
            self.assertEqual(measure.call_args.args[6], 5)
            self.assertTrue(summary["chain_agreement"])
            self.assertEqual(prepared.call_args.args[6], 16_400)
            presets.assert_called_once_with(Path("node"), ["guppy"])

    def test_chain_agreement_detects_forks_missing_heights_and_disjoint_windows(self):
        samples = [{"sequence": str(i), "height": str(i), "block_id": f"b{i}", "committed_at_ns": str(i * 10)} for i in range(1, 4)]
        start = {"current_sequence": "0", "now_ns": "0"}
        end = {"current_sequence": "3", "now_ns": "31"}
        self.assertTrue(perf.chain_agreement([samples] * 5, [start] * 5, [end] * 5)["valid"])
        fork = [dict(sample) for sample in samples]
        fork[1]["block_id"] = "fork"
        self.assertFalse(perf.chain_agreement([samples, fork], [start] * 2, [end] * 2)["valid"])
        sparse = [dict(samples[0]), dict(samples[2])]
        end_sparse = {"current_sequence": "2", "now_ns": "31"}
        sparse[1]["sequence"] = "2"
        self.assertFalse(perf.chain_agreement([sparse] * 2, [start] * 2, [end_sparse] * 2)["valid"])
        distant = [{**sample, "height": str(int(sample["height"]) + 100)} for sample in samples]
        self.assertFalse(perf.chain_agreement([samples, distant], [start] * 2, [end] * 2)["valid"])


if __name__ == "__main__":
    unittest.main()
