#!/usr/bin/env python3
"""Manage an AWS n+1 experiment; run load and measurements on its controller."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from common import performance as perf
from common.artifact_io import (
    file_sha256, read_csv, read_json, write_csv, write_diagnostic_json, write_json,
)
from common.protocol_definitions import validate_manifests


AWS_SETTINGS = {
    "region": "us-west-2", "instance_type": "m5.xlarge", "nodes": 5,
    "placement_group": "guppy-cluster",
    "root_volume": {
        "VolumeSize": 30, "VolumeType": "gp3", "Iops": 3000, "Throughput": 125,
        "DeleteOnTermination": True, "Encrypted": True,
    },
}
# Only AWS overrides; other defaults come from common.performance.
BENCHMARK_DEFAULTS = {
    "startup_timeout": 120.0,
    "skip_build": True, "case_retries": 0,
}


def parse_args(arguments=None) -> tuple[argparse.Namespace, list[str]]:
    """Define management arguments and delegate measurement options to the shared benchmark parser."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    compiler = commands.add_parser("build", help="Build locked/offline release binaries on x86_64 Linux")
    compiler.add_argument("--output", type=Path, required=True)
    compiler.add_argument("--mode", choices=tuple(perf.MODE_FEATURES), default="performance")
    for action in ("create", "experiment"):
        sub = commands.add_parser(action, help="Launch n+1 instances" if action == "create" else "Build, deploy, run and collect")
        for name in ("ami-id", "subnet-id", "security-group-id", "key-name"):
            sub.add_argument("--" + name, required=True)
        sub.add_argument("--nodes", type=int, default=AWS_SETTINGS["nodes"])
        sub.add_argument("--output", type=Path, required=True)
        sub.add_argument("--profile")
        if action == "experiment":
            sub.add_argument("--ssh-key", type=Path, required=True)
            sub.add_argument("--build-dir", type=Path, help="Reuse a Linux build instead of compiling")
            sub.add_argument("--detach", action="store_true", help="Return after controller job submission")
    for action in ("refresh", "terminate", "deploy"):
        sub = commands.add_parser(action)
        sub.add_argument("--hosts", type=Path, required=True)
        if action == "deploy":
            sub.add_argument("--ssh-key", type=Path, required=True)
            sub.add_argument("--node-binary", type=Path, default=perf.RELEASE / "guppy-node")
        else:
            sub.add_argument("--profile")
    benchmark = commands.add_parser("run", help="Execute on the dedicated controller; additional options go to the shared benchmark")
    benchmark.add_argument("--hosts", type=Path, required=True)
    benchmark.add_argument("--results", type=Path, required=True)
    benchmark.add_argument("--ssh-key", type=Path, help="Run on the controller and download results from this management machine")
    benchmark.add_argument("--job", type=Path, help="Local job record (default: RESULTS.job.json)")
    benchmark.add_argument("--detach", action="store_true", help="Return after submitting the controller job")
    for action in ("status", "collect"):
        sub = commands.add_parser(action)
        sub.add_argument("--job", type=Path, required=True)
        sub.add_argument("--ssh-key", type=Path, required=True)
        if action == "collect":
            sub.add_argument("--results", type=Path, help="Override the destination saved in the job record")
    args, remaining = parser.parse_known_args(arguments)
    if args.action not in {"run", "experiment"} and remaining:
        parser.error("unrecognized arguments: " + " ".join(remaining))
    if args.action == "run" and not args.ssh_key and (args.detach or args.job):
        parser.error("--detach/--job require --ssh-key")
    return args, remaining


def parse_remote_benchmark(
    arguments: list[str], count: int,
) -> tuple[argparse.Namespace, list[str], list[int]]:
    """Reuse benchmark validation, then require the recorded topology and a fresh results directory."""
    benchmark = perf.parse_args(arguments, defaults={
        **BENCHMARK_DEFAULTS, "committee_size": count,
    })
    if benchmark.node_binary is not None:
        raise ValueError("remote runs use the deployed binary; select it with deploy --node-binary or experiment --build-dir")
    benchmark.node_binary = perf.ROOT / "bin/guppy-node"
    # Set the append option's default after parsing so explicit --protocol guppy does not include all.
    if benchmark.protocol is None:
        benchmark.protocol = ["all"]
    protocols, sizes = perf.validate_args(benchmark, remote=True)
    if benchmark.committee_size != count or benchmark.resume or benchmark.output or benchmark.case_retries:
        raise ValueError("remote runs use recorded n, a fresh --results directory and no automatic case retries")
    return benchmark, protocols, sizes


# Share the sampler across controller and validators; use monotonic time for CPU and UTC for archive alignment.
RESOURCE_SCRIPT = r'''
import csv, os, subprocess, sys, time
from pathlib import Path
pid = int(sys.argv[1])
writer = csv.writer(sys.stdout)
# ENA shaping counters are cumulative; leave unavailable values blank without interrupting CPU/network sampling.
ENA_COUNTERS = ("bw_in_allowance_exceeded", "bw_out_allowance_exceeded", "pps_allowance_exceeded",
                "conntrack_allowance_exceeded", "linklocal_allowance_exceeded")
writer.writerow(["unix_ns", "process_cpu_seconds", "process_cpu_percent", "rss_bytes", "host_cpu_percent",
                 "network_rx_bytes", "network_tx_bytes", *ENA_COUNTERS])
def ena_counters(names):
    totals = None
    for name in names:
        try:
            result = subprocess.run(["ethtool", "-S", name], capture_output=True, text=True, timeout=2)
        except (OSError, subprocess.SubprocessError):
            return [""] * len(ENA_COUNTERS)
        if result.returncode != 0:
            return [""] * len(ENA_COUNTERS)
        counters = {}
        for line in result.stdout.splitlines():
            key, _, value = line.strip().partition(":")
            if key in ENA_COUNTERS and value.strip().isdigit():
                counters[key] = int(value)
        if counters:
            # Only sum fields reported by every recognized ENA interface.
            totals = counters if totals is None else {
                key: total + counters[key] for key, total in totals.items() if key in counters
            }
    return [(totals or {}).get(key, "") for key in ENA_COUNTERS]
previous = None
while Path(f"/proc/{pid}/stat").exists():
    try:
        # Strip the parenthesized comm field, which may contain spaces, before indexing stat fields.
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        rss = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
        cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        # Use the first eight counters: guest/guest_nice are already included in user/nice.
        ticks = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
        interfaces = Path("/proc/net/dev").read_text().splitlines()[2:]
        names = [line.split(":", 1)[0].strip() for line in interfaces]
        network = [
            line.split(":", 1)[1].split()
            for name, line in zip(names, interfaces)
            if name != "lo"
        ]
        shaping = ena_counters([name for name in names if name != "lo"])
        now, monotonic_ns = time.time_ns(), time.monotonic_ns()
        busy, total = sum(ticks) - ticks[3] - ticks[4], sum(ticks)
        # Use wall time only for archives; monotonic elapsed time keeps CPU usage unaffected by NTP adjustments.
        elapsed_seconds = (monotonic_ns - previous[0]) / 1e9 if previous else 0
        process_percent = 100 * (cpu - previous[1]) / elapsed_seconds if elapsed_seconds > 0 else ""
        host_percent = (
            100 * (busy - previous[2]) / (total - previous[3])
            if previous and total > previous[3] else ""
        )
        received = sum(int(row[0]) for row in network)
        sent = sum(int(row[8]) for row in network)
        writer.writerow([now, cpu, process_percent, rss, host_percent, received, sent, *shaping])
        previous = (monotonic_ns, cpu, busy, total)
        sys.stdout.flush()
    except (FileNotFoundError, ProcessLookupError):
        break
    time.sleep(1)
'''

CLOCK_SCRIPT = """chronyc tracking
chronyc sources -v
"""

# Attempt each cleanup step in one SSH call; continue stopping services and collecting artifacts after failures.
NODE_STOP_SCRIPT = r'''
import json, subprocess, sys
unit, root = sys.argv[1:]
actions = [
    ("state", ["systemctl", "show", unit]),
    ("stop sampler", ["sudo", "systemctl", "stop", unit + "-resources"]),
    ("stop validator", ["sudo", "systemctl", "stop", unit]),
    ("resources", ["cat", root + "/resources.csv"]),
    ("console", ["sudo", "journalctl", "--no-pager", "-u", unit]),
]
artifacts, errors = {}, []
for name, arguments in actions:
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=45)
        if result.returncode:
            errors.append(f"{name}: exit={result.returncode}: {result.stderr}")
        elif name in {"state", "resources", "console"}:
            artifacts[name] = result.stdout
    except Exception as error:
        errors.append(f"{name}: {error}")
print(json.dumps({"artifacts": artifacts, "errors": errors}))
'''


def command(arguments: list[str], *, stdin=None, timeout: float | None = 120) -> str:
    try:
        input_options = {"input": stdin} if isinstance(stdin, bytes) else {"stdin": stdin}
        result = subprocess.run(arguments, **input_options, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise perf.BenchmarkError(f"{arguments[0]} failed: {error}", retryable=False) from error
    if result.returncode:
        detail = (result.stderr + result.stdout).decode("utf-8", errors="replace")[-8192:]
        raise perf.BenchmarkError(f"{arguments[0]} exit={result.returncode}: {detail}", retryable=False)
    return result.stdout.decode("utf-8", errors="strict")


def parallel(action, values):
    """Wait for all operations before reporting failures so callers can clean up partially started services."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(values))) as pool:
        # Submit all machines first, then await each result so an early exception cannot leave startup tasks running.
        futures = [pool.submit(action, value) for value in values]
        errors = []
        for future in futures:
            try:
                future.result()
            except Exception as error:
                errors.append(str(error))
                errors.extend(getattr(error, "__notes__", []))
        if errors:
            raise perf.BenchmarkError("; ".join(errors), retryable=False)


def aws(region: str, profile: str | None, *arguments: str, timeout=120) -> dict:
    prefix = ["aws", "--region", region, "--output", "json", "--no-cli-pager"]
    if profile:
        prefix += ["--profile", profile]
    output = command(prefix + list(arguments), timeout=timeout)
    return json.loads(output) if output.strip() else {}


def load_hosts(path: Path) -> dict:
    """Read the experiment topology, checking only node IDs and controller isolation."""
    hosts = read_json(path)
    nodes = hosts["nodes"]
    if len(nodes) < 2 or [node["node_id"] for node in nodes] != list(range(1, len(nodes) + 1)):
        raise ValueError("validator IDs must be 1..n, with n >= 2")
    # Include the controller in machine deduplication; only nodes form the committee, with no shared instances or addresses.
    machines = [hosts["controller"], *nodes]
    for field in ("instance_id", "private_ip"):
        if len({host[field] for host in machines}) != len(machines):
            raise ValueError(f"duplicate {field} across controller/validators")
    return hosts


class SSH:
    """Use public addresses for deployment and private addresses on the controller, with shared quoting rules."""

    def __init__(self, key: Path, *, private: bool = False):
        self.key = key.resolve()
        self.private = private
        self.options = [
            "-i", str(self.key), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=60",
            # Retry TCP connection setup, never replay a remote command or transfer.
            "-o", "ConnectionAttempts=3",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        ]
        if private and platform.system() == "Linux":
            # User/port are fixed, so distinguish connections by private IP; keep names short for OpenSSH's temporary suffix.
            sockets = self.key.parent / "ssh-control"
            sockets.mkdir(mode=0o700, exist_ok=True)
            self.options += ["-o", "ControlMaster=auto", "-o", "ControlPersist=60",
                             "-o", "ControlPath=" + str(sockets / "%h")]

    def run(self, host: dict, arguments: list[str], *, stdin=None, timeout=120) -> str:
        address = host["private_ip" if self.private else "public_ip"]
        # Pass argv locally; apply shlex quoting only at the remote shell boundary.
        return command([
            "ssh", *self.options,
            f"ubuntu@{address}", shlex.join(arguments),
        ], stdin=stdin, timeout=timeout)

    def script(self, host: dict, script: str, *, timeout=120) -> str:
        # Send the script via stdin; bash -e stops at the first failure before dependent steps run.
        return self.run(host, ["bash", "-se"], stdin=script.encode(), timeout=timeout)

    def wait_ready(self, host: dict) -> None:
        self.run(host, ["true"])

    def upload(self, host: dict, archive: Path, destination: str) -> None:
        with archive.open("rb") as source:
            self.run(host, ["tar", "-xzf", "-", "-C", destination], stdin=source)

    def download(self, host: dict, source: str, destination: Path) -> None:
        address = host["private_ip" if self.private else "public_ip"]
        command([
            "scp", *self.options,
            f"ubuntu@{address}:{source}", str(destination),
        ], timeout=None)


def create(args) -> None:
    """Save an idempotent request, launch n+1 instances, and persist their exact IDs before awaiting readiness."""
    if args.nodes < 2:
        raise ValueError("at least two validators are required")
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "hosts.json").exists():
        raise ValueError("hosts.json already exists; use refresh instead of creating another fleet")
    subnet = aws(AWS_SETTINGS["region"], args.profile, "ec2", "describe-subnets", "--subnet-ids", args.subnet_id)["Subnets"][0]
    image = aws(AWS_SETTINGS["region"], args.profile, "ec2", "describe-images", "--image-ids", args.ami_id)["Images"][0]
    request_path = root / "launch-request.json"
    old = read_json(request_path) if request_path.exists() else None
    # Reuse the saved token and full request after a lost response to avoid launching another billable batch on retry.
    experiment = old["ClientToken"] if old else "guppy-" + uuid.uuid4().hex[:16]
    tags = [{"Key": "Experiment", "Value": experiment}]
    request = {
        "ImageId": args.ami_id, "InstanceType": AWS_SETTINGS["instance_type"],
        "MinCount": args.nodes + 1, "MaxCount": args.nodes + 1,
        "KeyName": args.key_name, "ClientToken": experiment,
        "Placement": {"GroupName": AWS_SETTINGS["placement_group"]},
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": args.subnet_id,
                               "Groups": [args.security_group_id], "AssociatePublicIpAddress": True}],
        "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
        "BlockDeviceMappings": [{"DeviceName": image["RootDeviceName"],
                                 "Ebs": dict(AWS_SETTINGS["root_volume"])}],
        "TagSpecifications": [{"ResourceType": kind, "Tags": tags} for kind in ("instance", "volume")],
    }
    if old is not None and old != request:
        raise ValueError("saved launch request differs; preserve it and use a new output directory")
    # Save the full idempotent request first; retries after network failures reuse the same ClientToken.
    write_json(request_path, request)
    result = aws(AWS_SETTINGS["region"], args.profile, "ec2", "run-instances", "--cli-input-json", "file://" + str(request_path))
    write_json(root / "launch-response.json", result)
    ids = sorted(instance["InstanceId"] for instance in result["Instances"])
    if len(ids) != args.nodes + 1:
        raise ValueError("AWS returned an unexpected instance count; inspect launch-response.json")
    hosts = {
        "experiment_id": experiment, "region": AWS_SETTINGS["region"],
        "instance_type": AWS_SETTINGS["instance_type"],
        "placement_group": AWS_SETTINGS["placement_group"],
        "ami_id": args.ami_id, "subnet_id": args.subnet_id,
        "availability_zone": subnet["AvailabilityZone"], "availability_zone_id": subnet["AvailabilityZoneId"],
        "vpc_id": subnet["VpcId"], "remote_root": f"/home/ubuntu/guppy-{experiment}",
        "controller": {"instance_id": ids[0]},
        "nodes": [{"node_id": index, "instance_id": value} for index, value in enumerate(ids[1:], 1)],
    }
    write_json(root / "hosts.json", hosts)
    # Persist instance IDs before health checks so recorded instances can still be terminated after a timeout.
    aws(AWS_SETTINGS["region"], args.profile, "ec2", "wait", "instance-status-ok", "--instance-ids", *ids, timeout=900)
    refresh(args.output / "hosts.json", args.profile)
    print(root / "hosts.json")


def refresh(path: Path, profile: str | None) -> None:
    """Refresh recorded instance addresses while preserving roles and committee IDs."""
    hosts = read_json(path)
    machines = [hosts["controller"], *hosts["nodes"]]
    ids = [host["instance_id"] for host in machines]
    response = aws(hosts["region"], profile, "ec2", "describe-instances", "--instance-ids", *ids)
    instances = {item["InstanceId"]: item for reservation in response["Reservations"] for item in reservation["Instances"]}
    for host in machines:
        item = instances[host["instance_id"]]
        host.update(private_ip=item["PrivateIpAddress"], public_ip=item.get("PublicIpAddress", ""))
    write_json(path, hosts)


def terminate(args) -> None:
    # IPs may be absent during creation; terminate by recorded IDs and per-instance tag checks without scanning the region.
    hosts = read_json(args.hosts)
    ids = [host["instance_id"] for host in [hosts["controller"], *hosts["nodes"]]]
    response = aws(hosts["region"], args.profile, "ec2", "describe-instances", "--instance-ids", *ids)
    instances = [item for reservation in response["Reservations"] for item in reservation["Instances"]]
    if {item["InstanceId"] for item in instances} != set(ids):
        raise ValueError("AWS returned an incomplete instance set")
    for item in instances:
        tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
        if tags.get("Experiment") != hosts["experiment_id"]:
            raise ValueError("refusing termination: instance Experiment tag mismatch")
    write_json(args.hosts.parent / "termination.json", aws(
        hosts["region"], args.profile, "ec2", "terminate-instances", "--instance-ids", *ids,
    ))


def archive_files(path: Path, files: list[tuple[Path, str]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for source, destination in files:
            archive.add(source, arcname=destination, recursive=False)


def build(args) -> None:
    """Build and copy the AWS-optimized node binary on Linux, logging compiler output."""
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        raise ValueError("build requires x86_64 Linux")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=getattr(args, "resume", False))
    arguments = ["cargo", "build", "-p", "guppy-node", "--profile", "aws-performance", "--features", perf.MODE_FEATURES[args.mode], "--locked", "--offline"]
    number = 1
    while (output / f"build-{number}.txt").exists():
        number += 1
    with (output / f"build-{number}.txt").open("x", encoding="utf-8") as log:
        try:
            subprocess.run(arguments, stdout=log, stderr=subprocess.STDOUT,
                           timeout=1800, cwd=perf.ROOT, check=True)
        except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            raise perf.BenchmarkError(f"Linux build failed; see {log.name}: {error}", retryable=False) from error
    shutil.copy2(perf.RELEASE.parent / "aws-performance/guppy-node", output / "guppy-node.part")
    (output / "guppy-node.part").replace(output / "guppy-node")


def package_deployment(args) -> tuple[Path, Path]:
    """Package controller tools and validator binaries separately."""
    binary = args.node_binary.resolve()
    bundle = args.hosts.parent / "controller.tar.gz"
    # The controller uses the node binary for genesis and Python for signing load; validators need only the node binary.
    sources = list((perf.ROOT / "scripts/common").glob("*.py")) + [Path(__file__).resolve()]
    sources += [perf.ROOT / "src/consensus/registry/Cargo.toml"]
    for name in perf.PROTOCOLS:
        sources += [perf.ROOT / f"src/consensus/{name}/experiment.json", perf.ROOT / f"manifests/{name}.json"]
    archive_files(bundle, [(source, source.relative_to(perf.ROOT).as_posix()) for source in sources] + [
        (binary, "bin/guppy-node"),
        (args.hosts.resolve(), "hosts.json"),
    ])
    node_bundle = args.hosts.parent / "validator.tar.gz"
    # Validator archives contain only the node binary; upload each case's identity and configuration at runtime.
    archive_files(node_bundle, [(binary, "bin/guppy-node")])
    return bundle, node_bundle


def install_machine(host: dict, ssh: SSH, root: str, archive: Path, *, resume: bool = False) -> None:
    """Install dependencies, synchronize clocks, and upload files for this role."""
    ssh.wait_ready(host)
    directory = shlex.quote(root)
    marker = shlex.quote(root + "/.deployment-started")
    prepare = f"mkdir {directory}\ntouch {marker}"
    if resume:
        # Reuse only installation directories marked by this script; reject other existing directories.
        prepare = f"if [ -e {directory} ]; then test -f {marker}; else {prepare}; fi"
    ssh.script(host, f"""sudo cloud-init status --wait
{prepare}
sudo apt-get update
sudo apt-get install -y chrony ethtool python3-venv openssh-client
sudo install -m 644 /dev/stdin /etc/chrony/sources.d/guppy.sources <<'EOF'
server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4
EOF
sudo systemctl restart chrony
chronyc waitsync 60 0.005
""", timeout=900)
    ssh.upload(host, archive, root)
    ssh.run(host, ["chmod", "755", root + "/bin/guppy-node"])


def configure_controller(hosts: dict, ssh: SSH) -> None:
    """Prepare load generation and a separate SSH identity, then distribute the controller's public key to validators."""
    controller = hosts["controller"]
    root = hosts["remote_root"]
    ssh.script(controller, f"""cd {shlex.quote(root)}
python3 -m venv .venv
.venv/bin/pip install cryptography
if [ -e controller-key ] || [ -e controller-key.pub ]; then
  test -s controller-key && test -s controller-key.pub
  actual=$(ssh-keygen -y -f controller-key)
  test "$(printf '%s\\n' "$actual" | cut -d ' ' -f 1,2)" = "$(cut -d ' ' -f 1,2 controller-key.pub)"
else
  ssh-keygen -q -t ed25519 -N '' -f controller-key
fi
""", timeout=300)
    public = ssh.run(controller, ["cat", root + "/controller-key.pub"]).strip()
    # Distribute the public key generated on the controller; keep the operator's EC2 private key out of server archives.
    authorize_controller = (
        "mkdir -p ~/.ssh\nchmod 700 ~/.ssh\n"
        f"grep -qxF -- {shlex.quote(public)} ~/.ssh/authorized_keys || "
        f"printf '%s\\n' {shlex.quote(public)} >> ~/.ssh/authorized_keys\n"
        "chmod 600 ~/.ssh/authorized_keys\n"
    )
    parallel(lambda host: ssh.script(host, authorize_controller), hosts["nodes"])


def deploy(args) -> None:
    """Deploy in three stages: packaging, per-machine installation, and controller setup; preserve failure evidence."""
    hosts = load_hosts(args.hosts)
    ssh = SSH(args.ssh_key)
    root = hosts["remote_root"]
    resume = getattr(args, "resume", False)
    digest = None
    if resume:
        digest = file_sha256(args.node_binary)
        plan_path = args.hosts.parent / "deployment-plan.json"
        plan = {"remote_root": root, "binary_sha256": digest,
                "instances": [host["instance_id"] for host in [hosts["controller"], *hosts["nodes"]]]}
        if plan_path.exists() and read_json(plan_path) != plan:
            raise ValueError("saved deployment differs; use a new experiment directory")
        write_json(plan_path, plan)
    controller_bundle, node_bundle = package_deployment(args)

    def install(host):
        is_controller = host is hosts["controller"]
        name = "controller" if is_controller else f"node-{host['node_id']}"
        archive = controller_bundle if is_controller else node_bundle
        evidence_path = args.hosts.parent / f"deployment-{name}.json"
        if resume and evidence_path.exists():
            evidence = read_json(evidence_path)
            if evidence["host"]["instance_id"] != host["instance_id"]:
                raise ValueError(f"deployment instance differs: {evidence_path}")
            if evidence["status"] == "READY":
                actual = ssh.run(host, ["sha256sum", root + "/bin/guppy-node"]).split()[0]
                if actual != digest:
                    raise ValueError(f"deployed binary differs on {name}; use a new experiment directory")
                print(f"deployment already ready: {name}", flush=True)
                return
        try:
            if resume:
                install_machine(host, ssh, root, archive, resume=True)
            else:
                install_machine(host, ssh, root, archive)
            write_json(evidence_path, {"status": "READY", "host": host})
        except Exception as error:
            write_diagnostic_json(evidence_path, {"status": "FAILED", "host": host, "error": str(error)}, error)
            raise

    machines = [hosts["controller"], *hosts["nodes"]]
    # Wait for every deployment; any machine failure prevents controller setup.
    parallel(install, machines)
    configure_controller(hosts, ssh)
    controller = hosts["controller"]
    print(f"controller: ubuntu@{controller['public_ip']}\nworkspace: {root}")


class RemoteCluster:
    """Manage one case's files, services, and samplers; separate commands create and terminate EC2 instances."""

    def __init__(self, layout: perf.Layout, hosts: dict, ssh: SSH, *, mode: str = "performance"):
        self.layout = layout
        self.mode = mode
        self.hosts = hosts
        self.ssh = ssh
        self.remote = hosts["remote_root"] + "/experiments/" + layout.root.name
        self.unit = "guppy-" + uuid.uuid4().hex[:16]
        self.units: list[tuple[dict, str]] = []
        self.last_check = 0.0
        self.controller_monitor = None
        self.controller_log = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        errors = self.stop()
        if errors:
            try:
                write_json(self.layout.root / "cleanup-errors.json", errors)
            except Exception as error:
                errors.append(f"cleanup-errors.json: {error}")
            detail = "remote cleanup failed: " + "; ".join(errors)
            if exc is None:
                raise perf.BenchmarkError(detail)
            # Preserve the original exception and cleanup diagnostics if writing fails, without masking the experiment failure.
            exc.add_note(detail)

    def start(self, timeout: float) -> None:
        """Upload and check node configurations, start services, then await all nodes and peer connections."""
        parallel(self._upload_node, self.hosts["nodes"])
        self.controller_log = (self.layout.root / "resources-controller.csv").open("wb")
        # Sample controller process resources separately to detect load-generator bottlenecks.
        self.controller_monitor = subprocess.Popen(
            [sys.executable, "-u", "-c", RESOURCE_SCRIPT, str(os.getpid())],
            stdout=self.controller_log,
        )
        # Record all dedicated units before concurrent startup so cleanup can stop each after partial success.
        self.units = [(host, f"{self.unit}-n{host['node_id']}") for host in self.hosts["nodes"]]
        write_json(self.layout.root / "remote-services.json", {str(host["node_id"]): unit for host, unit in self.units})

        parallel(self._launch_node, self.units)
        self._wait_ready(timeout)

    def _upload_node(self, host: dict) -> None:
        """Upload the node's private identity and shared genesis, then check configuration and record preflight output."""
        node = host["node_id"]
        source = self.layout.root / f"node-{node}"
        archive = self.layout.root / f"upload-node-{node}.tar.gz"
        files = [(self.layout.root / "trusted-genesis.borsh", "trusted-genesis.borsh")]
        files += [
            (file, file.relative_to(self.layout.root).as_posix())
            for file in source.rglob("*") if file.is_file()
        ]
        archive_files(archive, files)
        parent = shlex.quote(self.hosts["remote_root"] + "/experiments")
        # Create a fresh case directory with restricted permissions; fail if it exists to preserve experiment evidence.
        self.ssh.script(host, f"umask 077\nmkdir -p {parent}\nmkdir {shlex.quote(self.remote)}\n")
        self.ssh.upload(host, archive, self.remote)
        archive.unlink()
        root = self.remote + f"/node-{node}"
        remote_binary = self.hosts["remote_root"] + "/bin/guppy-node"
        evidence = self.ssh.script(host, shlex.join([
            remote_binary, "--config", root + "/node.toml", "--check-config",
        ]) + "\n" + CLOCK_SCRIPT)
        write_json(self.layout.root / f"preflight-node-{node}.json", {"host": host, "output": evidence})

    def _launch_node(self, item: tuple[dict, str]) -> None:
        """Start the validator and its resource sampler using the dedicated unit names recorded by start."""
        host, unit = item
        root = self.remote + f"/node-{host['node_id']}"
        launch = [
            "sudo", "systemd-run", "--unit", unit, "--service-type=exec", "--property=Restart=no",
            "--property=User=ubuntu", "--property=TimeoutStopSec=15",
            "--property=KillMode=control-group", "--property=WorkingDirectory=" + root,
            self.hosts["remote_root"] + "/bin/guppy-node",
            "--config", root + "/node.toml", f"--{self.mode}",
        ]
        sampler = [
            "sudo", "systemd-run", "--unit", unit + "-resources", "--property=User=ubuntu",
            "--property=StandardOutput=append:" + root + "/resources.csv",
            "python3", "-u", "-c", RESOURCE_SCRIPT,
        ]
        # Start the node, obtain its PID, and start the sampler in one connection; case cleanup handles failures.
        self.ssh.script(host, (
            shlex.join(launch) + "\n"
            f"pid=$(systemctl show {shlex.quote(unit)} --property=MainPID --value)\n"
            '[ "$pid" -gt 0 ]\n'
            + shlex.join(sampler) + ' "$pid"\n'
        ))

    def _wait_ready(self, timeout: float) -> None:
        """Require all nodes and peer connections to be ready, beyond HTTP reachability."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            # Check node and sampler liveness first so process exits are not mistaken for readiness delays.
            self.ensure_alive()
            try:
                snapshots = perf.snapshots_at(self.layout.endpoints, 5)
                expected_peers = str(len(self.units) - 1)
                if all(
                    item.get("ready") and item.get("clock") == "PROCESS_MONOTONIC"
                    and item.get("established_peer_count") == expected_peers
                    for item in snapshots
                ):
                    write_json(self.layout.root / "ready.json", snapshots)
                    return
            except perf.BenchmarkError:
                pass
            time.sleep(0.2)
        raise perf.BenchmarkError("remote validators did not become ready")

    def ensure_alive(self) -> None:
        if self.controller_monitor is not None and self.controller_monitor.poll() is not None:
            raise perf.BenchmarkError("controller resource sampler exited unexpectedly")
        if time.monotonic() - self.last_check < 2:
            return
        def check(item):
            host, unit = item
            states = self.ssh.run(host, ["systemctl", "is-active", unit, unit + "-resources"]).splitlines()
            # is-active succeeds if any unit is active; check each unit's state individually.
            if states != ["active", "active"]:
                raise perf.BenchmarkError(f"{unit} validator/resource state: {states}")
        parallel(check, self.units)
        self.last_check = time.monotonic()

    def stop(self) -> list[str]:
        """Export in-process samples, then attempt to stop every service; accumulate diagnostic errors without aborting cleanup."""
        errors = []
        self._export_samples(errors)
        self._stop_controller_sampler(errors)
        if self.units:
            # Clean up in parallel after all sample exports finish; record each machine's state before stopping it.
            parallel(lambda item: self._stop_node(*item, errors), self.units)
        self._aggregate_resources(errors)
        return errors

    def _export_samples(self, errors: list[str]) -> None:
        def export(item):
            index, endpoint = item
            try:
                final = perf.json_get(endpoint + "/performance/samples?after_sequence=0&limit=0", 5)
                first = max(0, int(final["retention_floor_sequence"]) - 1)
                last = int(final["current_sequence"])
                samples = perf.fetch_samples(endpoint, first, last, 5)
                write_json(self.layout.root / f"raw-node-{index}.json", {"final": final, "samples": samples})
            except Exception as error:
                errors.append(f"raw-node-{index}: {error}")
                # Accumulate diagnostic write failures and continue cleaning up samplers and every node's services.
                try:
                    write_json(self.layout.root / f"raw-node-{index}-error.json", {"error": str(error)})
                except Exception as diagnostic_error:
                    errors.append(f"raw-node-{index}-error.json: {diagnostic_error}")

        # Export in parallel, but do not stop any validator until every export attempt finishes.
        if self.layout.endpoints:
            parallel(export, list(enumerate(self.layout.endpoints, 1)))

    def _stop_controller_sampler(self, errors: list[str]) -> None:
        """Force-stop the sampler after timeout; stop or log-close failures must not block remote service cleanup."""
        if self.controller_monitor is not None:
            try:
                try:
                    self.controller_monitor.terminate()
                    self.controller_monitor.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.controller_monitor.kill()
                    self.controller_monitor.wait(timeout=5)
            except Exception as error:
                errors.append(f"controller sampler: {error}")
        if self.controller_log is not None:
            try:
                self.controller_log.close()
            except Exception as error:
                errors.append(f"controller resource log: {error}")

    def _stop_node(self, host: dict, unit: str, errors: list[str]) -> None:
        """Clean up the node in one connection; individual file write failures do not block other artifacts."""
        node = host["node_id"]
        try:
            result = json.loads(self.ssh.run(host, [
                "python3", "-c", NODE_STOP_SCRIPT, unit, self.remote + f"/node-{node}",
            ], timeout=300))
        except Exception as error:
            errors.append(f"{unit} cleanup: {error}")
            # A lost batch response does not confirm shutdown; attempt both stops independently.
            for name in (unit + "-resources", unit):
                try:
                    self.ssh.run(host, ["sudo", "systemctl", "stop", name])
                except Exception as stop_error:
                    errors.append(f"{name}: {stop_error}")
            return
        errors.extend(f"{unit}: {error}" for error in result["errors"])
        for name, file in (("state", f"service-node-{node}.txt"),
                           ("resources", f"resources-node-{node}.csv"),
                           ("console", f"console-node-{node}.txt")):
            if name not in result["artifacts"]:
                continue
            try:
                (self.layout.root / file).write_text(result["artifacts"][name], encoding="utf-8")
            except Exception as error:
                errors.append(f"{file}: {error}")

    def _aggregate_resources(self, errors: list[str]) -> None:
        """Merge machine CSVs and return read/write failures as cleanup errors for reporting on exit."""
        try:
            rows = []
            for path in sorted(self.layout.root.glob("resources-*.csv")):
                rows.extend({"host": path.stem.removeprefix("resources-"), **row} for row in read_csv(path))
            write_csv(self.layout.root / "resources.csv", rows)
        except Exception as error:
            errors.append(f"resource aggregation: {error}")


def timing_reports(protocol: str, count: int) -> dict:
    """Generate per-node declarations from protocol presets; these are experiment assumptions, not measurements."""
    return {
        node: perf.setup.protocol_timing_report(perf.PROTOCOLS[protocol])
        for node in range(1, count + 1)
    }


def execute_schedule(
    args: argparse.Namespace, benchmark: argparse.Namespace, hosts: dict,
    binary: Path, ssh: SSH, schedule: list[tuple[int, int, str]],
) -> None:
    """Run the saved experiment order, updating CSV after each success; stop on failure without implicit retries."""
    output = args.results.resolve()
    summaries, blocks, timeline = [], [], []
    factory = lambda layout, _: RemoteCluster(layout, hosts, ssh, mode=benchmark.mode)
    for size, repeat, protocol in schedule:
        name = f"{protocol}-b{size}-r{repeat}-{uuid.uuid4().hex[:8]}"
        root = output / "cases" / name
        print(f"running {name}", flush=True)
        try:
            reports = timing_reports(protocol, len(hosts["nodes"]))
            # Give each validator machine its own budget and await all nodes; local process CPU allocation does not apply.
            summary, case_blocks, case_timeline = perf.run_case(
                benchmark, binary, protocol, benchmark.sleep_bound, size, repeat, name, root, 1,
                cluster_factory=factory, require_all_nodes=True,
                preparation={
                    "node_addresses": [node["private_ip"] for node in hosts["nodes"]],
                    "worker_budget": (3, 2), "timing_reports": reports,
                },
            )
        except Exception as error:
            write_diagnostic_json(output / "failures.json", [
                {"case": name, "error": str(error), "artifacts": str(root)},
            ], error)
            raise
        summaries.append(summary)
        blocks += case_blocks
        timeline += case_timeline
        perf.write_results(output, summaries, blocks, timeline)


def run(args, arguments: list[str]) -> None:
    """Read the topology, freeze the experiment order, run the matrix, and record series status."""
    hosts = load_hosts(args.hosts)
    if platform.system() != "Linux":
        raise ValueError("run must execute on the Linux controller")
    benchmark, protocols, sizes = parse_remote_benchmark(arguments, len(hosts["nodes"]))
    binary = perf.performance_binary(True, benchmark.node_binary, mode=benchmark.mode)
    validate_manifests(perf.ROOT, perf.BenchmarkError)
    ssh = SSH(perf.ROOT / "controller-key", private=True)
    output = args.results.resolve()
    output.mkdir(parents=True, exist_ok=False)
    schedule = [
        (size, repeat, protocol)
        for repeat in range(1, benchmark.repeats + 1)
        for size in sizes for protocol in protocols
    ]
    metadata = {
        "started_at": datetime.now(timezone.utc).isoformat(), "status": "RUNNING", "hosts": hosts,
        "configuration": perf.benchmark_configuration(benchmark, protocols, sizes),
        "schedule": schedule, "actual_faults": 0, "actual_sleepers": 0, "mode": benchmark.mode.upper(),
        "timing_evidence": "auto-generated protocol preset declarations; not measured clock/network/local-path bounds",
    }
    write_json(output / "metadata.json", metadata)
    failure = None
    try:
        execute_schedule(args, benchmark, hosts, binary, ssh, schedule)
        metadata["status"] = "COMPLETE"
    except BaseException as error:
        failure = error
        metadata.update(status="FAILED", error=str(error))
        raise
    finally:
        metadata["ended_at"] = datetime.now(timezone.utc).isoformat()
        write_diagnostic_json(output / "metadata.json", metadata, failure)


def job_status(job: dict, ssh: SSH) -> dict:
    """The exit-code file marks experiment and cleanup completion; query systemd if absent to detect startup failure."""
    exit_file = shlex.quote(job["remote"] + "/exit-code")
    output = ssh.script(job["controller"], (
        f"if [ -f {exit_file} ]; then\n"
        f"  printf 'ExitCode='; cat {exit_file}\n"
        "else\n"
        f"  systemctl show {shlex.quote(job['unit'])} "
        "--property=LoadState --property=ActiveState --property=SubState --property=ExecMainStatus || true\nfi\n"
    ))
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if "ExitCode" in fields:
        code = int(fields["ExitCode"])
    elif fields.get("ActiveState") == "failed" or fields.get("SubState") == "exited":
        code = int(fields["ExecMainStatus"])
        if fields.get("ActiveState") == "failed":
            code = code or 1
    else:
        state = "RUNNING" if fields.get("ActiveState") in {"active", "activating", "deactivating"} else "UNKNOWN"
        return {"status": state, "systemd": fields, "remote": job["remote"]}
    return {"status": "COMPLETE" if code == 0 else "FAILED", "exit_code": code, "remote": job["remote"]}


def collect(args, *, wait: bool = False) -> None:
    """Collect completed jobs only: archive remotely, download, extract with restrictions, and publish the local directory."""
    job = read_json(args.job)
    ssh = SSH(args.ssh_key)
    output = (args.results or Path(job["results"])).resolve()
    if output.exists():
        raise ValueError("local results directory already exists; use a new --results path")
    state = job_status(job, ssh)
    while wait and state["status"] == "RUNNING":
        time.sleep(5)
        state = job_status(job, ssh)
    if state["status"] not in {"COMPLETE", "FAILED"}:
        raise perf.BenchmarkError(f"cannot collect {state['status']} job; inspect {args.job}", retryable=False)
    remote = job["remote"]
    archive = remote + ".tar.gz"
    partial = archive + "." + uuid.uuid4().hex + ".part"
    # Archive outside the job directory to avoid including itself; preserve the previous complete archive on failure.
    try:
        ssh.script(job["controller"], (
            shlex.join(["tar", "-czf", partial, "-C", remote, "."]) + "\n"
            + shlex.join(["mv", partial, archive]) + "\n"
        ), timeout=None)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="guppy-collect-", dir=output.parent) as temporary:
            staging = Path(temporary)
            downloaded = staging / "results.tar.gz"
            # Download and extract in temporary directories so collection can resume with the same job after interruption.
            ssh.download(job["controller"], archive, downloaded)
            with tarfile.open(downloaded, "r:gz") as bundle:
                bundle.extractall(staging / "contents", filter="data")
            downloaded.replace(output.with_name(output.name + ".tar.gz"))
            (staging / "contents").rename(output)
    except Exception as error:
        error.add_note(f"collection failed; job {args.job}; controller {state}; remote directory {remote}")
        raise
    print(f"collected: {output}", flush=True)
    if state["status"] == "FAILED":
        raise perf.BenchmarkError(f"controller experiment exit={state['exit_code']}; see {output / 'controller.log'}", retryable=False)


def run_remote(args, arguments: list[str]) -> None:
    """Submit a background controller job, waiting and collecting by default; reconnect using the local job record."""
    hosts = load_hosts(args.hosts)
    # Validate benchmark arguments before submission to catch invalid options before starting a background job.
    parse_remote_benchmark(arguments, len(hosts["nodes"]))
    ssh = SSH(args.ssh_key)
    output = args.results.resolve()
    if output.exists():
        raise ValueError("local results directory already exists; use a new --results path")
    output.parent.mkdir(parents=True, exist_ok=True)
    root = hosts["remote_root"]
    identifier = uuid.uuid4().hex
    delimiter = "GUPPY_RUN_" + identifier
    remote = root + "/runs/" + identifier
    job_path = (args.job or output.with_name(output.name + ".job.json")).resolve()
    job = {"controller": hosts["controller"], "remote": remote,
           "unit": "guppy-experiment-" + identifier, "results": str(output)}
    job_path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusively save the job location before remote actions; query unknown submission outcomes without restarting.
    with job_path.open("x", encoding="utf-8") as target:
        json.dump(job, target, indent=2)
    invocation = [
        root + "/.venv/bin/python", "-u", root + "/scripts/aws_experiment.py", "run",
        "--hosts", root + "/hosts.json", "--results", remote + "/results", *arguments,
    ]
    # Bash waits for Python cleanup before atomically publishing the exit code; retain logs on success and failure.
    runner = (
        shlex.join(invocation) + " > " + shlex.quote(remote + "/controller.log") + " 2>&1\n"
        "code=$?\n"
        f"printf '%s\\n' \"$code\" > {shlex.quote(remote + '/exit-code.part')}\n"
        f"mv {shlex.quote(remote + '/exit-code.part')} {shlex.quote(remote + '/exit-code')}\n"
        'exit "$code"\n'
    )
    launch = [
        "sudo", "systemd-run", "--unit", job["unit"], "--service-type=exec",
        "--property=User=ubuntu", "--property=Restart=no", "--property=KillMode=control-group",
        "--property=RemainAfterExit=yes",
        "--property=WorkingDirectory=" + root, "bash", remote + "/run.sh",
    ]
    print(f"job record: {job_path}", flush=True)
    ssh.script(hosts["controller"], (
        "umask 077\n"
        f"mkdir -p {shlex.quote(root + '/runs')}\nmkdir {shlex.quote(remote)}\n"
        f"cat > {shlex.quote(remote + '/run.sh')} <<'{delimiter}'\n{runner}{delimiter}\n"
        + shlex.join(launch) + "\n"
    ))
    if args.detach:
        return
    # Collect diagnostics even after experiment failure; retain the job on connection failure for later status/collection.
    collect(argparse.Namespace(job=job_path, ssh_key=args.ssh_key, results=output), wait=True)


def experiment(args, arguments: list[str]) -> None:
    """Build, create, deploy, and run; terminate after successful synchronous collection, retaining failed or detached runs."""
    benchmark, _, _ = parse_remote_benchmark(arguments, args.nodes)
    root = args.output.resolve()
    hosts_path = root / "fleet/hosts.json"
    job_path = root / "job.json"
    complete_path = root / "experiment-complete.json"
    shared = {**vars(args), "hosts": hosts_path, "results": root / "results", "job": job_path}
    plan_path = root / "experiment-plan.json"
    plan = {"nodes": args.nodes, "benchmark": json.loads(json.dumps(vars(benchmark), default=str))}
    if plan_path.exists() and read_json(plan_path) != plan:
        raise ValueError("saved experiment parameters differ; use the original arguments or a new output directory")
    root.mkdir(parents=True, exist_ok=True)
    write_json(plan_path, plan)
    if job_path.exists():
        if (root / "results").exists():
            code = int((root / "results/exit-code").read_text().strip())
            if code:
                raise perf.BenchmarkError(f"controller experiment exit={code}; see {root / 'results/controller.log'}", retryable=False)
            if not args.detach and not complete_path.exists():
                terminate(argparse.Namespace(hosts=hosts_path, profile=args.profile))
                write_json(complete_path, {"status": "COMPLETE"})
            print(f"experiment already collected: {root / 'results'}", flush=True)
            return
        if args.detach:
            print(json.dumps(job_status(read_json(job_path), SSH(args.ssh_key)), indent=2))
            return
        collect(argparse.Namespace(job=job_path, ssh_key=args.ssh_key, results=root / "results"), wait=True)
        terminate(argparse.Namespace(hosts=hosts_path, profile=args.profile))
        write_json(complete_path, {"status": "COMPLETE"})
        return
    build_dir = args.build_dir.resolve() if args.build_dir else root / "build"
    if args.build_dir is None and not (build_dir / "guppy-node").exists():
        build(argparse.Namespace(output=build_dir, mode=benchmark.mode, resume=True))
    # Check artifacts in supplied build directories before creating instances to catch missing local files early.
    with (build_dir / "guppy-node").open("rb"):
        pass
    if hosts_path.exists():
        fleet = read_json(hosts_path)
        if len(fleet["nodes"]) != args.nodes:
            raise ValueError("saved fleet size differs from --nodes")
        request = read_json(hosts_path.parent / "launch-request.json")
        if (request["ImageId"] != args.ami_id or request["KeyName"] != args.key_name
                or request["NetworkInterfaces"][0]["SubnetId"] != args.subnet_id
                or request["NetworkInterfaces"][0]["Groups"] != [args.security_group_id]):
            raise ValueError("saved fleet launch parameters differ")
        refresh(hosts_path, args.profile)
    else:
        create(argparse.Namespace(**{**vars(args), "output": root / "fleet"}))
    deploy(argparse.Namespace(**{**shared, "node_binary": build_dir / "guppy-node", "resume": True}))
    run_remote(argparse.Namespace(**shared), arguments)
    if not args.detach:
        terminate(argparse.Namespace(hosts=shared["hosts"], profile=args.profile))
        write_json(complete_path, {"status": "COMPLETE"})


def main(arguments=None):
    args, remaining = parse_args(arguments)
    if args.action == "run":
        # With an SSH key, operate the controller remotely; omit the key inside the controller to avoid recursive submission.
        if args.ssh_key:
            run_remote(args, remaining)
        else:
            run(args, remaining)
    elif args.action == "experiment":
        experiment(args, remaining)
    elif args.action == "status":
        print(json.dumps(job_status(read_json(args.job), SSH(args.ssh_key)), indent=2))
    elif args.action == "collect":
        collect(args)
    elif args.action == "refresh":
        refresh(args.hosts, args.profile)
    else:
        {"build": build, "create": create, "deploy": deploy, "terminate": terminate}[args.action](args)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (perf.BenchmarkError, ValueError, KeyError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        for note in getattr(error, "__notes__", []):
            print(note, file=sys.stderr)
        raise SystemExit(2)
