#!/usr/bin/env python3
"""Manage an AWS n+1 experiment; run load and measurements on its controller."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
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
from common.artifact_io import read_csv, read_json, write_csv, write_json


# AWS 固定环境和默认规模；命令行 --nodes 可覆盖默认验证节点数。
AWS_SETTINGS = {
    "region": "us-west-2", "instance_type": "m5.xlarge", "nodes": 5,
    "placement_group": "guppy-cluster",
    "root_volume": {
        "VolumeSize": 30, "VolumeType": "gp3", "Iops": 3000, "Throughput": 125,
        "DeleteOnTermination": True, "Encrypted": True,
    },
}
# AWS 专用测量默认值；其余选项沿用 common.performance.parse_args。
# 命令行可覆盖测量默认值，委员会规模始终以实际拓扑为准。
BENCHMARK_DEFAULTS = {
    "repeats": 3,
    "measure_blocks": 50, "phase_timeout": 600.0, "startup_timeout": 120.0,
    "skip_build": True, "node_binary": perf.ROOT / "bin/guppy-node", "case_retries": 0,
}


def parse_args(arguments=None) -> tuple[argparse.Namespace, list[str]]:
    """集中定义管理命令参数，测量选项交给共享 benchmark 解析器。"""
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
    # run/experiment 将测量选项交给现有 benchmark，其余子命令拒绝未知选项。
    args, remaining = parser.parse_known_args(arguments)
    if args.action not in {"run", "experiment"} and remaining:
        parser.error("unrecognized arguments: " + " ".join(remaining))
    if args.action == "run" and not args.ssh_key and (args.detach or args.job):
        parser.error("--detach/--job require --ssh-key")
    return args, remaining


def parse_remote_benchmark(
    arguments: list[str], count: int,
) -> tuple[argparse.Namespace, list[str], list[int]]:
    """复用本地 benchmark 参数校验，再施加远端实验的固定拓扑和新目录约束。"""
    # 复用共享 benchmark 参数语义，同时设置远端实验的规模、期限与构建默认值。
    benchmark = perf.parse_args(arguments, defaults={
        **BENCHMARK_DEFAULTS, "committee_size": count,
    })
    # append 参数在解析后补默认协议，避免显式 --protocol guppy 仍附带 all。
    if benchmark.protocol is None:
        benchmark.protocol = ["all"]
    # 沿用协议、块大小和负载约束校验，再施加远端无重试与新结果目录限制。
    protocols, sizes = perf.validate_args(benchmark, remote=True)
    if benchmark.committee_size != count or benchmark.resume or benchmark.output or benchmark.case_retries:
        raise ValueError("remote runs use recorded n, a fresh --results directory and no automatic case retries")
    return benchmark, protocols, sizes


# 管理机负责 EC2，控制器复用 performance 的负载/测量，RemoteCluster 管理单个 case。
# 同一采样器用于控制器和验证机；CPU 使用本机单调时间，UTC 仅供归档对齐。
RESOURCE_SCRIPT = r'''
import csv, os, subprocess, sys, time
from pathlib import Path
pid = int(sys.argv[1])
writer = csv.writer(sys.stdout)
# ENA 整形计数为累计值；缺少 ethtool 或非 ENA 网卡时留空，不影响 CPU/网络采样。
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
        # comm 字段可能包含空格；先去掉整个括号字段，再按 stat 的固定字段索引读取。
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        rss = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
        cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        # guest/guest_nice 已计入 user/nice，截取前八项避免重复计算 CPU 总量。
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
        # 墙钟只用于归档，CPU 使用率由本机单调时间差计算，不受 NTP 校时影响。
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

# 在一次 SSH 调用内逐项尝试收尾；单个命令失败也继续停止服务、取回其他产物。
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
        # 脚本字节交给 input，上传文件交给 stdin，均直接传 argv。
        input_options = {"input": stdin} if isinstance(stdin, bytes) else {"stdin": stdin}
        result = subprocess.run(arguments, **input_options, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise perf.BenchmarkError(f"{arguments[0]} failed: {error}", retryable=False) from error
    if result.returncode:
        detail = (result.stderr + result.stdout).decode("utf-8", errors="replace")[-8192:]
        raise perf.BenchmarkError(f"{arguments[0]} exit={result.returncode}: {detail}", retryable=False)
    return result.stdout.decode("utf-8", errors="strict")


def parallel(action, values):
    """等待所有并发操作结束，再报告失败，让调用方能够回收部分启动的服务。"""
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(values))) as pool:
        # 先提交所有机器的操作；后续逐一等待，避免首个异常留下仍在启动的任务。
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
    # 统一指定地域和 JSON 输出，沿用命令层的超时与退出码检查。
    output = command(prefix + list(arguments), timeout=timeout)
    return json.loads(output) if output.strip() else {}


def load_hosts(path: Path) -> dict:
    """读取实验拓扑，仅检查节点编号和控制器角色隔离。"""
    hosts = read_json(path)
    nodes = hosts["nodes"]
    if len(nodes) < 2 or [node["node_id"] for node in nodes] != list(range(1, len(nodes) + 1)):
        raise ValueError("validator IDs must be 1..n, with n >= 2")
    # 控制器参与机器去重，但委员会仅由 nodes 构成，不能共用实例或地址。
    machines = [hosts["controller"], *nodes]
    for field in ("instance_id", "private_ip"):
        if len({host[field] for host in machines}) != len(machines):
            raise ValueError(f"duplicate {field} across controller/validators")
    return hosts


class SSH:
    """操作者用公网部署，控制器用私网运行；两条路径共用相同的引用规则。"""

    def __init__(self, key: Path, *, private: bool = False):
        self.key = key.resolve()
        self.private = private
        self.options = [
            "-i", str(self.key), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=60",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        ]
        if private and platform.system() == "Linux":
            # 用户/端口固定，按私网 IP 区分连接；短名称为 OpenSSH 的临时后缀留空间。
            sockets = self.key.parent / "ssh-control"
            sockets.mkdir(mode=0o700, exist_ok=True)
            self.options += ["-o", "ControlMaster=auto", "-o", "ControlPersist=60",
                             "-o", "ControlPath=" + str(sockets / "%h")]

    def run(self, host: dict, arguments: list[str], *, stdin=None, timeout=120) -> str:
        address = host["private_ip" if self.private else "public_ip"]
        # 本地传 argv；远端 ssh 会经 shell 解释命令，因此只在远端边界做 shlex 引用。
        return command([
            "ssh", *self.options,
            f"ubuntu@{address}", shlex.join(arguments),
        ], stdin=stdin, timeout=timeout)

    def script(self, host: dict, script: str, *, timeout=120) -> str:
        # 经标准输入发送脚本；bash -e 在首个失败命令处退出，阻止继续执行依赖步骤。
        return self.run(host, ["bash", "-se"], stdin=script.encode(), timeout=timeout)

    def wait_ready(self, host: dict) -> None:
        # 只重试无副作用的探测，避免重复执行结果未知的部署命令。
        for attempt in range(3):
            try:
                self.run(host, ["true"])
                return
            except perf.BenchmarkError:
                if attempt == 2:
                    raise
                print(f"SSH {host['public_ip']} not ready; retry {attempt + 1}/2 in 10s", file=sys.stderr, flush=True)
                time.sleep(10)

    def upload(self, host: dict, archive: Path, destination: str) -> None:
        with archive.open("rb") as source:
            # 通过 SSH 流式传输并解包，归档无需先完整复制到远端磁盘。
            self.run(host, ["tar", "-xzf", "-", "-C", destination], stdin=source)

    def download(self, host: dict, source: str, destination: Path) -> None:
        # 只下载已经打包的单个归档，避免逐文件传输的往返开销。
        address = host["private_ip" if self.private else "public_ip"]
        command([
            "scp", *self.options,
            f"ubuntu@{address}:{source}", str(destination),
        ], timeout=None)


def create(args) -> None:
    """保存幂等请求，启动 n+1 台实例，并在等待就绪前持久化精确实例 ID。"""
    if args.nodes < 2:
        raise ValueError("at least two validators are required")
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "hosts.json").exists():
        raise ValueError("hosts.json already exists; use refresh instead of creating another fleet")
    # 读取子网实际所属地域内的 AZ/VPC，记录统一放置位置。
    subnet = aws(AWS_SETTINGS["region"], args.profile, "ec2", "describe-subnets", "--subnet-ids", args.subnet_id)["Subnets"][0]
    # 读取 AMI 的根卷设备名；可用性和实例兼容性由 EC2 创建请求检查。
    image = aws(AWS_SETTINGS["region"], args.profile, "ec2", "describe-images", "--image-ids", args.ami_id)["Images"][0]
    request_path = root / "launch-request.json"
    old = read_json(request_path) if request_path.exists() else None
    # 创建响应丢失时复用已落盘的 token 和完整请求，避免重试启动第二批收费实例。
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
    # 先保存完整幂等请求；网络失败后的重试继续使用同一个 ClientToken。
    write_json(request_path, request)
    # 一次启动 n+1 台机器，返回的精确实例集合决定控制器与验证节点角色。
    result = aws(AWS_SETTINGS["region"], args.profile, "ec2", "run-instances", "--cli-input-json", "file://" + str(request_path))
    # 保留 AWS 原始响应；实例数量异常时仍可据此查明实际创建结果。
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
    # 等待前保存精确实例 ID，超时后仍可回收。
    write_json(root / "hosts.json", hosts)
    # 实例 ID 已落盘后再等待健康检查；等待超时仍可按记录回收。
    aws(AWS_SETTINGS["region"], args.profile, "ec2", "wait", "instance-status-ok", "--instance-ids", *ids, timeout=900)
    # 健康检查通过后补齐实际地址，供公网部署和控制器私网运行使用。
    refresh(args.output / "hosts.json", args.profile)
    print(root / "hosts.json")


def refresh(path: Path, profile: str | None) -> None:
    """仅刷新已记录实例的地址；实例角色和委员会编号保持不变。"""
    hosts = read_json(path)
    machines = [hosts["controller"], *hosts["nodes"]]
    ids = [host["instance_id"] for host in machines]
    # 只查询拓扑中记录的实例并更新地址。
    response = aws(hosts["region"], profile, "ec2", "describe-instances", "--instance-ids", *ids)
    instances = {item["InstanceId"]: item for reservation in response["Reservations"] for item in reservation["Instances"]}
    for host in machines:
        item = instances[host["instance_id"]]
        host.update(private_ip=item["PrivateIpAddress"], public_ip=item.get("PublicIpAddress", ""))
    write_json(path, hosts)


def terminate(args) -> None:
    # 创建阶段可能还没有 IP：回收依赖记录的实例 ID 和逐实例标签校验，不扫描地域。
    hosts = read_json(args.hosts)
    ids = [host["instance_id"] for host in [hosts["controller"], *hosts["nodes"]]]
    # 删除前重新查询精确实例集合并逐一核对 Experiment 标签。
    response = aws(hosts["region"], args.profile, "ec2", "describe-instances", "--instance-ids", *ids)
    instances = [item for reservation in response["Reservations"] for item in reservation["Instances"]]
    if {item["InstanceId"] for item in instances} != set(ids):
        raise ValueError("AWS returned an incomplete instance set")
    for item in instances:
        tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
        if tags.get("Experiment") != hosts["experiment_id"]:
            raise ValueError("refusing termination: instance Experiment tag mismatch")
    # 仅终止已通过归属校验的记录实例，并保存 AWS 回收响应。
    write_json(args.hosts.parent / "termination.json", aws(
        hosts["region"], args.profile, "ec2", "terminate-instances", "--instance-ids", *ids,
    ))


def archive_files(path: Path, files: list[tuple[Path, str]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for source, destination in files:
            archive.add(source, arcname=destination, recursive=False)


def build(args) -> None:
    """在 Linux 构建并复制 AWS 优化节点二进制，编译输出写入日志。"""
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
    """分别打包控制器工具和验证节点二进制。"""
    binary = args.node_binary.resolve()
    bundle = args.hosts.parent / "controller.tar.gz"
    # 控制器用 node 生成 genesis、Python 签名负载；验证机仅需 node。
    sources = list((perf.ROOT / "scripts/common").glob("*.py")) + [Path(__file__).resolve()]
    sources += [perf.ROOT / "src/consensus/registry/Cargo.toml"]
    for name in perf.PROTOCOLS:
        sources += [perf.ROOT / f"src/consensus/{name}/experiment.json", perf.ROOT / f"manifests/{name}.json"]
    # 控制器携带拓扑和生成负载所需工具，保留仓库相对路径。
    archive_files(bundle, [(source, source.relative_to(perf.ROOT).as_posix()) for source in sources] + [
        (binary, "bin/guppy-node"),
        (args.hosts.resolve(), "hosts.json"),
    ])
    node_bundle = args.hosts.parent / "validator.tar.gz"
    # 验证机归档仅携带节点二进制；各 case 的身份与配置在运行时单独上传。
    archive_files(node_bundle, [(binary, "bin/guppy-node")])
    return bundle, node_bundle


def install_machine(host: dict, ssh: SSH, root: str, archive: Path, *, resume: bool = False) -> None:
    """安装依赖、同步时钟并上传该角色的文件。"""
    ssh.wait_ready(host)
    directory = shlex.quote(root)
    marker = shlex.quote(root + "/.deployment-started")
    prepare = f"mkdir {directory}\ntouch {marker}"
    if resume:
        # 只允许继续本脚本标记的安装目录；不接管其他已有目录。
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
    # 依赖安装和时钟同步成功后，上传该机器角色对应的归档。
    ssh.upload(host, archive, root)
    # 设置节点执行权限，配置检查在各 case 上传后执行。
    ssh.run(host, ["chmod", "755", root + "/bin/guppy-node"])


def configure_controller(hosts: dict, ssh: SSH) -> None:
    """准备负载生成环境和独立 SSH 身份，再向验证机分发控制器公钥。"""
    controller = hosts["controller"]
    root = hosts["remote_root"]
    # 在控制器创建签名依赖环境和独立 SSH 身份，供后续私网操作验证机。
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
    # 分发控制器现场生成的公钥，操作者的 EC2 私钥不进入服务器归档。
    authorize_controller = (
        "mkdir -p ~/.ssh\nchmod 700 ~/.ssh\n"
        f"grep -qxF -- {shlex.quote(public)} ~/.ssh/authorized_keys || "
        f"printf '%s\\n' {shlex.quote(public)} >> ~/.ssh/authorized_keys\n"
        "chmod 600 ~/.ssh/authorized_keys\n"
    )
    # 等待全部验证机完成授权，之后控制器才能完整管理整个委员会。
    parallel(lambda host: ssh.script(host, authorize_controller), hosts["nodes"])


def deploy(args) -> None:
    """按打包、逐机安装、控制器配置三阶段部署；保留每台机器的失败现场。"""
    hosts = load_hosts(args.hosts)
    # 部署使用操作者私钥和公网地址，控制器运行阶段另用现场生成的身份。
    ssh = SSH(args.ssh_key)
    root = hosts["remote_root"]
    resume = getattr(args, "resume", False)
    digest = None
    if resume:
        with args.node_binary.open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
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
    # 等待所有机器完成部署，任何机器失败都会阻止进入控制器配置阶段。
    parallel(install, machines)
    configure_controller(hosts, ssh)
    controller = hosts["controller"]
    print(f"controller: ubuntu@{controller['public_ip']}\nworkspace: {root}")


class RemoteCluster:
    """管理一个 case 的文件、服务和采样器；EC2 创建与回收由独立命令负责。"""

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
        # 退出上下文时回收本 case 服务；收集清理失败，不覆盖原始实验异常。
        errors = self.stop()
        if errors:
            try:
                write_json(self.layout.root / "cleanup-errors.json", errors)
            except Exception as error:
                errors.append(f"cleanup-errors.json: {error}")
            detail = "remote cleanup failed: " + "; ".join(errors)
            if exc is None:
                raise perf.BenchmarkError(detail)
            # 落盘失败时仍保留原始异常及清理诊断，不能让记录错误覆盖实验失败原因。
            exc.add_note(detail)

    def start(self, timeout: float) -> None:
        """先上传并检查节点配置，再启动服务，最后等待全节点与全部对等连接就绪。"""
        # 启动前完成全节点上传和配置检查，防止部分节点带错误输入进入测量。
        parallel(self._upload_node, self.hosts["nodes"])
        self.controller_log = (self.layout.root / "resources-controller.csv").open("wb")
        # 独立采样控制器进程资源，用于观察负载发送器是否成为实验瓶颈。
        self.controller_monitor = subprocess.Popen(
            [sys.executable, "-u", "-c", RESOURCE_SCRIPT, str(os.getpid())],
            stdout=self.controller_log,
        )
        # 在并发启动之前记录所有专属 unit；部分启动成功时退出路径也能尝试逐个停止。
        self.units = [(host, f"{self.unit}-n{host['node_id']}") for host in self.hosts["nodes"]]
        write_json(self.layout.root / "remote-services.json", {str(host["node_id"]): unit for host, unit in self.units})

        # 并发启动已登记的节点与采样服务；部分成功时退出路径仍知道全部 unit 名。
        parallel(self._launch_node, self.units)
        # 所有节点及全部对等连接就绪后，才允许测量流程发送负载。
        self._wait_ready(timeout)

    def _upload_node(self, host: dict) -> None:
        """上传该节点的私有身份和共同 genesis，由节点检查配置并记录预检信息。"""
        node = host["node_id"]
        source = self.layout.root / f"node-{node}"
        archive = self.layout.root / f"upload-node-{node}.tar.gz"
        files = [(self.layout.root / "trusted-genesis.borsh", "trusted-genesis.borsh")]
        files += [
            (file, file.relative_to(self.layout.root).as_posix())
            for file in source.rglob("*") if file.is_file()
        ]
        # 每台机器只打包自己的私有身份与配置，以及全体共享的 genesis。
        archive_files(archive, files)
        parent = shlex.quote(self.hosts["remote_root"] + "/experiments")
        # 创建权限受限的新 case 目录；同名目录已存在时失败，避免覆盖实验现场。
        self.ssh.script(host, f"umask 077\nmkdir -p {parent}\nmkdir {shlex.quote(self.remote)}\n")
        # 向独立 case 目录传送节点输入，上传完成后再删除本地临时归档。
        self.ssh.upload(host, archive, self.remote)
        archive.unlink()
        root = self.remote + f"/node-{node}"
        remote_binary = self.hosts["remote_root"] + "/bin/guppy-node"
        # 实际节点检查配置/身份/genesis，成功后在同一连接采集时钟状态。
        evidence = self.ssh.script(host, shlex.join([
            remote_binary, "--config", root + "/node.toml", "--check-config",
        ]) + "\n" + CLOCK_SCRIPT)
        write_json(self.layout.root / f"preflight-node-{node}.json", {"host": host, "output": evidence})

    def _launch_node(self, item: tuple[dict, str]) -> None:
        """使用 start 已记录的专属 unit 名，启动验证节点及其独立资源采样服务。"""
        host, unit = item
        root = self.remote + f"/node-{host['node_id']}"
        # 用本 case 专属 systemd unit 启动节点，并以整个进程组作为停止边界。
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
        # 节点启动、获取 PID、启动采样器在同一连接完成；失败由 case 退出路径清理。
        self.ssh.script(host, (
            shlex.join(launch) + "\n"
            f"pid=$(systemctl show {shlex.quote(unit)} --property=MainPID --value)\n"
            '[ "$pid" -gt 0 ]\n'
            + shlex.join(sampler) + ' "$pid"\n'
        ))

    def _wait_ready(self, timeout: float) -> None:
        """就绪要求全节点建立全部对等连接，不能只检查 HTTP 接口可访问。"""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            # 先检查节点及采样器存活，避免把进程退出误判为单纯的就绪延迟。
            self.ensure_alive()
            try:
                # 读取全部 API 状态，结合时钟类型和对等连接数判定就绪。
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
            # is-active 的成功退出码只保证至少一个 unit 活跃，不能代替逐项状态检查。
            if states != ["active", "active"]:
                raise perf.BenchmarkError(f"{unit} validator/resource state: {states}")
        # 逐节点检查验证服务和采样服务；任何一项退出都使测量失败。
        parallel(check, self.units)
        self.last_check = time.monotonic()

    def stop(self) -> list[str]:
        """先导出进程内样本，再尽力停止每个服务；诊断错误只累积、不短路清理。"""
        errors = []
        # 先导出仍在内存中的 Performance 样本，节点退出后这些数据不再可取。
        self._export_samples(errors)
        # 关闭本地采样子进程和文件；失败只记录，继续清理远端。
        self._stop_controller_sampler(errors)
        if self.units:
            # 全节点样本导出结束后并行收尾；每台机器内部仍先记录状态再停止。
            parallel(lambda item: self._stop_node(*item, errors), self.units)
        # 所有服务清理尝试结束后，汇总已取回的资源记录。
        self._aggregate_resources(errors)
        return errors

    def _export_samples(self, errors: list[str]) -> None:
        def export(item):
            index, endpoint = item
            try:
                # 先读取保留窗口边界，确定该节点目前可导出的样本序列范围。
                final = perf.json_get(endpoint + "/performance/samples?after_sequence=0&limit=0", 5)
                first = max(0, int(final["retention_floor_sequence"]) - 1)
                last = int(final["current_sequence"])
                # 按序列范围分页取回原始样本，保留测量窗口以外的诊断证据。
                samples = perf.fetch_samples(endpoint, first, last, 5)
                write_json(self.layout.root / f"raw-node-{index}.json", {"final": final, "samples": samples})
            except Exception as error:
                errors.append(f"raw-node-{index}: {error}")
                # 诊断写入也可能失败；只累积错误，继续回收采样器和每个节点的服务。
                try:
                    write_json(self.layout.root / f"raw-node-{index}-error.json", {"error": str(error)})
                except Exception as diagnostic_error:
                    errors.append(f"raw-node-{index}-error.json: {diagnostic_error}")

        # 并行导出，但全部导出尝试完成前不能停止任何验证节点。
        if self.layout.endpoints:
            parallel(export, list(enumerate(self.layout.endpoints, 1)))

    def _stop_controller_sampler(self, errors: list[str]) -> None:
        """超时后强制停止采样器；停止或关闭日志失败也不阻断远端服务回收。"""
        if self.controller_monitor is not None:
            try:
                try:
                    # 先请求终止并等待退出，确认采样子进程已回收后再关闭日志。
                    self.controller_monitor.terminate()
                    self.controller_monitor.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    # 正常退出超时后强制回收，避免采样子进程遗留。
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
        """一次连接完成该节点的全部收尾，逐文件写入失败不影响其他产物。"""
        node = host["node_id"]
        try:
            result = json.loads(self.ssh.run(host, [
                "python3", "-c", NODE_STOP_SCRIPT, unit, self.remote + f"/node-{node}",
            ], timeout=300))
        except Exception as error:
            errors.append(f"{unit} cleanup: {error}")
            # 批量响应丢失时不能假定服务已停；分别尝试两个 stop，仍互不短路。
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
        """汇总各机 CSV；将读取或写入失败交还清理错误列表，供退出路径统一报告。"""
        try:
            rows = []
            for path in sorted(self.layout.root.glob("resources-*.csv")):
                rows.extend({"host": path.stem.removeprefix("resources-"), **row} for row in read_csv(path))
            write_csv(self.layout.root / "resources.csv", rows)
        except Exception as error:
            errors.append(f"resource aggregation: {error}")


def timing_reports(protocol: str, count: int) -> dict:
    """按协议预设自动生成逐节点声明；这些值是实验假设，不是实测结果。"""
    return {
        node: perf.setup.protocol_timing_report(perf.PROTOCOLS[protocol])
        for node in range(1, count + 1)
    }


def write_diagnostic_json(path: Path, value, failure: BaseException | None) -> None:
    """诊断写入失败时保留既有异常；没有原始异常时正常报告写入失败。"""
    try:
        write_json(path, value)
    except Exception as diagnostic_error:
        if failure is None:
            raise
        failure.add_note(f"{path.name}: {diagnostic_error}")


def execute_schedule(
    args: argparse.Namespace, benchmark: argparse.Namespace, hosts: dict,
    binary: Path, ssh: SSH, schedule: list[tuple[int, int, str]],
) -> None:
    """逐项执行已保存的实验顺序，每项成功才更新 CSV；失败即停止，不隐式重试。"""
    output = args.results.resolve()
    summaries, blocks, timeline = [], [], []
    factory = lambda layout, _: RemoteCluster(layout, hosts, ssh, mode=benchmark.mode)
    for size, repeat, protocol in schedule:
        name = f"{protocol}-b{size}-r{repeat}-{uuid.uuid4().hex[:8]}"
        root = output / "cases" / name
        print(f"running {name}", flush=True)
        try:
            # 每个新 case 自动生成带当前时间的预设声明，随逐节点配置保存和上传。
            reports = timing_reports(protocol, len(hosts["nodes"]))
            # 每台验证机使用独立预算；等待全部节点，不能套用单机进程数的 CPU 分配。
            summary, case_blocks, case_timeline = perf.run_case(
                benchmark, binary, protocol, benchmark.sleep_bound, size, repeat, name, root, 1,
                cluster_factory=factory, require_all_nodes=True,
                preparation={
                    "node_addresses": [node["private_ip"] for node in hosts["nodes"]],
                    "worker_budget": (3, 2), "timing_reports": reports,
                },
            )
        except Exception as error:
            # 保存失败位置；诊断写入失败附加到原异常，不掩盖实验失败。
            write_diagnostic_json(output / "failures.json", [
                {"case": name, "error": str(error), "artifacts": str(root)},
            ], error)
            raise
        summaries.append(summary)
        blocks += case_blocks
        timeline += case_timeline
        artifacts = [
            ("summary.csv", summaries), ("aggregate.csv", perf.aggregate(summaries)),
            ("blocks.csv", blocks), ("timeline.csv", timeline),
        ]
        for path, rows in artifacts:
            write_csv(output / path, rows)


def run(args, arguments: list[str]) -> None:
    """读取拓扑，冻结实验顺序，执行矩阵并记录整个系列的状态。"""
    # 读取拓扑并确保控制器与验证节点使用独立机器。
    hosts = load_hosts(args.hosts)
    if platform.system() != "Linux":
        raise ValueError("run must execute on the Linux controller")
    # 解析共享测量参数，并确保委员会规模来自已记录的验证节点集合。
    benchmark, protocols, sizes = parse_remote_benchmark(arguments, len(hosts["nodes"]))
    # 只定位并检查已部署二进制，运行阶段不隐式重新编译。
    binary = perf.performance_binary(True, benchmark.node_binary, mode=benchmark.mode)
    # 检查冻结协议目录与当前元数据一致，拒绝使用不匹配的公共契约。
    perf.validate_manifests()
    # 实验期间由控制器通过 VPC 私网管理节点，使用独立控制器身份。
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
    # 执行前保存实际顺序和 RUNNING 状态，即使中途失败也保留系列实验输入。
    write_json(output / "metadata.json", metadata)
    failure = None
    try:
        # 按冻结顺序执行，每个有效 case 才更新汇总，首个失败终止系列。
        execute_schedule(args, benchmark, hosts, binary, ssh, schedule)
        metadata["status"] = "COMPLETE"
    except BaseException as error:
        failure = error
        metadata.update(status="FAILED", error=str(error))
        raise
    finally:
        metadata["ended_at"] = datetime.now(timezone.utc).isoformat()
        # 无论成功失败都记录结束状态；已有异常时保留其作为主要失败原因。
        write_diagnostic_json(output / "metadata.json", metadata, failure)


def job_status(job: dict, ssh: SSH) -> dict:
    """退出码文件代表实验及清理已完成；缺失时查询 systemd，识别启动失败。"""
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
    """只收集已结束任务；先远端打包，再下载、受限解包并发布本地目录。"""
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
    # 归档位于任务目录之外，避免归档包含自身；打包失败不替换此前完整归档。
    try:
        ssh.script(job["controller"], (
            shlex.join(["tar", "-czf", partial, "-C", remote, "."]) + "\n"
            + shlex.join(["mv", partial, archive]) + "\n"
        ), timeout=None)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="guppy-collect-", dir=output.parent) as temporary:
            staging = Path(temporary)
            downloaded = staging / "results.tar.gz"
            # 下载和解包均在临时目录进行；中断后可用同一 job 重新收集。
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
    """提交后台控制器任务；默认等待并收集，断线后用本地 job 记录重新连接。"""
    hosts = load_hosts(args.hosts)
    # 提交前复用 benchmark 参数检查，不让错误参数变成后台失败任务。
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
    # 在远端动作之前独占保存任务位置；未知提交结果时只查询，不重新启动实验。
    with job_path.open("x", encoding="utf-8") as target:
        json.dump(job, target, indent=2)
    invocation = [
        root + "/.venv/bin/python", "-u", root + "/scripts/aws_experiment.py", "run",
        "--hosts", root + "/hosts.json", "--results", remote + "/results", *arguments,
    ]
    # bash 等待 Python 完成所有退出清理，再原子发布退出码，成功和失败均保留日志。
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
    # 实验失败也先打包收集诊断；连接失败则保留 job，稍后独立查询/收集。
    collect(argparse.Namespace(job=job_path, ssh_key=args.ssh_key, results=output), wait=True)


def experiment(args, arguments: list[str]) -> None:
    """构建、创建、部署、运行；同步成功收集后回收实例，失败或分离运行保留现场。"""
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
    # 提供已构建目录时也先确认产物可读，避免创建后才发现本地文件缺失。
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
        # 指定 SSH 密钥时自动操作控制器；控制器内部执行不再传密钥，避免递归提交。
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
        # 地址刷新只更新已记录实例，不创建或重新分配机器角色。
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
