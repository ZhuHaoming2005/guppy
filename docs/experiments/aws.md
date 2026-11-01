# AWS performance experiment

For local demos and benchmarks, see [local experiments](local.md).
Run the [verification matrix](../../AGENTS.md#verification) before packaging.

Five validators and one separate controller share a subnet/AZ and the
`guppy-cluster` Cluster Placement Group in `us-west-2`.
Use On-Demand `m5.xlarge`, an official Ubuntu 24.04 x86_64 AMI, and 30 GiB gp3
roots (3,000 IOPS, 125 MiB/s). Node 1 receives load; peer/API traffic uses private
IPv4. The controller is outside the committee. Performance mode uses
process-local SQLite. This is a research experiment, not a production deployment.

## Prepare

The management machine needs Python 3.12+, `cryptography`, AWS CLI v2 with a
temporary-credential profile, and OpenSSH. Linux compilation needs x86_64
Ubuntu 24.04 and Rust 1.99+. Supply an existing subnet with an internet gateway,
SSH key pair, and a security group used only by this fleet:

| Traffic | Allowed source |
|---|---|
| TCP 22 | Operator public IP `/32` and the experiment security group |
| TCP 28000 / 29000 | Experiment security group |
| Outbound | Package installation and experiment traffic |

Ensure quota for 24 Standard On-Demand vCPUs. First connections record host keys
with `accept-new`; changed keys are rejected. Peer transport uses mTLS. The
operator's private key and AWS credentials stay on the management machine.

Create the placement group once before `create` or `experiment`, using the same
AWS profile as the experiment:

```bash
aws ec2 create-placement-group --region us-west-2 \
  --group-name guppy-cluster --strategy cluster
```

The script launches all n+1 instances together into this existing group and
records its name in `hosts.json`. It does not create/delete the group or move
existing instances. Use a fresh output directory for this launch configuration;
saved launch requests are immutable. A capacity failure is reported without
falling back to instances outside the group.

```bash
python3 -m venv out/aws-tools
source out/aws-tools/bin/activate
pip install cryptography
cargo fetch --locked
```

## Pilot, then formal run

Replace the AWS IDs and key path. This command builds before creating the fleet,
deploys once and submits a short pilot for both protocols. Use `--detach` to
retain the fleet for the formal run, then collect the pilot results:

```bash
python scripts/aws_experiment.py experiment \
  --profile research --ssh-key ~/.ssh/guppy-research \
  --ami-id ami-REPLACE --subnet-id subnet-REPLACE \
  --security-group-id sg-REPLACE --key-name guppy-research \
  --nodes 5 --output out/aws-study --detach \
  --protocol all --block-sizes 100 --repeats 1 \
  --warmup-blocks 10 --measure-blocks 20

python scripts/aws_experiment.py collect \
  --job out/aws-study/job.json --ssh-key ~/.ssh/guppy-research
```

Without `--detach`, `experiment` waits for completion and successful collection,
then requests termination of the recorded controller and validators. Failures
retain the fleet for diagnosis and manual cleanup. Detached runs require manual
cleanup even after `collect`; wait until the pilot finishes before collecting.

Outputs under `out/aws-study` are `build/`, `fleet/`, `job.json`, `results.tar.gz`
and `results/`. To compile separately and reuse the build, run
`build --output out/aws-build`, then supply `--build-dir out/aws-build` to
`experiment`. The latter works from Windows too; without it, use Linux.
For a manual deployment, select the executable with `deploy --node-binary`.
Remote `run` uses the binary deployed to the controller and all validators.
Builds use locked/offline `aws-performance` commands and keep compiler logs.
This profile inherits release optimization, enables fat LTO, and uses one codegen
unit in both Performance and Debug builds. Use an x86_64 Linux build host whose
native dependency instructions are compatible with the fleet. Fleet measurements
are required before claiming a speedup. Deployment uses the node binary directly;
Python generates and signs the load.
The default is `--mode performance`. For diagnostics, append `--mode debug` to
`experiment`, or compile with `build --mode debug` and pass `--mode debug` to
`run`. Both protocol presets use Δ = 2 seconds (Guppy slots: 4 seconds;
Goldfish slots: 8 seconds). The default measurement target is 50 committed blocks
with a 600-second deadline for each warmup or measurement phase; `--phase-timeout`
overrides it. The deadline detects insufficient progress; it does not guarantee
completion.
Switching modes requires rebuilding and deploying the corresponding binary;
the controller records the mode in configuration and case results.

Before the formal run, repeat pilots at the largest block capacity with one/two
`--load-workers`, and freeze the worker count after checking load supply. Reuse
the deployed fleet with `run`; each case still uses fresh state. Signing and JSON
encoding finish before validators start. Prepared-load exhaustion invalidates
a case; increase `--reserve-blocks` if needed.

```bash
python scripts/aws_experiment.py run \
  --hosts out/aws-study/fleet/hosts.json --ssh-key ~/.ssh/guppy-research \
  --results out/formal --detach
```

| Formal default | Value |
|---|---|
| Protocols / repeats | Guppy and Goldfish / one repeat |
| Committee / declared f / declared s | 5 / 1 / 1; actual faults and sleepers are zero |
| Block capacities / transaction size | 100, 500, 1000 / 250 bytes |
| Pending capacity / request batch | 8 blocks / one block |
| Warmup / measurement | 10 / 50 commits |
| Protocol Δ / Guppy slot / Goldfish slot | 2 / 4 / 8 seconds |
| Startup / phase deadline | 120 / 600 seconds |
| Validator execution/runtime workers | 3 / 2 per machine |

Cases run in repeat → block capacity → protocol order, preserving the
configured capacity and protocol order and saving it in metadata. Protocol
timing, confirmation and lottery parameters come from protocol-owned presets.
Local and AWS runs share the `--block-sizes` list and its default
`100 500 1000`. Other measurement options use the shared benchmark parser;
remote public/P2P ports are actual listeners, without local node-ID offsets. Use `--help` for
individual `build`, `create`, `deploy`, `refresh`, `run` and `terminate` commands.

## Reconnect and collect

A systemd service runs the controller experiment independently of SSH. The
management command normally waits and collects automatically; `--detach`
returns after submission. The job record is saved before submission:
`out/aws-study/job.json` for `experiment`, or `out/formal.job.json` for the run
above (`run --job PATH` overrides it). If submission disconnects, query that
record instead of submitting another experiment.

```bash
python scripts/aws_experiment.py status \
  --job out/formal.job.json --ssh-key ~/.ssh/guppy-research
python scripts/aws_experiment.py collect \
  --job out/formal.job.json --ssh-key ~/.ssh/guppy-research
```

Status is RUNNING, COMPLETE, FAILED or UNKNOWN. Collection requires COMPLETE or
FAILED: package the remote task directory, download one tar.gz, extract with
Python's data filter in a temporary directory, then publish the destination.
`out/formal/` contains `controller.log`, `results/`, the job script and exit code;
`out/formal.tar.gz` retains the archive. Failed experiments still collect
diagnostics and return an error. Failed packing, transfer or extraction can be
retried with the same job record. Existing result directories are preserved;
use `collect --results NEW_PATH` for another copy. Remote artifacts remain intact.

## Measurement and evidence

All five validators must become ready, establish four peers and complete the
window. Its end is the exact Nth authoritative commit on each process's
monotonic clock. TPS is the median of the four non-ingress validators, including
the average of the two middle values; replica TPS values are never summed.
`reference_node` is the actual node closest to that median, with its own rate,
duration and counts reported separately. Latency is same-node SLOT_START to
local fast confirmation for Goldfish or ledger commit return for Guppy,
not client receipt latency.

Validity requires 98% full blocks, 99% latency coverage,
no overwritten samples, and a contiguous common committed prefix with overlapping
measured heights. Missing data or conflicting block IDs invalidate a case.
Resident pending transaction counts are diagnostic and do not establish
executable supply relative to a proposal's parent.
Report individual repeats plus mean/standard deviation; blocks in one run are
not independent repeats. With 50 measured blocks, 98% full blocks allows one
partial block and p99 is effectively the maximum; pass `--measure-blocks 100`
(and a longer `--phase-timeout`) when tail latency is a reported result.

Timing files are generated automatically per case/node from protocol presets
and a current timestamp. These are declarations, not measured AWS delay/clock
bounds. Deployment waits for chrony convergence using Amazon Time Sync
`169.254.169.123`; each case records current chrony status. Identities/TLS
material are deterministic test credentials; each machine gets only its own
node secrets. Every uploaded configuration is checked before node startup.

Results contain metadata, the schedule, summary/aggregate/blocks/timeline CSVs,
and per-case samples, chain agreement, readiness, service states, console logs
and resource CSVs. Resource data includes process/host CPU, RSS and network
counters; CPU percentages use local monotonic elapsed time and can exceed 100%
for a process using several vCPUs. Each sample also records the cumulative ENA
`bw_in/bw_out/pps/conntrack/linklocal_allowance_exceeded` counters from
`ethtool -S`; a nonzero increase during a case means AWS shaped that instance's
network traffic. Missing counters and failed queries remain blank; zero means
the counter was read and its value was zero. UTC labels do not establish
cross-node timing.

The Linux controller reuses SSH connections, batches each node's launch and
cleanup, and exports all retained samples before stopping any validator.
Cleanup then runs across nodes in parallel; individual command or diagnostic
write failures do not skip other service stops. A case failure ends the series
without automatic retries. Use a new result directory for a new series and
report failed attempts. Reconnection does not restore a crashed controller;
`remote-services.json` identifies validator services left by a killed controller.

## Recover and terminate

`create` saves an idempotent request, then exact instance IDs before waiting.
An unknown launch outcome can reuse the same create arguments/output while no
hosts file exists. If IDs are already recorded, refresh addresses instead:

```bash
python scripts/aws_experiment.py refresh \
  --hosts out/aws-study/fleet/hosts.json --profile research
```

A partial deployment keeps per-host `deployment-*.json` diagnostics and the fleet.
After fixing the failure, repeat the same `experiment` command with the same
`--output` and measurement arguments. It reuses the built binary and recorded
instances, refreshes their addresses, verifies and skips READY hosts, and continues
unfinished installations in directories marked by the script. Existing unmarked
directories are rejected and ledger data is preserved. Controller setup reuses its
SSH identity and does not duplicate authorized keys. The saved deployment plan
rejects changes to the binary, instance set or remote directory; the experiment
plan rejects changes to measurement parameters.

If `job.json` already exists, `experiment` never submits another job: an attached
invocation waits and collects, while `--detach` reports status. UNKNOWN submission
outcomes require inspection; failed experiments retain diagnostics and are not
automatically rerun. Already collected results are preserved. Host-key conflicts
still require identity verification and correction on the SSH client before retrying.
Standalone `deploy` retains its exclusive-directory behavior. For a new experiment
or different parameters, use a fresh output directory.

For detached, failed or separately managed runs, check downloaded results and
explicitly terminate the recorded instances:

```bash
python scripts/aws_experiment.py terminate \
  --hosts out/aws-study/fleet/hosts.json --profile research
```

Termination verifies every recorded instance's Experiment tag and targets only
those IDs. Root volumes are deleted on termination, so collect first. Process
measurements and common-prefix checks are not durability evidence or safety proofs.

## References

- [EC2 specifications and quotas](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html), [quota details](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-resource-limits.html)
- [RunInstances](https://docs.aws.amazon.com/cli/latest/reference/ec2/run-instances.html), [security groups](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
- [Amazon Time Sync](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html), [temporary credentials](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)
- [OpenSSH](https://man.openbsd.org/ssh_config), [systemd-run](https://manpages.ubuntu.com/manpages/noble/man1/systemd-run.1.html)
