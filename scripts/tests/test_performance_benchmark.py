import io
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

from common import artifact_io, performance as benchmark
import performance_benchmark as runner


class PerformanceBenchmarkTests(unittest.TestCase):

    def test_mixed_committees_bound_ingress_and_local_ports(self) -> None:
        arguments = ["--protocol", "all", "--ingress-node", "4", "--base-public-port", "65530"]
        protocols, sizes = benchmark.validate_args(benchmark.parse_args(arguments))
        self.assertEqual(protocols, ["guppy", "goldfish"])
        self.assertEqual(sizes, [100, 500, 1000])
        for override, message in (
            (["--ingress-node", "5"], "outside a selected committee"),
            (["--base-public-port", "65531"], "outside the TCP range"),
            (["--base-p2p-port", "65529"], "port ranges overlap"),
        ):
            with self.subTest(override=override), self.assertRaisesRegex(benchmark.BenchmarkError, message):
                benchmark.validate_args(benchmark.parse_args([*arguments, *override]))

    def test_aggregation_keeps_debug_and_performance_measurements_separate(self) -> None:
        row = {
            "protocol": "guppy", "faults": 1, "sleep_bound": 0, "block_size": 100,
            "valid": True, "mode": "PERFORMANCE", "throughput_tps": 100,
            "latency_mean_ms": 1000, "latency_boundary": "SLOT_START",
            "latency_end_boundary": "AUTHORITATIVE_LEDGER_COMMIT_RETURNED",
        }
        results = benchmark.aggregate([row, row | {"mode": "DEBUG", "throughput_tps": 10}])
        self.assertEqual({item["mode"]: item["throughput_mean_tps"] for item in results}, {
            "PERFORMANCE": 100, "DEBUG": 10,
        })
        self.assertTrue(all(item["repeats"] == 1 for item in results))

    def test_measurement_modes_recompile_the_selected_feature(self) -> None:
        self.assertEqual(benchmark.parse_args([]).mode, "performance")
        self.assertEqual(benchmark.parse_args([]).phase_timeout, 600.0)
        self.assertEqual(benchmark.parse_args(["--phase-timeout", "30"]).phase_timeout, 30.0)
        self.assertEqual(benchmark.parse_args(["--mode", "debug"]).mode, "debug")
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "node"
            binary.touch()
            (binary.parent / "node-1").mkdir()
            for mode, feature in (("performance", "performance"), ("debug", "benchmark")):
                with self.subTest(mode=mode), patch.object(
                    benchmark, "run_checked", side_effect=["", f"--{mode}\nBenchmark metrics endpoint: /performance/samples"]
                ) as run:
                    self.assertEqual(benchmark.performance_binary(False, binary, mode=mode), binary)
                    self.assertEqual(run.call_args_list[0].args[0], [
                        "cargo", "build", "-p", "guppy-node", "--release", "--features",
                        feature, "--locked", "--offline",
                    ])
                with patch.object(benchmark, "run_checked", return_value="--performance" if mode == "debug" else "--debug"):
                    with self.assertRaisesRegex(benchmark.BenchmarkError, "rebuild"):
                        benchmark.performance_binary(True, binary, mode=mode)
                with patch.object(benchmark, "run_checked", return_value=f"--{mode}"):
                    with self.assertRaisesRegex(benchmark.BenchmarkError, "benchmark support"):
                        benchmark.performance_binary(True, binary, mode=mode)
                layout = benchmark.Layout(binary.parent, ["http://node"], 8, [])
                process = Mock()
                process.poll.return_value = None
                with patch.object(benchmark.subprocess, "Popen", return_value=process) as launch, patch.object(
                    benchmark, "snapshots_at", return_value=[{
                        "ready": True, "clock": "PROCESS_MONOTONIC", "established_peer_count": "0",
                    }]
                ), benchmark.Cluster(layout, binary, mode=mode) as cluster:
                    cluster.start(1)
                    self.assertEqual(launch.call_args.args[0][-1], f"--{mode}")

    def test_run_case_prefills_headroom_without_filling_retention_capacity(self) -> None:
        for protocol in benchmark.PROTOCOLS:
            for pending_blocks in (2, 8):
                with self.subTest(protocol=protocol, pending_blocks=pending_blocks):
                    args = benchmark.parse_args(["--pending-blocks", str(pending_blocks)])
                    capacity = benchmark.pending_pool_blocks(
                        protocol, args.faults, args.sleep_bound, 5000, pending_blocks, 5000,
                    ) * 5000
                    layout = benchmark.Layout(Path("unused"), ["node"], capacity, [])
                    configuration = benchmark.benchmark_configuration(args, [protocol], [5000])
                    self.assertEqual(configuration["prefill_transactions"]["5000"], pending_blocks * 5000)
                    with patch.object(benchmark, "validate_compiled_presets"), \
                         patch.object(benchmark, "prepare_case", return_value=layout), \
                         patch.object(benchmark, "PreparedLoad"), \
                         patch.object(benchmark, "Cluster"), \
                         patch.object(benchmark, "wait_until_primed", side_effect=RuntimeError("prefill reached")) as primed:
                        with self.assertRaisesRegex(RuntimeError, "prefill reached"):
                            benchmark.run_case(
                                args, Path("unused"), protocol, args.sleep_bound,
                                5000, 1, "case", Path("unused"), 1,
                            )
                    self.assertEqual(primed.call_args.args[1], pending_blocks * 5000)
                    self.assertLess(primed.call_args.args[1], layout.pending_capacity)

    def test_default_transaction_is_paper_aligned_250_bytes_and_signed(self) -> None:
        account = benchmark.accounts(bytes(range(32)), 1)[0]
        transaction = benchmark.TransactionStream(
            [account], benchmark.DEFAULT_TRANSACTION_BYTES
        ).build(1)[0]
        self.assertEqual(len(transaction), 250)
        expected = SCRIPTS.parent / "tests/fixtures/transactions/performance-transfer.hex"
        self.assertEqual(transaction, bytes.fromhex(expected.read_text()))
        unsigned = transaction[:-64]
        self.assertEqual(unsigned[:32], benchmark.CHAIN_ID)
        self.assertEqual(int.from_bytes(unsigned[128:132], "little"), 54)
        digest = benchmark.domain_hash("transaction/sign", unsigned)
        Ed25519PublicKey.from_public_bytes(account.public_key).verify(
            transaction[-64:], digest
        )

    def test_transaction_size_bounds_match_the_fixed_signature_layout(self) -> None:
        funded = benchmark.accounts(bytes(range(32)), 1)
        for size in (196, 250, 452):
            with self.subTest(size=size):
                transaction = benchmark.TransactionStream(funded, size).build(1)[0]
                self.assertEqual(len(transaction), size)
                self.assertEqual(int.from_bytes(transaction[128:132], "little"), size - 196)
        for size in (195, 453):
            with self.subTest(size=size), self.assertRaises(benchmark.BenchmarkError):
                benchmark.TransactionStream(funded, size)

    def test_spool_stores_complete_preencoded_http_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "load.bin"
            stream = benchmark.TransactionStream(
                benchmark.accounts(b"a" * 32, 2), benchmark.DEFAULT_TRANSACTION_BYTES
            )
            self.assertEqual(benchmark.write_spool(path, stream, 3, 2), 2)
            with path.open("rb") as source:
                first = benchmark.read_spool_record(source)
                second = benchmark.read_spool_record(source)
                self.assertIsNone(benchmark.read_spool_record(source))
            self.assertEqual(len(json.loads(first)["transactions"]), 2)
            self.assertEqual(len(json.loads(second)["transactions"]), 1)

    def test_spool_rejects_truncated_records(self) -> None:
        with self.assertRaisesRegex(benchmark.BenchmarkError, "truncated header"):
            benchmark.read_spool_record(io.BytesIO(b"\x00"))
        with self.assertRaisesRegex(benchmark.BenchmarkError, "truncated request"):
            benchmark.read_spool_record(
                io.BytesIO(benchmark.SPOOL_HEADER.pack(5) + b"abc")
            )

    def test_parallel_load_shards_fixed_accounts_without_repeated_nonce_batches(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            load = benchmark.PreparedLoad(
                Path(temporary),
                "http://127.0.0.1:1",
                benchmark.accounts(b"b" * 32, 8),
                workers=2,
                batch_size=8,
                transaction_bytes=250,
                transaction_count=16,
                timeout=1,
            )
            self.assertEqual([worker.batch_size for worker in load.workers], [4, 4])
            self.assertEqual(load.generated_transactions, 16)
            load.stop()

    def test_load_stop_signals_every_worker_before_join_and_preserves_failure(self) -> None:
        for primary in (None, RuntimeError("measurement failed")):
            with self.subTest(primary=primary), tempfile.TemporaryDirectory() as temporary:
                load = benchmark.PreparedLoad(
                    Path(temporary), "http://127.0.0.1:1", benchmark.accounts(b"b" * 32, 2),
                    2, 2, 250, 2, 1,
                )
                for worker in load.workers:
                    worker.thread = Mock()
                    worker.thread.is_alive.return_value = False
                    worker.thread.join.side_effect = lambda **kwargs: self.assertTrue(
                        all(item.stop_event.is_set() for item in load.workers)
                    )
                load.workers[0].error = benchmark.BenchmarkError("load failed", retryable=False)
                with self.assertRaises(type(primary) if primary is not None else benchmark.BenchmarkError) as raised:
                    with load:
                        if primary is not None:
                            raise primary
                for worker in load.workers:
                    worker.thread.join.assert_called_once()
                    self.assertFalse(worker.path.exists())
                if primary is not None:
                    self.assertIs(raised.exception, primary)
                    self.assertIn("load failed", primary.__notes__[0])
                else:
                    self.assertFalse(raised.exception.retryable)

    def test_sample_fetch_bounds_pages_and_keeps_integrity_checks(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        limits = []
        def page(url, timeout):
            query = parse_qs(urlsplit(url).query)
            after, limit = int(query["after_sequence"][0]), int(query["limit"][0])
            limits.append(limit)
            return {"samples": [{"sequence": str(i)} for i in range(after + 1, after + limit + 1)]}

        with patch.object(benchmark, "MAX_SAMPLE_PAGE", 3), patch.object(benchmark, "json_get", side_effect=page):
            samples = benchmark.fetch_samples("http://node", 10, 15, 1)
            self.assertEqual(benchmark.fetch_samples("http://node", 15, 15, 1), [])
        self.assertEqual(limits, [3, 2])
        self.assertEqual([item["sequence"] for item in samples], ["11", "12", "13", "14", "15"])
        for response, message in (({"samples_lost": True}, "overwritten"), ({"samples": []}, "stalled")):
            with self.subTest(response=response), patch.object(benchmark, "json_get", return_value=response):
                with self.assertRaisesRegex(benchmark.BenchmarkError, message):
                    benchmark.fetch_samples("http://node", 10, 15, 1)

    def test_case_funds_one_sender_per_block_position(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.object(
            benchmark, "accounts", side_effect=RuntimeError("stop after account count")
        ) as mocked_accounts:
            with self.assertRaisesRegex(RuntimeError, "stop after account count"):
                benchmark.prepare_case(
                    Path(temporary) / "case",
                    "guppy",
                    10,
                    0,
                    200,
                    250,
                    4,
                    200,
                    "seed",
                    28_000,
                    29_000,
                    Path("unused"),
                )
        self.assertEqual(mocked_accounts.call_args.args[1], 200)

    def test_block_sizes_are_explicit_ordered_and_bounded(self) -> None:
        self.assertEqual(benchmark.validate_args(benchmark.parse_args([]))[1], [100, 500, 1000])
        args = benchmark.parse_args(["--block-sizes", "1000", "100", "500"])
        self.assertEqual(benchmark.validate_args(args)[1], [1000, 100, 500])
        for sizes in ([], [0], [-1], [100, 100], [benchmark.MAX_BLOCK_TRANSACTIONS + 1]):
            with self.subTest(sizes=sizes), self.assertRaisesRegex(benchmark.BenchmarkError, "block sizes"):
                benchmark.validate_args(benchmark.parse_args([], defaults={"block_sizes": sizes}))
        for option in ("--min-block-txs", "--max-block-txs", "--step"):
            with self.subTest(option=option), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    benchmark.parse_args([option, "100"])
                self.assertEqual(error.exception.code, 2)

    def test_protocol_frame_budget_covers_blocks_and_rejects_u32_overflow(self) -> None:
        self.assertEqual(benchmark.protocol_payload_limit(1_048_576), 4_194_304)
        self.assertEqual(benchmark.protocol_payload_limit(3_145_728), 6_291_456)
        with self.assertRaisesRegex(benchmark.BenchmarkError, "exceeds u32"):
            benchmark.protocol_payload_limit(1 << 31)

    def test_large_blocks_use_bounded_request_batches(self) -> None:
        args = benchmark.parse_args(
            ["--block-sizes", "16000"]
        )
        _, sizes = benchmark.validate_args(args)
        self.assertEqual(sizes, [16_000])
        self.assertEqual(
            benchmark.transaction_batch_size(sizes[0], args.batch_size), 8_000
        )

    def test_case_failure_retries_before_stopping(self) -> None:
        calls = []

        def action(attempt: int):
            calls.append(attempt)
            if attempt == 1:
                raise benchmark.BenchmarkError("transient")
            return ({"valid": True}, [], [])

        result = benchmark.retry_case("case", 1, action)
        self.assertTrue(result[0]["valid"])
        self.assertEqual(calls, [1, 2])

        with self.assertRaisesRegex(benchmark.BenchmarkError, "persistent"):
            benchmark.retry_case(
                "case",
                1,
                lambda _: (_ for _ in ()).throw(
                    benchmark.BenchmarkError("persistent")
                ),
            )

    def test_retry_artifacts_never_overwrite_prior_attempts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            first, attempt = benchmark.next_case_root(output, "guppy-f1-s0-tx200-r1")
            self.assertEqual(attempt, 1)
            first.mkdir(parents=True)
            second, attempt = benchmark.next_case_root(output, "guppy-f1-s0-tx200-r1")
            self.assertEqual(attempt, 2)
            self.assertEqual(second.name, "guppy-f1-s0-tx200-r1-retry1")

    def test_invalid_submission_survives_worker_cleanup_without_retrying_case(self) -> None:
        for status, body in (
            (422, {"error": {"code": "INVALID_TRANSACTION"}}),
            (200, {"results": [{"http_status": 422}]}),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temporary:
                http = Mock()
                http.getresponse.return_value = Mock(
                    status=status, read=Mock(return_value=json.dumps(body).encode())
                )
                root = Path(temporary)

                def attempt(_):
                    with benchmark.PreparedLoad(
                        root, "http://127.0.0.1:1", benchmark.accounts(b"a" * 32, 1),
                        1, 1, 250, 1, 1,
                    ) as load:
                        load.start()
                        load.workers[0].thread.join(timeout=2)
                        self.assertFalse(load.workers[0].thread.is_alive())
                        load.check()

                action = Mock(side_effect=attempt)
                with patch.object(benchmark.BatchConnection, "_new", return_value=http):
                    with self.assertRaises(benchmark.BenchmarkError) as failure:
                        benchmark.retry_case("case", 2, action)
                self.assertFalse(failure.exception.retryable)
                action.assert_called_once_with(1)
                http.request.assert_called_once()
                self.assertFalse(list(root.glob("prepared-load-*.bin")))

    def test_load_backoff_preserves_batch_and_stops_without_counting_it(self) -> None:
        for stop_during_backoff in (False, True):
            with self.subTest(stopped=stop_during_backoff), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "load.bin"
                path.touch()
                worker = benchmark.LoadWorker(path, "http://127.0.0.1:1", 1000, 1)
                client = Mock()
                client.submit.side_effect = [False, False, False, False, True]
                payload = b"prepared batch"
                client.retry_payload = payload
                client.retry_items = 1000
                reads = 0

                def read_record(_):
                    nonlocal reads
                    reads += 1
                    if reads > 1:
                        worker.stop_event.set()
                    return payload

                def wait(_):
                    if stop_during_backoff:
                        worker.stop_event.set()
                    return stop_during_backoff

                with patch.object(benchmark, "BatchConnection", return_value=client), \
                     patch.object(benchmark, "read_spool_record", side_effect=read_record), \
                     patch.object(worker.stop_event, "wait", side_effect=wait) as waits:
                    worker.start()
                    worker.thread.join(timeout=2)
                    self.assertFalse(worker.thread.is_alive())
                    worker.check()
                self.assertEqual(worker.completed_transactions, 0 if stop_during_backoff else 1000)
                self.assertEqual(worker.retry_rounds, 1 if stop_during_backoff else 4)
                self.assertEqual(
                    [call.args[0] for call in waits.call_args_list],
                    [0.05] if stop_during_backoff else [0.05, 0.1, 0.2, 0.2],
                )
                for call in client.submit.call_args_list:
                    self.assertEqual(call.args, (payload, 1000))
                client.close.assert_called_once()

    def test_written_results_resume_only_valid_completed_cases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            valid = {
                "protocol": "guppy",
                "faults": 1,
                "sleep_bound": 0,
                "block_size": 200,
                "repeat": 1,
                "valid": True,
                "mode": "PERFORMANCE",
                "throughput_tps": 100,
                "latency_mean_ms": 10,
                "latency_boundary": "slot-start",
                "latency_end_boundary": "commit-return",
            }
            invalid = valid | {"repeat": 2, "valid": False}
            benchmark.write_results(
                output,
                [valid, invalid],
                [valid | {"block_id": "a"}, invalid | {"block_id": "b"}],
                [
                    {
                        "protocol": "guppy",
                        "block_size": 200,
                        "repeat": repeat,
                        "second": 0,
                    }
                    for repeat in (1, 2)
                ],
            )
            aggregate = benchmark.read_csv(output / "aggregate.csv")
            self.assertEqual(len(aggregate), 1)
            self.assertEqual(aggregate[0]["repeats"], "1")
            summaries, blocks, timeline, completed = benchmark.completed_results(output)
            self.assertEqual(len(summaries), 1)
            self.assertEqual(len(blocks), 1)
            self.assertEqual(len(timeline), 1)
            self.assertEqual(completed, {("guppy", 1, 0, 200, 1)})
            for missing in ("blocks.csv", "timeline.csv"):
                with self.subTest(missing=missing):
                    path = output / missing
                    saved = path.read_bytes()
                    path.unlink()
                    self.assertEqual(benchmark.completed_results(output), ([], [], [], set()))
                    path.write_bytes(saved)

    def test_interrupted_publication_preserves_only_previously_completed_cases(self) -> None:
        row = {
            "protocol": "guppy", "faults": 1, "sleep_bound": 0, "block_size": 200,
            "repeat": 1, "valid": True, "mode": "PERFORMANCE", "throughput_tps": 100,
            "latency_mean_ms": 10, "latency_boundary": "slot-start",
            "latency_end_boundary": "commit-return",
        }
        first_blocks = [row | {"block_id": "a"}]
        first_timeline = [{"protocol": "guppy", "block_size": 200, "repeat": 1, "second": 0}]
        for prior in (False, True):
            for interrupted in ("blocks.csv", "timeline.csv", "aggregate.csv", "summary.csv"):
                with self.subTest(prior=prior, interrupted=interrupted), tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary)
                    if prior:
                        benchmark.write_results(output, [row], first_blocks, first_timeline)

                    def write_until_failure(path, rows):
                        if path.name == interrupted:
                            raise OSError("publication interrupted")
                        artifact_io.write_csv(path, rows)

                    with patch.object(benchmark, "write_csv", side_effect=write_until_failure):
                        with self.assertRaisesRegex(OSError, "publication interrupted"):
                            benchmark.write_results(
                                output, [row, row | {"repeat": 2}],
                                first_blocks + [row | {"repeat": 2, "block_id": "b"}],
                                first_timeline + [first_timeline[0] | {"repeat": 2}],
                            )
                    summaries, blocks, timeline, completed = benchmark.completed_results(output)
                    self.assertEqual(completed, {benchmark.case_key(row)} if prior else set())
                    self.assertEqual((len(summaries), len(blocks), len(timeline)), (1, 1, 1) if prior else (0, 0, 0))

    def test_local_failure_survives_failed_metadata_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "node"
            binary.write_bytes(b"node")
            original = benchmark.BenchmarkError("case failed")
            with patch.object(benchmark, "performance_binary", return_value=binary), patch.object(
                benchmark, "retry_case", side_effect=original
            ), patch.object(artifact_io, "write_json", side_effect=OSError("disk full")):
                with self.assertRaises(benchmark.BenchmarkError) as raised:
                    runner.main(["--output", str(root / "results"), "--skip-build"])
            self.assertIs(raised.exception, original)
            self.assertEqual(original.__notes__, ["metadata.json: disk full"])
            with patch.object(artifact_io, "write_json", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    artifact_io.write_diagnostic_json(root / "metadata.json", {}, None)
            artifact_io.write_diagnostic_json(root / "path.json", {"path": root}, None, default=str)
            self.assertEqual(artifact_io.read_json(root / "path.json"), {"path": str(root)})

    def test_retry_and_resume_cli_defaults(self) -> None:
        args = benchmark.parse_args([])
        self.assertEqual(args.repeats, 1)
        self.assertEqual(args.case_retries, 2)
        self.assertIsNone(args.resume)
        resumed = benchmark.parse_args([
            "--resume", "out/run", "--case-retries", "3", "--repeats", "3",
        ])
        self.assertEqual(resumed.resume, Path("out/run"))
        self.assertEqual(resumed.case_retries, 3)
        self.assertEqual(resumed.repeats, 3)

    def test_resume_requires_matching_derived_configuration_and_binary(self) -> None:
        args = benchmark.parse_args([
            "--protocol", "all", "--committee-size", "128",
            "--block-sizes", "100", "16000",
        ])
        protocols, sizes = benchmark.validate_args(args)
        serialized = json.dumps({
            "configuration": benchmark.benchmark_configuration(args, protocols, sizes),
            "environment": {"node_binary_sha256": "same-binary"},
        })
        metadata = json.loads(serialized)
        benchmark.validate_resume(metadata, args, protocols, sizes, "same-binary")
        limits = metadata["configuration"]["consensus_critical_limits"]
        self.assertEqual(set(limits), {"guppy", "goldfish"})
        self.assertEqual(limits["guppy"]["100"]["max_certificate_signers"], 128)
        self.assertEqual(limits["goldfish"]["100"]["max_protocol_payload_bytes"], 4_194_304)
        self.assertEqual(limits["goldfish"]["16000"]["max_protocol_payload_bytes"], 10_056_192)
        for difference in ("missing_limits", "changed_limits", "changed_batch", "changed_pool", "changed_mode", "changed_binary"):
            with self.subTest(difference=difference):
                changed = json.loads(serialized)
                configuration = changed["configuration"]
                if difference == "missing_limits":
                    del configuration["consensus_critical_limits"]
                elif difference == "changed_limits":
                    configuration["consensus_critical_limits"]["goldfish"]["100"][
                        "max_protocol_payload_bytes"
                    ] = 167_772_160
                elif difference == "changed_batch":
                    configuration["effective_batch_sizes"]["100"] = 99
                elif difference == "changed_pool":
                    configuration["pending_pool_blocks"]["guppy"]["100"] = 8
                elif difference == "changed_mode":
                    configuration["mode"] = "debug"
                else:
                    changed["environment"]["node_binary_sha256"] = "different-binary"
                with self.assertRaisesRegex(benchmark.BenchmarkError, "does not match"):
                    benchmark.validate_resume(changed, args, protocols, sizes, "same-binary")

    def test_resume_limit_mismatch_preserves_results_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "results"
            binary = root / "node"
            binary.write_bytes(b"same-node-binary")
            arguments = ["--protocol", "goldfish", "--committee-size", "128",
                         "--block-sizes", "100", "--skip-build"]
            with patch.object(benchmark, "performance_binary", return_value=binary), patch.object(
                benchmark, "retry_case", side_effect=RuntimeError("stop before validators")
            ) as run_case:
                with self.assertRaisesRegex(RuntimeError, "stop before validators"):
                    runner.main(arguments + ["--output", str(output)])
                metadata_path = output / "metadata.json"
                metadata = json.loads(metadata_path.read_text())
                limits = metadata["configuration"]["consensus_critical_limits"]
                self.assertEqual(limits["goldfish"]["100"]["max_protocol_payload_bytes"], 4_194_304)
                limits["goldfish"]["100"]["max_protocol_payload_bytes"] = 167_772_160
                benchmark.write_json(metadata_path, metadata)
                recorded = metadata_path.read_bytes()
                summary_path = output / "summary.csv"
                recorded_summary = b"protocol,block_size\ngoldfish,100\n"
                summary_path.write_bytes(recorded_summary)
                with patch.object(benchmark, "completed_results") as completed:
                    with self.assertRaisesRegex(benchmark.BenchmarkError, "consensus_critical_limits"):
                        runner.main(arguments + ["--resume", str(output)])
                    completed.assert_not_called()
                self.assertEqual(metadata_path.read_bytes(), recorded)
                self.assertEqual(summary_path.read_bytes(), recorded_summary)
                self.assertEqual(run_case.call_count, 1)

    def test_transport_pressure_limits_do_not_scale_with_workload(self) -> None:
        small = benchmark.resource_lines(7200, 8, 4, candidate_blocks=72)
        large = benchmark.resource_lines(720_000, 8, 91, candidate_blocks=72)
        for expected in (
            "max_candidates_per_spend_key = 72",
            f"max_pending_protocol_sends_per_peer = {benchmark.P2P_PROTOCOL_QUEUE}",
            f"p2p_outbound_queue_bound = {benchmark.P2P_FRAME_QUEUE}",
        ):
            self.assertIn(expected, small)
            self.assertIn(expected, large)
        self.assertIn("p2p_inbound_connection_limit = 364", large)


    def test_batch_connection_retries_only_backpressure(self) -> None:
        connection = benchmark.BatchConnection.__new__(benchmark.BatchConnection)
        connection.connection = Mock()
        response = Mock(status=200)
        response.read.return_value = json.dumps(
            {"results": [{"http_status": 202}, {"http_status": 429}]}
        ).encode()
        connection.connection.getresponse.return_value = response
        for status in (429, 503):
            response.status = status
            self.assertFalse(connection.submit(b"{}"))
        response.status = 200
        payload = benchmark.encode_batch([b"one", b"two"])
        self.assertFalse(connection.submit(payload, 2))
        self.assertEqual(json.loads(connection.retry_payload), {"transactions": [{"transaction_borsh": b"two".hex()}]})
        self.assertEqual(connection.retry_items, 1)

        response.read.return_value = json.dumps(
            {"results": [{"http_status": 202}, {"http_status": 200}]}
        ).encode()
        self.assertTrue(connection.submit(b"{}"))

        response.read.return_value = json.dumps(
            {"results": [{"http_status": 400}]}
        ).encode()
        with self.assertRaisesRegex(benchmark.BenchmarkError, "non-retryable"):
            connection.submit(b"{}")

    def test_load_waits_for_capacity_without_resending_batch(self) -> None:
        worker = benchmark.LoadWorker(Path("unused"), "http://localhost:1", 5000, 1, 360000, 10000)
        with patch.object(benchmark, "json_get", side_effect=[
            {"pending_transactions": "360000"},
            {"pending_transactions": "355000"},
            {"pending_transactions": "350000"},
        ]), patch.object(worker.stop_event, "wait", return_value=False) as waits:
            self.assertTrue(worker.wait_capacity())
        self.assertEqual(worker.capacity_waits, 2)
        self.assertEqual(waits.call_count, 2)

    def test_capacity_poll_retries_network_failure_but_rejects_invalid_data(self) -> None:
        worker = benchmark.LoadWorker(Path("unused"), "http://localhost:1", 5000, 1, 360000)
        error = benchmark.BenchmarkError("temporary connection failure")
        error.__cause__ = OSError("connection reset")
        with patch.object(benchmark, "json_get", side_effect=[error, {"pending_transactions": 0}]), \
                patch.object(worker.stop_event, "wait", return_value=False):
            self.assertTrue(worker.wait_capacity())
        self.assertEqual(worker.capacity_waits, 1)
        invalid = benchmark.BenchmarkError("invalid response")
        invalid.__cause__ = ValueError("invalid JSON")
        with patch.object(benchmark, "json_get", side_effect=invalid):
            with self.assertRaises(benchmark.BenchmarkError):
                worker.wait_capacity()


    def test_default_cli_uses_fixed_parallel_prepared_supply(self) -> None:
        args = benchmark.parse_args([])
        self.assertEqual(args.transaction_bytes, 250)
        self.assertIsNone(args.batch_size)
        self.assertEqual(args.load_workers, 1)
        self.assertIsNone(args.reserve_blocks)
        self.assertEqual(args.warmup_blocks, 10)
        self.assertEqual(args.measure_blocks, 50)
        self.assertFalse(hasattr(args, "timeout_ms"))
        self.assertFalse(hasattr(args, "checkpoint_interval"))
        self.assertEqual(args.pending_blocks, 8)

    def test_case_uses_protocol_owned_standard_parameters(self) -> None:
        for protocol in benchmark.PROTOCOLS:
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "case"
                with patch.object(benchmark, "run_checked", return_value=""), patch.object(benchmark.setup, "provision_threshold_keys"):
                    benchmark.prepare_case(
                        root, protocol, 1, 0, 2, 250, 8, 2, "seed",
                        28_000, 29_000, Path("unused"), committee_size=21,
                    )
                genesis = json.loads((root / "genesis.json").read_text())
                args = benchmark.parse_args([
                    "--protocol", protocol, "--sleep-bound", "0",
                    "--block-sizes", "2",
                    "--committee-size", "21",
                ])
                protocols, sizes = benchmark.validate_args(args)
                configuration = benchmark.benchmark_configuration(args, protocols, sizes)
                self.assertEqual(
                    genesis["consensus_critical_limits"],
                    configuration["consensus_critical_limits"][protocol]["2"],
                )
                parameters = genesis["manifest"]["protocol_params"]
                expected = benchmark.protocol_parameters(
                    protocol, faults=1, sleeps=0, node_count=21,
                )
                self.assertEqual(parameters, expected)
                if protocol == "goldfish":
                    self.assertEqual(parameters["proposal_probability_ppm"], "1000000")
                    self.assertEqual(parameters["min_awake"], "21")
                config = tomllib.loads((root / "node-1/node.toml").read_text())
                pool_blocks = int(parameters["confirmation_depth"]) + 8
                self.assertEqual(configuration["pending_pool_blocks"][protocol]["2"], pool_blocks)
                self.assertEqual(config["resources"]["max_pending_transactions"], pool_blocks * 2)
                self.assertEqual(config["resources"]["max_candidates_per_spend_key"], pool_blocks)
                self.assertNotIn("admin_listen", config)
                self.assertNotIn("development", config)
                self.assertEqual(config["absolute_timing"]["report"], "../timing.json")
                timing = json.loads((root / "timing.json").read_text())
                self.assertEqual(timing["max_clock_error_ms"], 5)

    def test_block_window_discards_polling_overshoot_including_same_timestamp(self) -> None:
        start = self.snapshot(100, sequence=10)
        observed = self.snapshot(10000, sequence=80)
        samples = [self.sample(str(i), i, 0, 100 + i) for i in range(11, 61)]
        with patch.object(benchmark, "fetch_samples", return_value=samples) as fetch:
            end = benchmark.block_window_ends(["node"], [start], [observed], 50, 1)[0]
        fetch.assert_called_once_with("node", 10, 60, 1)
        self.assertEqual(end["current_sequence"], "60")
        self.assertEqual(end["now_ns"], "161")
        extra = self.sample("extra", 61, 0, 160)
        self.assertEqual(len(benchmark.window_samples(start, end, samples + [extra])), 50)
        self.assertEqual(observed["current_sequence"], "80")

    def test_block_window_keeps_lagging_node_progress_visible(self) -> None:
        start = self.snapshot(100, sequence=10)
        observed = self.snapshot(10000, sequence=20)
        with patch.object(benchmark, "fetch_samples") as fetch:
            ends = benchmark.block_window_ends(["node"], [start], [observed], 50, 1)
        self.assertEqual(ends, [observed])
        fetch.assert_not_called()

    def test_block_phase_waits_for_quorum_and_times_out_on_a_stall(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        snapshots = lambda counts: [self.snapshot(100, count) for count in counts]
        layout = Mock(endpoints=["a", "b", "c", "d"])
        cluster, load = Mock(), Mock()
        with patch.object(benchmark, "snapshots_at", side_effect=[
            snapshots([50, 50, 49, 0]), snapshots([53, 52, 50, 0]),
        ]), patch.object(benchmark.time, "sleep") as sleep:
            result = benchmark.wait_for_blocks(
                layout, cluster, load, starts, 50, [1, 2, 3, 4], 3, 100, 1,
            )
        self.assertEqual(result[2]["current_sequence"], "50")
        sleep.assert_called_once_with(0.2)
        self.assertEqual(cluster.ensure_alive.call_count, 2)
        self.assertEqual(load.check.call_count, 2)
        with patch.object(benchmark, "snapshots_at", return_value=starts), patch.object(
            benchmark.time, "monotonic", side_effect=[0, 2]
        ):
            with self.assertRaisesRegex(benchmark.BenchmarkError, "0/50"):
                benchmark.wait_for_blocks(
                    layout, cluster, load, starts, 50, [1, 2, 3, 4], 3, 1, 1,
                )

    def test_pending_windows_cover_confirmation_pipeline_and_refill(self) -> None:
        for pending in (4, 6, 8):
            args = benchmark.parse_args(["--protocol", "goldfish", "--pending-blocks", str(pending)])
            _, sizes = benchmark.validate_args(args)
            for block_size in sizes:
                with self.subTest(pending=pending, block_size=block_size):
                    batch_size = benchmark.transaction_batch_size(block_size, args.batch_size)
                    pool_blocks = benchmark.pending_pool_blocks(
                        "goldfish", args.faults, args.sleep_bound,
                        block_size, args.pending_blocks, batch_size,
                    )
                    capacity = block_size * pool_blocks
                    resources = tomllib.loads("\n".join(
                        benchmark.resource_lines(capacity, args.pending_blocks, 4, candidate_blocks=pool_blocks)
                    ))["resources"]
                    self.assertEqual(capacity, block_size * (64 + pending))
                    self.assertGreaterEqual(
                        block_size * resources["max_candidates_per_spend_key"],
                        resources["max_pending_transactions"],
                    )
                    # Before finalization releases an ancestor, its transactions
                    # remain resident but cannot fill the next proposal.
                    self.assertGreaterEqual(capacity - 64 * block_size - batch_size, block_size)

        # Large explicit requests need two batches of refill room as well.
        self.assertEqual(benchmark.pending_pool_blocks("guppy", 1, 0, 100, 8, 1000), 84)
        with self.assertRaisesRegex(benchmark.BenchmarkError, "exceeds u32"):
            benchmark.pending_pool_blocks("guppy", 1, 0, 100_000_000, 8, 100)

    def test_explicit_batch_size_must_fit_one_request(self) -> None:
        args = benchmark.parse_args(
            [
                "--block-sizes",
                "16000",
                "--batch-size",
                "10001",
            ]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "per request"):
            benchmark.validate_args(args)

        args = benchmark.parse_args(
            [
                "--block-sizes",
                "200",
                "--batch-size",
                "128",
            ]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "must divide"):
            benchmark.validate_args(args)

    def test_pending_refill_headroom_is_bounded(self) -> None:
        for count in (2, 4, 8):
            benchmark.validate_args(benchmark.parse_args(["--pending-blocks", str(count)]))
        for count in (1, 9):
            args = benchmark.parse_args(["--pending-blocks", str(count)])
            with self.assertRaisesRegex(benchmark.BenchmarkError, r"2\.\.=8"):
                benchmark.validate_args(args)

    def test_measurement_keeps_exact_block_boundary_and_supply_window(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        observed = [self.snapshot(1000, 3) for _ in range(4)]
        samples = [self.sample("a", 1, 0, 100), self.sample("b", 2, 0, 200)]
        load = Mock()
        type(load).completed_transactions = property(lambda _: next(supply))
        supply = iter([10, 210])
        with patch.object(benchmark, "snapshots_at", side_effect=[starts, observed]), patch.object(
            benchmark, "fetch_samples", return_value=samples
        ), patch.object(benchmark.time, "monotonic", side_effect=[0, 0, 2]):
            window = benchmark.measure_window(
                Mock(endpoints=["a", "b", "c", "d"]), Mock(), load, 2, 1, 30, 3,
            )
        self.assertEqual([end["current_sequence"] for end in window.ends], ["2"] * 4)
        self.assertEqual([end["now_ns"] for end in window.ends], ["201"] * 4)
        self.assertEqual((window.supply_start, window.supply_end, window.elapsed), (10, 210, 2))

    def test_summary_uses_median_non_ingress_node(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(2_000_000_000, sequence=2) for _ in range(4)]
        samples = [
            [self.sample("a", 1, 0, 500_000_000), self.sample("b", 2, 0, 1_500_000_000)],
            [self.sample("a", 1, 100_000_000, 500_000_000), self.sample("b", 2, 1_100_000_000, 1_500_000_000)],
            [self.sample("a", 1, 0, 500_000_000), self.sample("b", 2, 0, 1_500_000_000)],
            [self.sample("a", 1, 0, 500_000_000), self.sample("b", 2, 0, 1_500_000_000)],
        ]
        for sample in samples[1]:
            sample["locally_proposed"] = True
            sample["pending_transactions_at_proposal"] = "100"
            sample["latency_ns"] = "400000000"
        window = benchmark.Window(starts, ends, 100, 2100, 2.0, 2)
        load = Mock(generated_transactions=10_000, retry_rounds=0, capacity_waits=0)
        row, blocks = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, window, samples, load
        )
        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["reference_node"], 2)
        self.assertEqual(row["throughput_tps"], 100.0)
        self.assertEqual(row["reference_throughput_tps"], 100.0)
        self.assertEqual(row["latency_p95_ms"], 400.0)
        self.assertEqual(len(blocks), 2)

    def test_summary_rejects_equal_block_counts_with_conflicting_hashes(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(2_000_000_000, 2) for _ in range(4)]
        base = [self.sample("a", 1, 100_000_000, 500_000_000),
                self.sample("b", 2, 1_100_000_000, 1_500_000_000)]
        samples = [[dict(sample) for sample in base] for _ in range(4)]
        for sample in samples[1]:
            sample.update(locally_proposed=True, latency_ns="400000000")
        samples[2][0]["block_id"] = "fork"
        row, _ = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1,
            benchmark.Window(starts, ends, 0, 200, 2., 2), samples,
            Mock(generated_transactions=1000, retry_rounds=0, capacity_waits=0),
        )
        self.assertEqual(row["agreement_node_count"], 4)
        self.assertFalse(row["chain_agreement"])
        self.assertFalse(row["valid"])
        self.assertIn("chain mismatch", row["invalid_reasons"])
        # A lagging node cannot hide a conflicting commit behind the progress quorum.
        ends[2] = self.snapshot(2_000_000_000, 1)
        samples[2] = samples[2][:1]
        self.assertFalse(benchmark.chain_agreement(samples, starts, ends, required_nodes=3)["valid"])

    def test_summary_separates_even_node_median_from_reference_rate(self) -> None:
        starts = [self.snapshot(0) for _ in range(5)]
        ends, samples = [], []
        for rate in (100, 10, 20, 40, 50):
            end_ns = int(200 / rate * 1_000_000_000)
            ends.append(self.snapshot(end_ns, sequence=2))
            samples.append([
                self.sample("a", 1, 0, end_ns // 3),
                self.sample("b", 2, 0, 2 * end_ns // 3),
            ])
        for sample in samples[2]:
            sample.update(locally_proposed=True, pending_transactions_at_proposal="100", latency_ns="400000000")
        window = benchmark.Window(starts, ends, 0, 200, 20, 2)
        row, blocks = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, window, samples,
            Mock(generated_transactions=1000, retry_rounds=0, capacity_waits=0),
        )
        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["throughput_tps"], 30.0)
        self.assertEqual((row["reference_node"], row["reference_throughput_tps"]), (3, 20.0))
        self.assertEqual((row["measurement_seconds"], row["committed_transactions"]), (10.0, 200))
        self.assertEqual([block["proposer_node_id"] for block in blocks], [3, 3])
        self.assertEqual(benchmark.aggregate([row | {"mode": "PERFORMANCE"}])[0]["throughput_mean_tps"], 30.0)

    def test_summary_allows_one_guppy_outlier_when_n_minus_f_nodes_agree(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(3_000_000_000, sequence=3) for _ in range(3)] + [
            self.snapshot(3_000_000_000)
        ]
        committed = [
            self.sample("a", 1, 100_000_000, 500_000_000),
            self.sample("b", 2, 1_100_000_000, 1_500_000_000),
            self.sample("c", 3, 2_100_000_000, 2_500_000_000),
        ]
        samples = [[dict(sample) for sample in committed] for _ in range(3)] + [[]]
        for sample in samples[1]:
            sample["locally_proposed"] = True
            sample["pending_transactions_at_proposal"] = "100"
            sample["latency_ns"] = "400000000"
        window = benchmark.Window(starts, ends, 100, 3100, 3.0, 3)
        load = Mock(generated_transactions=10_000, retry_rounds=0, capacity_waits=0)

        row, _ = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, window, samples, load
        )

        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["agreement_node_count"], 3)
        self.assertEqual(row["required_agreement_nodes"], 3)
        self.assertEqual(json.loads(row["outlier_nodes"]), [4])

    def test_summary_checks_a_progress_quorum_without_requiring_lagging_windows(self) -> None:
        for lagging_blocks in (5, 50):
            with self.subTest(lagging_blocks=lagging_blocks):
                starts = [self.snapshot(0, 100) for _ in range(3)] + [self.snapshot(0)]
                ends = [self.snapshot(1_000_000_000, 150) for _ in range(3)] + [
                    self.snapshot(1_000_000_000, lagging_blocks)
                ]
                committed = [
                    self.sample(f"b{height}", height, (height - 100) * 10_000_000 - 1_000_000,
                                (height - 100) * 10_000_000)
                    for height in range(101, 151)
                ]
                samples = [[dict(sample) for sample in committed] for _ in range(3)] + [[
                    self.sample(f"b{height}", height, 0, height * 10_000_000)
                    for height in range(1, lagging_blocks + 1)
                ]]
                for sample in samples[1]:
                    sample.update(locally_proposed=True, latency_ns="1000000")
                window = benchmark.Window(starts, ends, 0, 5000, 1., 50)
                load = Mock(generated_transactions=10000, retry_rounds=0, capacity_waits=0)
                row, _ = benchmark.summarize(
                    "guppy", 1, 0, 100, 1, 10000, 1, window, samples, load,
                )
                self.assertTrue(row["valid"], row["invalid_reasons"])
                self.assertTrue(row["chain_agreement"])
                # Strict all-node runs still require a shared measurement window.
                self.assertFalse(benchmark.chain_agreement(samples, starts, ends)["valid"])
                # A reporting outlier's conflicting hash still invalidates the case.
                samples[3][0].update(height="101", block_id="fork")
                row, _ = benchmark.summarize(
                    "guppy", 1, 0, 100, 1, 10000, 1, window, samples, load,
                )
                self.assertFalse(row["valid"])
                self.assertIn("chain mismatch", row["invalid_reasons"])

    def test_guppy_latency_includes_slot_entry_build_and_send_wait(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(3_000_000_000, sequence=2) for _ in range(4)]
        committed = [
            self.sample("a", 1, 150_000_000, 620_000_000),
            self.sample("b", 2, 1_150_000_000, 2_620_000_000),
        ]
        samples = [[dict(sample) for sample in committed] for _ in range(4)]
        for sample, slot in zip(samples[1], (100_000_000, 1_100_000_000)):
            sample.update(
                locally_proposed=True, pending_transactions_at_proposal="100",
                latency_started_at_ns=str(slot),
                latency_ns=str(int(sample["committed_at_ns"]) - slot),
            )
        window = benchmark.Window(starts, ends, 0, 200, 3.0, 2)
        load = Mock(generated_transactions=1000, retry_rounds=0, capacity_waits=0)
        row, blocks = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, window, samples, load,
        )
        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["latency_boundary"], "SLOT_START")
        self.assertEqual([block["latency_ms"] for block in blocks], [520.0, 1520.0])
        self.assertEqual(benchmark.aggregate([row | {"mode": "PERFORMANCE"}])[0]["latency_mean_ms"], 1020.0)
        goldfish_samples = [[dict(sample) for sample in node] for node in samples]
        for sample in goldfish_samples[1]:
            sample["latency_ns"] = "400000000"
        goldfish, _ = benchmark.summarize(
            "goldfish", 1, 1, 100, 1, 800, 1, window, goldfish_samples, load,
        )
        self.assertTrue(goldfish["valid"], goldfish["invalid_reasons"])
        self.assertEqual(goldfish["latency_boundary"], "SLOT_START")
        self.assertEqual(goldfish["latency_end_boundary"], "LOCAL_FAST_CONFIRMATION")
        self.assertEqual(goldfish["latency_mean_ms"], 400.0)
        goldfish_samples[1][0]["latency_ns"] = None
        missing, _ = benchmark.summarize(
            "goldfish", 1, 1, 100, 1, 800, 1, window, goldfish_samples, load,
        )
        self.assertFalse(missing["valid"])
        self.assertIn("latency coverage", missing["invalid_reasons"])

        # A slot that straddles the start must be excluded even if SEND is inside.
        for start in starts:
            start["now_ns"] = "125000000"
        row, blocks = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, window, samples, load,
        )
        self.assertEqual(row["latency_samples"], 1)
        self.assertEqual(row["latency_mean_ms"], 1520.0)
        self.assertEqual([block["included"] for block in blocks], [False, True])

        for sample in samples[1]:
            sample["latency_started_at_ns"] = None
        row, _ = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, window, samples, load,
        )
        self.assertFalse(row["valid"])
        self.assertIn("latency coverage", row["invalid_reasons"])

    def test_summary_excludes_latency_straddling_the_window_start(self) -> None:
        starts = [self.snapshot(1_000_000_000) for _ in range(4)]
        ends = [self.snapshot(2_000_000_000, sequence=2) for _ in range(4)]
        committed = [
            self.sample("a", 1, 900_000_000, 1_100_000_000),
            self.sample("b", 2, 1_200_000_000, 1_500_000_000),
        ]
        samples = [[dict(sample) for sample in committed] for _ in range(4)]
        for sample in samples[1]:
            sample["locally_proposed"] = True
            sample["pending_transactions_at_proposal"] = "100"
            sample["latency_ns"] = str(
                int(sample["committed_at_ns"]) - int(sample["proposed_at_ns"])
            )
        window = benchmark.Window(starts, ends, 100, 2100, 1.0, 2)
        load = Mock(generated_transactions=10_000, retry_rounds=0, capacity_waits=0)

        row, blocks = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, window, samples, load
        )

        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["latency_samples"], 1)
        self.assertEqual([block["included"] for block in blocks], [False, True])

    def test_full_pending_pool_does_not_make_underfilled_goldfish_blocks_valid(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(3_000_000_000, sequence=3) for _ in range(4)]
        committed = [
            self.sample(str(index), index + 1, index * 1_000_000_000 + 1,
                        index * 1_000_000_000 + 500_000_000)
            for index in range(3)
        ]
        committed[1]["transaction_count"] = 0
        samples = [[dict(sample) for sample in committed] for _ in range(4)]
        for sample in samples[1]:
            sample["locally_proposed"] = True
            sample["pending_transactions_at_proposal"] = "800"
            sample["latency_ns"] = "499999999"
        row, _ = benchmark.summarize(
            "goldfish", 1, 0, 100, 1, 800, 1,
            benchmark.Window(starts, ends, 0, 200, 3.0, 3),
            samples, Mock(generated_transactions=1000, retry_rounds=0, capacity_waits=0),
        )
        self.assertNotIn("saturated_proposal_ratio", row)
        self.assertAlmostEqual(row["full_block_ratio"], 2 / 3)
        self.assertFalse(row["valid"])
        self.assertIn("full-block ratio", row["invalid_reasons"])

    def test_summary_rejects_more_outliers_than_guppy_fault_bound(self) -> None:
        starts = [self.snapshot(0) for _ in range(4)]
        ends = [self.snapshot(3_000_000_000, sequence=3) for _ in range(2)] + [
            self.snapshot(3_000_000_000) for _ in range(2)
        ]
        committed = [
            self.sample("a", 1, 100_000_000, 500_000_000),
            self.sample("b", 2, 1_100_000_000, 1_500_000_000),
            self.sample("c", 3, 2_100_000_000, 2_500_000_000),
        ]
        samples = [[dict(sample) for sample in committed] for _ in range(2)] + [[], []]
        window = benchmark.Window(starts, ends, 100, 3100, 3.0, 3)
        load = Mock(generated_transactions=10_000, retry_rounds=0, capacity_waits=0)

        row, _ = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, window, samples, load
        )

        self.assertFalse(row["valid"])
        self.assertIn("protocol progress requires 3", row["invalid_reasons"])

    def test_timeline_uses_each_node_duration_and_normalizes_partial_buckets(self) -> None:
        starts = [self.snapshot(10_000_000_000) for _ in range(2)]
        ends = [self.snapshot(10_200_000_000, 1), self.snapshot(11_250_000_000, 2)]
        samples = [
            [self.sample("a", 1, 0, 10_100_000_000)],
            [self.sample("a", 1, 0, 10_500_000_000), self.sample("b", 2, 0, 11_100_000_000)],
        ]
        window = benchmark.Window(starts, ends, 0, 300, 3.0, 2)
        rows = benchmark.timeline_rows("guppy", 100, 1, window, samples)
        self.assertEqual([(row["node_id"], row["second"]) for row in rows], [(1, 0), (2, 0), (2, 1)])
        self.assertEqual([row["duration_seconds"] for row in rows], [0.2, 1.0, 0.25])
        self.assertEqual([row["throughput_tps"] for row in rows], [500.0, 100.0, 400.0])
        self.assertEqual(sum(row["duration_seconds"] * row["throughput_tps"] for row in rows), 300)

    @staticmethod
    def snapshot(now_ns: int, sequence: int = 0) -> dict:
        return {
            "now_ns": str(now_ns),
            "current_sequence": str(sequence),
            "sample_overwrite_count": "0",
            "proposal_overwrite_count": "0",
        }

    @staticmethod
    def sample(block_id: str, sequence: int, proposed: int, committed: int) -> dict:
        return {
            "block_id": block_id,
            "sequence": str(sequence),
            "height": str(sequence),
            "transaction_count": 100,
            "locally_proposed": False,
            "proposed_at_ns": str(proposed),
            "latency_started_at_ns": str(proposed),
            "committed_at_ns": str(committed),
            "latency_ns": None,
            "pending_transactions_at_proposal": None,
        }


if __name__ == "__main__":
    unittest.main()
