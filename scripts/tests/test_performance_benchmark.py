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

from common import performance as benchmark
from common.artifact_io import write_csv
import performance_benchmark as runner


class PerformanceBenchmarkTests(unittest.TestCase):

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
                    28_500,
                    29_000,
                    Path("unused"),
                    False,
                )
        self.assertEqual(mocked_accounts.call_args.args[1], 200)

    def test_block_range_uses_protocol_bound_and_includes_explicit_maximum(self) -> None:
        self.assertEqual(benchmark.block_sizes(100, 250, 100), [100, 200, 250])
        with self.assertRaises(benchmark.BenchmarkError):
            benchmark.block_sizes(1, benchmark.MAX_BLOCK_TRANSACTIONS + 1, 1)

    def test_protocol_frame_budget_covers_blocks_and_rejects_u32_overflow(self) -> None:
        self.assertEqual(benchmark.protocol_payload_limit(1_048_576), 4_194_304)
        self.assertEqual(benchmark.protocol_payload_limit(3_145_728), 6_291_456)
        with self.assertRaisesRegex(benchmark.BenchmarkError, "exceeds u32"):
            benchmark.protocol_payload_limit(1 << 31)

    def test_large_blocks_use_bounded_request_batches(self) -> None:
        args = benchmark.parse_args(
            ["--min-block-txs", "16000", "--max-block-txs", "16000"]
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

    def test_resume_loads_only_valid_completed_cases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            valid = {
                "protocol": "guppy",
                "faults": 1,
                "sleep_bound": 0,
                "block_size": 200,
                "repeat": 1,
                "valid": True,
            }
            invalid = valid | {"repeat": 2, "valid": False}
            write_csv(output / "summary.csv", [valid, invalid])
            write_csv(
                output / "blocks.csv",
                [valid | {"block_id": "a"}, invalid | {"block_id": "b"}],
            )
            write_csv(
                output / "timeline.csv",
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
            summaries, blocks, timeline, completed = benchmark.completed_results(output)
            self.assertEqual(len(summaries), 1)
            self.assertEqual(len(blocks), 1)
            self.assertEqual(len(timeline), 1)
            self.assertEqual(completed, {("guppy", 1, 0, 200, 1)})

    def test_retry_and_resume_cli_defaults(self) -> None:
        args = benchmark.parse_args([])
        self.assertEqual(args.case_retries, 2)
        self.assertIsNone(args.resume)
        resumed = benchmark.parse_args(["--resume", "out/run", "--case-retries", "3"])
        self.assertEqual(resumed.resume, Path("out/run"))
        self.assertEqual(resumed.case_retries, 3)

    def test_resume_requires_matching_derived_configuration_and_binary(self) -> None:
        args = benchmark.parse_args([
            "--protocol", "all", "--committee-size", "128",
            "--min-block-txs", "100", "--max-block-txs", "16000", "--step", "15900",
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
        for difference in ("missing_limits", "changed_limits", "changed_batch", "changed_binary"):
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
                         "--min-block-txs", "100", "--max-block-txs", "100", "--skip-build"]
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
        small = benchmark.resource_lines(400, 4, 4)
        large = benchmark.resource_lines(80_000, 4, 91)
        for expected in (
            f"max_candidates_per_spend_key = {benchmark.PROPOSAL_CANDIDATE_FACTOR}",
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
        self.assertFalse(connection.submit(b"{}"))

        response.read.return_value = json.dumps(
            {"results": [{"http_status": 202}, {"http_status": 200}]}
        ).encode()
        self.assertTrue(connection.submit(b"{}"))

        response.read.return_value = json.dumps(
            {"results": [{"http_status": 400}]}
        ).encode()
        with self.assertRaisesRegex(benchmark.BenchmarkError, "non-retryable"):
            connection.submit(b"{}")


    def test_default_cli_uses_fixed_parallel_prepared_supply(self) -> None:
        args = benchmark.parse_args([])
        self.assertEqual(args.transaction_bytes, 250)
        self.assertIsNone(args.batch_size)
        self.assertEqual(args.load_workers, 1)
        self.assertIsNone(args.reserve_blocks)
        self.assertEqual(args.warmup_blocks, 50)
        self.assertEqual(args.measure_blocks, 50)
        self.assertFalse(hasattr(args, "timeout_ms"))
        self.assertFalse(hasattr(args, "checkpoint_interval"))
        self.assertEqual(args.pending_blocks, 8)

    def test_guppy_sleep_selection_preserves_awake_honest_majority(self) -> None:
        args = benchmark.parse_args(["--protocol", "guppy", "--sleep-count", "1"])
        self.assertEqual(benchmark.validate_args(args)[0], ["guppy"])
        args.sleep_count = 2
        with self.assertRaisesRegex(benchmark.BenchmarkError, "awake-population"):
            benchmark.validate_args(args)
        args.committee_size = 6
        self.assertEqual(benchmark.validate_args(args)[0], ["guppy"])
        self.assertEqual(benchmark.case_committee_size(args, "guppy"), 6)

    def test_case_uses_protocol_owned_standard_parameters(self) -> None:
        for protocol in benchmark.PROTOCOLS:
            with self.subTest(protocol=protocol), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary) / "case"
                with patch.object(benchmark, "run_checked", return_value=""), patch.object(benchmark.setup, "provision_threshold_keys"):
                    benchmark.prepare_case(
                        root, protocol, 1, 0, 2, 250, 8, 2, "seed",
                        28000, 28500, 29000, Path("unused"), False,
                    )
                genesis = json.loads((root / "genesis.json").read_text())
                args = benchmark.parse_args([
                    "--protocol", protocol, "--sleep-bound", "0",
                    "--min-block-txs", "2", "--max-block-txs", "2",
                ])
                protocols, sizes = benchmark.validate_args(args)
                configuration = benchmark.benchmark_configuration(args, protocols, sizes)
                self.assertEqual(
                    genesis["consensus_critical_limits"],
                    configuration["consensus_critical_limits"][protocol]["2"],
                )
                parameters = genesis["manifest"]["protocol_params"]
                expected = benchmark.protocol_parameters(
                    protocol, faults=1, sleeps=0,
                )
                self.assertEqual(parameters, expected)
                config = tomllib.loads((root / "node-1/node.toml").read_text())
                self.assertEqual(config["absolute_timing"]["report"], "../timing.json")
                timing = json.loads((root / "timing.json").read_text())
                self.assertEqual(timing["max_clock_error_ms"], 1)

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
        ]), patch.object(benchmark.time, "sleep"):
            result = benchmark.wait_for_blocks(
                layout, cluster, load, starts, 50, [1, 2, 3, 4], 3, 100, 1,
            )
        self.assertEqual(result[2]["current_sequence"], "50")
        self.assertEqual(load.check.call_count, 2)
        with patch.object(benchmark, "snapshots_at", return_value=starts), patch.object(
            benchmark.time, "monotonic", side_effect=[0, 2]
        ):
            with self.assertRaisesRegex(benchmark.BenchmarkError, "0/50"):
                benchmark.wait_for_blocks(
                    layout, cluster, load, starts, 50, [1, 2, 3, 4], 3, 1, 1,
                )

    def test_sleep_is_triggered_by_blocks_and_zero_duration_wakes_immediately(self) -> None:
        snapshots = lambda sequence: [self.snapshot(100, sequence) for _ in range(4)]
        layout = Mock(endpoints=["a", "b", "c", "d"], admin_endpoints=["aa", "bb", "cc", "dd"])
        with patch.object(benchmark, "snapshots_at", side_effect=[
            snapshots(0), snapshots(25), snapshots(50),
        ]), patch.object(benchmark.time, "monotonic", return_value=0), patch.object(
            benchmark.time, "sleep"
        ), patch.object(benchmark, "parallel_post", return_value=[{"lifecycle": "ASLEEP"}]) as post, patch.object(
            benchmark, "parallel_get", return_value=[{"lifecycle": "AWAKE", "ready": True}]
        ), patch.object(benchmark, "block_window_ends", return_value=snapshots(50)):
            window = benchmark.measure_window(
                layout, Mock(), Mock(completed_transactions=0), 50, 1, [4], 25, 0, 30, 300, 3,
            )
        self.assertEqual([call.args[1] for call in post.call_args_list], [
            "/admin/lifecycle/sleep", "/admin/lifecycle/wake",
        ])
        self.assertEqual(window.target_blocks, 50)
        self.assertEqual(window.sleep_at, window.wake_at)

    def test_event_offsets_include_start_snapshot_round_trip(self) -> None:
        clock = [10.0]
        sequences = iter([(10.5, 0), (10.6, 25), (11.3, 50)])
        snapshots = lambda sequence: [self.snapshot(123_000_000_000, sequence) for _ in range(4)]

        def observe(*args):
            clock[0], sequence = next(sequences)
            return snapshots(sequence)

        def post(*args):
            clock[0] = 11.2
            return [{"lifecycle": "ASLEEP"}]

        layout = Mock(endpoints=["a", "b", "c", "d"], admin_endpoints=["aa", "bb", "cc", "dd"])
        with patch.object(benchmark, "snapshots_at", side_effect=observe), patch.object(
            benchmark.time, "monotonic", side_effect=lambda: clock[0]
        ), patch.object(benchmark.time, "sleep"), patch.object(
            benchmark, "parallel_post", side_effect=post
        ), patch.object(benchmark, "parallel_get", return_value=[{"lifecycle": "AWAKE", "ready": True}]), patch.object(
            benchmark, "block_window_ends", return_value=snapshots(50)
        ):
            window = benchmark.measure_window(
                layout, Mock(), Mock(completed_transactions=0), 50, 1, [4], 25, 0, 30, 300, 3,
            )
        self.assertEqual(window.start_snapshot_seconds, 0.5)
        self.assertAlmostEqual(window.wake_at, 1.2)
        self.assertAlmostEqual(window.recovered_at, 1.2)
        self.assertAlmostEqual(window.elapsed, 0.8)

    def test_awake_node_waits_for_protocol_readiness_before_recovery_timestamp(self) -> None:
        clock = [0.0]
        observations = iter([0, 1, 2, 3])
        def observe(*args):
            sequence = next(observations)
            clock[0] = float(sequence)
            return [self.snapshot(sequence * 1_000_000_000, sequence) for _ in range(4)]
        layout = Mock(endpoints=["a", "b", "c", "d"], admin_endpoints=["aa", "bb", "cc", "dd"])
        with (
            patch.object(benchmark, "snapshots_at", side_effect=observe),
            patch.object(benchmark.time, "monotonic", side_effect=lambda: clock[0]),
            patch.object(benchmark.time, "sleep"),
            patch.object(benchmark, "parallel_post", return_value=[{"lifecycle": "ASLEEP"}]),
            patch.object(benchmark, "parallel_get", side_effect=[
                [{"lifecycle": "AWAKE", "ready": False}],
                [{"lifecycle": "AWAKE", "ready": True}],
            ]) as get,
            patch.object(benchmark, "block_window_ends", return_value=[]),
        ):
            window = benchmark.measure_window(layout, Mock(), Mock(completed_transactions=0), 3, 1, [4], 1, 0, 30, 300, 3)
        self.assertEqual(window.wake_at, 1)
        self.assertEqual(window.recovered_at, 2)
        self.assertEqual(get.call_count, 2)

    def test_recovery_includes_wake_request_and_enforces_observation_deadline(self) -> None:
        for timeout, recovered, polls in [(30, True, 1), (1, False, 0), (2.0005, False, 1)]:
            with self.subTest(timeout=timeout):
                clock = [0.0]
                observations = iter([(0.0, 0), (0.2, 1), (3.0, 2)])

                def observe(*args):
                    clock[0], sequence = next(observations)
                    return [self.snapshot(int(clock[0] * 1e9), sequence) for _ in range(4)]

                def post(endpoints, path, request_timeout):
                    if path.endswith("/wake"):
                        clock[0] += 2.0
                        return [{"lifecycle": "AWAKE", "ready": True}]
                    return [{"lifecycle": "ASLEEP"}]

                def ready(*args):
                    clock[0] += 0.001
                    return [{"lifecycle": "AWAKE", "ready": True}]

                layout = Mock(endpoints=["a", "b", "c", "d"], admin_endpoints=["aa", "bb", "cc", "dd"])
                ends = [self.snapshot(3_000_000_000, 2) for _ in range(4)]
                with patch.object(benchmark, "snapshots_at", side_effect=observe), patch.object(
                    benchmark.time, "monotonic", side_effect=lambda: clock[0]
                ), patch.object(benchmark.time, "sleep"), patch.object(
                    benchmark, "parallel_post", side_effect=post
                ), patch.object(benchmark, "parallel_get", side_effect=ready) as get, patch.object(
                    benchmark, "block_window_ends", return_value=ends
                ):
                    window = benchmark.measure_window(
                        layout, Mock(), Mock(completed_transactions=200), 2, 10, [4], 1, 0, timeout, 300, 3,
                    )
                self.assertAlmostEqual(window.wake_requested_at, 0.2)
                self.assertAlmostEqual(window.wake_at, 2.2)
                self.assertEqual(get.call_count, polls)
                samples = [[
                    self.sample("a", 1, 100_000_000, 150_000_000),
                    self.sample("b", 2, 2_500_000_000, 2_900_000_000),
                ] for _ in range(4)]
                for sample in samples[1]:
                    sample.update(locally_proposed=True, pending_transactions_at_proposal="100", latency_ns="50000000")
                row, _ = benchmark.summarize(
                    "guppy", 1, 0, 100, 1, 800, 1, [4], window, samples,
                    Mock(generated_transactions=1000, retry_rounds=0),
                )
                self.assertTrue(row["valid"], row["invalid_reasons"])
                self.assertEqual(row["recovery_completed"], recovered)
                if recovered:
                    self.assertAlmostEqual(row["recovery_seconds"], 2.001)
                else:
                    self.assertIsNone(row["recovery_seconds"])

    def test_out_of_window_cleanup_records_wake_request_and_response(self) -> None:
        clock = [0.0]
        observations = iter([(0.0, 0), (0.2, 25), (0.3, 50)])

        def observe(*args):
            clock[0], sequence = next(observations)
            return [self.snapshot(int(clock[0] * 1e9), sequence) for _ in range(4)]

        def post(endpoints, path, timeout):
            if path.endswith("/wake"):
                clock[0] += 2.0
            return [{"lifecycle": "ASLEEP"}]

        def wait(seconds, *args):
            clock[0] += seconds

        layout = Mock(endpoints=["a", "b", "c", "d"], admin_endpoints=["aa", "bb", "cc", "dd"])
        with patch.object(benchmark, "snapshots_at", side_effect=observe), patch.object(
            benchmark.time, "monotonic", side_effect=lambda: clock[0]
        ), patch.object(benchmark.time, "sleep"), patch.object(benchmark, "wait_for", side_effect=wait), patch.object(
            benchmark, "parallel_post", side_effect=post
        ), patch.object(benchmark, "block_window_ends", return_value=[]):
            window = benchmark.measure_window(
                layout, Mock(), Mock(completed_transactions=0), 50, 10, [4], 25, 1, 30, 300, 3,
            )
        self.assertAlmostEqual(window.wake_requested_at, 1.2)
        self.assertAlmostEqual(window.wake_at, 3.2)
        self.assertIsNone(window.recovered_at)

    def test_supply_has_pipeline_headroom_and_captures_all_pending(self) -> None:
        args = benchmark.parse_args(["--protocol", "goldfish"])
        _, sizes = benchmark.validate_args(args)
        for block_size in sizes:
            batch_size = benchmark.transaction_batch_size(block_size, args.batch_size)
            capacity = max(block_size * args.pending_blocks, batch_size * 2)
            resources = tomllib.loads("\n".join(
                benchmark.resource_lines(capacity, args.pending_blocks, 4)
            ))["resources"]
            # Three resident ancestor blocks plus an atomic refill batch must
            # still leave more than one executable block of headroom.
            self.assertGreater(capacity - 3 * block_size - batch_size, block_size)
            self.assertGreaterEqual(
                block_size * resources["max_candidates_per_spend_key"],
                resources["max_pending_transactions"],
            )

    def test_explicit_batch_size_must_fit_one_request(self) -> None:
        args = benchmark.parse_args(
            [
                "--min-block-txs",
                "16000",
                "--max-block-txs",
                "16000",
                "--batch-size",
                "10001",
            ]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "per request"):
            benchmark.validate_args(args)

        args = benchmark.parse_args(
            [
                "--min-block-txs",
                "200",
                "--max-block-txs",
                "200",
                "--batch-size",
                "128",
            ]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "must divide"):
            benchmark.validate_args(args)

    def test_pending_window_must_fit_the_candidate_window(self) -> None:
        for count in (2, 4, 8):
            benchmark.validate_args(benchmark.parse_args(["--pending-blocks", str(count)]))
        for count in (1, 9):
            args = benchmark.parse_args(["--pending-blocks", str(count)])
            with self.assertRaisesRegex(benchmark.BenchmarkError, r"2\.\.=8"):
                benchmark.validate_args(args)

    def test_sleep_count_selects_non_ingress_replicas(self) -> None:
        args = benchmark.parse_args(
            [
                "--protocol",
                "guppy",
                "--faults",
                "10",
                "--sleep-bound",
                "20",
                "--sleep-count",
                "20",
                "--measure-blocks",
                "35",
                "--sleep-at-block",
                "17",
                "--sleep-for-seconds",
                "0",
            ]
        )
        benchmark.validate_args(args)
        selected = benchmark.selected_sleep_nodes(args, "guppy")
        self.assertEqual(len(selected), 20)
        self.assertNotIn(args.ingress_node, selected)

    def test_sleep_experiment_requires_one_protocol_and_an_in_window_wake(self) -> None:
        valid = benchmark.parse_args(
            [
                "--protocol",
                "guppy",
                "--sleep-node",
                "2",
                "--measure-blocks",
                "40",
                "--sleep-at-block",
                "20",
            ]
        )
        self.assertEqual(benchmark.validate_args(valid)[0], ["guppy"])

        multiple = benchmark.parse_args(
            ["--protocol", "guppy", "--protocol", "goldfish", "--sleep-node", "2"]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "one protocol"):
            benchmark.validate_args(multiple)

        outside = benchmark.parse_args(
            [
                "--protocol",
                "guppy",
                "--sleep-node",
                "2",
                "--measure-blocks",
                "20",
                "--sleep-at-block",
                "20",
            ]
        )
        with self.assertRaisesRegex(benchmark.BenchmarkError, "inside"):
            benchmark.validate_args(outside)

    def test_summary_uses_median_awake_non_ingress_node(self) -> None:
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
        window = benchmark.Window(starts, ends, 100, 2100, 2.0, None, None, None, 2)
        load = Mock(generated_transactions=10_000, retry_rounds=0)
        row, blocks = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, [], window, samples, load
        )
        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["reference_node"], 2)
        self.assertEqual(row["throughput_tps"], 100.0)
        self.assertEqual(row["latency_p95_ms"], 400.0)
        self.assertEqual(len(blocks), 2)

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
        window = benchmark.Window(starts, ends, 100, 3100, 3.0, None, None, None, 3)
        load = Mock(generated_transactions=10_000, retry_rounds=0)

        row, _ = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, [], window, samples, load
        )

        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["agreement_node_count"], 3)
        self.assertEqual(row["required_agreement_nodes"], 3)
        self.assertEqual(json.loads(row["outlier_nodes"]), [4])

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
        window = benchmark.Window(starts, ends, 0, 200, 3.0, None, None, None, 2)
        load = Mock(generated_transactions=1000, retry_rounds=0)
        row, blocks = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, [], window, samples, load,
        )
        self.assertTrue(row["valid"], row["invalid_reasons"])
        self.assertEqual(row["latency_boundary"], "SLOT_START")
        self.assertEqual([block["latency_ms"] for block in blocks], [520.0, 1520.0])
        self.assertEqual(benchmark.aggregate([row])[0]["latency_mean_ms"], 1020.0)
        goldfish, _ = benchmark.summarize(
            "goldfish", 1, 1, 100, 1, 800, 1, [], window, samples, load,
        )
        self.assertTrue(goldfish["valid"], goldfish["invalid_reasons"])
        self.assertEqual(goldfish["latency_boundary"], "SLOT_START")
        self.assertEqual(goldfish["latency_mean_ms"], row["latency_mean_ms"])

        # A slot that straddles the start must be excluded even if SEND is inside.
        for start in starts:
            start["now_ns"] = "125000000"
        row, blocks = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, [], window, samples, load,
        )
        self.assertEqual(row["latency_samples"], 1)
        self.assertEqual(row["latency_mean_ms"], 1520.0)
        self.assertEqual([block["included"] for block in blocks], [False, True])

        for sample in samples[1]:
            sample["latency_started_at_ns"] = None
        row, _ = benchmark.summarize(
            "guppy", 1, 1, 100, 1, 800, 1, [], window, samples, load,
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
        window = benchmark.Window(starts, ends, 100, 2100, 1.0, None, None, None, 2)
        load = Mock(generated_transactions=10_000, retry_rounds=0)

        row, blocks = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, [], window, samples, load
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
            "goldfish", 1, 0, 100, 1, 800, 1, [],
            benchmark.Window(starts, ends, 0, 200, 3.0, None, None, None, 3),
            samples, Mock(generated_transactions=1000, retry_rounds=0),
        )
        self.assertEqual(row["saturated_proposal_ratio"], 1.0)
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
        window = benchmark.Window(starts, ends, 100, 3100, 3.0, None, None, None, 3)
        load = Mock(generated_transactions=10_000, retry_rounds=0)

        row, _ = benchmark.summarize(
            "guppy", 1, 0, 100, 1, 400, 1, [], window, samples, load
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
        window = benchmark.Window(starts, ends, 0, 300, 3.0, None, None, None, 2)
        rows = benchmark.timeline_rows("guppy", 100, 1, window, samples)
        self.assertEqual([(row["node_id"], row["second"]) for row in rows], [(1, 0), (2, 0), (2, 1)])
        self.assertEqual([row["duration_seconds"] for row in rows], [0.2, 1.0, 0.25])
        self.assertEqual([row["throughput_tps"] for row in rows], [500.0, 100.0, 400.0])
        self.assertEqual(sum(row["duration_seconds"] * row["throughput_tps"] for row in rows), 300)

    def test_summary_requires_event_upper_bound_inside_node_window(self) -> None:
        starts = [self.snapshot(100_000_000_000) for _ in range(4)]
        ends = [self.snapshot(101_000_000_000, 2) for _ in range(4)]
        samples = [[
            self.sample("a", 1, 100_100_000_000, 100_300_000_000),
            self.sample("b", 2, 100_600_000_000, 100_800_000_000),
        ] for _ in range(4)]
        for sample in samples[1]:
            sample.update(locally_proposed=True, pending_transactions_at_proposal="100", latency_ns="200000000")
        for event_at, reason in [(0.8, ""), (1.0, "uncertain"), (1.2, "uncertain"), (1.6, "outside")]:
            with self.subTest(event_at=event_at):
                window = benchmark.Window(starts, ends, 0, 200, 2.0, 0.6, event_at, event_at, 2, 0.5, 0.6)
                row, _ = benchmark.summarize(
                    "guppy", 1, 0, 100, 1, 800, 1, [4], window, samples,
                    Mock(generated_transactions=1000, retry_rounds=0),
                )
                self.assertEqual(row["valid"], not reason, row["invalid_reasons"])
                self.assertEqual(row["recovery_completed"], not reason)
                self.assertEqual(row["recovered_at_seconds"], None if reason else event_at)
                self.assertIn(reason, row["invalid_reasons"])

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
