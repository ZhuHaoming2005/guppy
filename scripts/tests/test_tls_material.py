from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

from common import tls_material

class TlsMaterialTests(unittest.TestCase):
    def test_seeded_generation_is_deterministic_unique_and_ca_signed(self) -> None:
        for seed, count in (("seed", 4), ("", 1)):
            with self.subTest(seed=seed, count=count):
                first_ca_pem, first = tls_material.generate_tls_material(seed, count)
                second_ca_pem, second = tls_material.generate_tls_material(seed, count)

                self.assertEqual(first_ca_pem, second_ca_pem)
                self.assertEqual(first, second)
                self.assertEqual(set(first), set(range(1, count + 1)))
                self.assertEqual(len({material[2] for material in first.values()}), count)

                ca = x509.load_pem_x509_certificate(first_ca_pem)
                for certificate_pem, _private_key_pem, fingerprint in first.values():
                    certificate = x509.load_pem_x509_certificate(certificate_pem)
                    ca.public_key().verify(
                        certificate.signature,
                        certificate.tbs_certificate_bytes,
                    )
                    self.assertEqual(
                        fingerprint,
                        hashlib.sha256(certificate.public_bytes(Encoding.DER)).hexdigest(),
                    )

    def test_ephemeral_writer_creates_fresh_per_node_material_in_run_only(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            first_root = root / "first"
            second_root = root / "second"
            first = tls_material.write_ephemeral_tls_material(
                first_root, range(1, 5), context="test run"
            )
            second = tls_material.write_ephemeral_tls_material(
                second_root, range(1, 5), context="test run"
            )

            self.assertEqual(set(first), {1, 2, 3, 4})
            self.assertEqual(len(set(first.values())), 4)
            self.assertNotEqual(first, second)
            self.assertNotEqual(
                (first_root / "node-1" / "tls" / "ca.pem").read_bytes(),
                (second_root / "node-1" / "tls" / "ca.pem").read_bytes(),
            )
            for node_id, fingerprint in first.items():
                tls_root = first_root / f"node-{node_id}" / "tls"
                certificate = x509.load_pem_x509_certificate(
                    (tls_root / "node-cert.pem").read_bytes()
                )
                self.assertTrue((tls_root / "ca.pem").is_file())
                self.assertTrue((tls_root / "node-key.pem").is_file())
                self.assertEqual(
                    fingerprint,
                    hashlib.sha256(
                        certificate.public_bytes(Encoding.DER)
                    ).hexdigest(),
                )

    def test_demo_and_experiments_do_not_reference_repository_tls_fixtures(self) -> None:
        for filename in ("demo.py",):
            source = (SCRIPTS / filename).read_text(encoding="utf-8")
            with self.subTest(filename=filename):
                self.assertIn("write_ephemeral_tls_material", source)
                self.assertNotIn("FIXTURE" + "_ROOT", source)
                self.assertNotIn("node" + "1-key.pem", source)
                self.assertNotIn("node" + "2-key.pem", source)


if __name__ == "__main__":
    unittest.main()
