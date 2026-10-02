from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify


class VerificationTests(unittest.TestCase):
    def test_contract_guards_reject_production_edges_and_unified_verifier_features(self):
        protocols = {"consensus-guppy", "consensus-goldfish"}
        packages = [
            {"name": name, "manifest_path": str(verify.ROOT / f"src/consensus/{name.removeprefix('consensus-')}/Cargo.toml"),
             "dependencies": []} for name in protocols
        ]
        node = {"name": "guppy-node", "manifest_path": str(verify.ROOT / "src/apps/bin/node/Cargo.toml"),
                "dependencies": [{"name": "consensus-guppy", "kind": "dev"}]}
        self.assertEqual(verify.check_dependencies([*packages, node]), protocols)
        node["dependencies"][0]["kind"] = None
        with self.assertRaises(ValueError):
            verify.check_dependencies([*packages, node])
        node["name"] = "consensus-registry"
        self.assertEqual(verify.check_dependencies([*packages, node]), protocols)
        node["name"] = "runtime-host"
        node["manifest_path"] = str(verify.ROOT / "src/runtime/host/Cargo.toml")
        node["dependencies"][0] = {"name": "consensus-registry", "kind": "build"}
        with self.assertRaises(ValueError):
            verify.check_dependencies([*packages, node])
        tree = "consensus-api v0.1.0|\nconsensus-guppy v0.1.0|\nconsensus-api v0.1.0| (*)\n"
        verify.check_verifier_features(tree, "consensus-guppy", protocols)
        for bad in (tree + "consensus-guppy v0.1.0|engine\n",
                    tree + "consensus-guppy v0.1.0|human-config\n",
                    tree + "consensus-api v0.1.0|engine-support\n",
                    tree + "consensus-goldfish v0.1.0|\n", "consensus-api v0.1.0|\n"):
            with self.subTest(tree=bad), self.assertRaises(ValueError):
                verify.check_verifier_features(bad, "consensus-guppy", protocols)
