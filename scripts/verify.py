"""Run the repository's locked, offline verification matrix in sequence."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command: list[str], *, capture: bool = False) -> str:
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout if capture else ""


def check_dependencies(packages: list[dict]) -> set[str]:
    protocols = {
        package["name"] for package in packages
        if Path(package["manifest_path"]).parent.parent == ROOT / "src/consensus"
        and package["name"] not in {"consensus-api", "consensus-registry"}
    }
    for package in packages:
        scope = Path(package["manifest_path"]).relative_to(ROOT).parts[:2]
        for dependency in package["dependencies"]:
            if dependency["kind"] == "dev":
                continue
            if dependency["name"] in protocols and package["name"] != "consensus-registry":
                raise ValueError(f'{package["name"]} depends directly on {dependency["name"]}')
            if scope in {("src", "core"), ("src", "runtime")}:
                if dependency["name"] == "consensus-registry":
                    raise ValueError(f'{package["name"]} depends on the concrete selector')
    return protocols


def check_verifier_features(tree: str, protocol: str, protocols: set[str]) -> None:
    features: dict[str, set[str]] = {}
    for line in tree.splitlines():
        package, active = line.split("|", 1)
        name = package.split()[0]
        features.setdefault(name, set()).update(active.removesuffix(" (*)").split(","))
    if protocol not in features or "consensus-api" not in features:
        raise ValueError(f"missing isolated verifier packages for {protocol}")
    for name in protocols & features.keys():
        if name != protocol or features[name] & {"engine", "human-config"}:
            raise ValueError(f"isolated verifier includes {name}: {sorted(features[name])}")
    if "engine-support" in features["consensus-api"]:
        raise ValueError("isolated verifier includes consensus-api/engine-support")


def main() -> None:
    print("revision: " + run(["git", "rev-parse", "HEAD"], capture=True).strip(), flush=True)
    print("working tree:\n" + run(["git", "status", "--short"], capture=True), flush=True)
    run(["rustc", "-Vv"])
    run(["cargo", "--version"])
    metadata = json.loads(run(["cargo", "metadata", "--no-deps", "--format-version=1",
                               "--locked", "--offline"], capture=True))
    protocols = check_dependencies(metadata["packages"])
    run(["cargo", "fmt", "--all", "--", "--check"])
    for extra in ([], ["--all-features"]):
        common = ["--workspace", "--all-targets", *extra, "--locked", "--offline"]
        run(["cargo", "clippy", *common, "--", "-D", "warnings"])
        run(["cargo", "test", *common])
    run(["cargo", "check", "-p", "guppy-node", "--no-default-features", "--locked", "--offline"])
    for protocol in sorted(protocols):
        isolated = ["-p", "consensus-registry", "--no-default-features", "--features",
                    "verifier-only-" + protocol.removeprefix("consensus-"), "--locked", "--offline"]
        run(["cargo", "check", *isolated])
        tree = run(["cargo", "tree", *isolated, "--edges", "normal", "--prefix", "none",
                    "--format", "{p}|{f}"], capture=True)
        check_verifier_features(tree, protocol, protocols)
        print(f"isolated features OK: {protocol}", flush=True)
    run([sys.executable, "-m", "unittest", "discover", "-s", "scripts/tests"])
    run(["git", "diff", "--check"])
    print("verification passed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, ValueError) as error:
        print(f"verification failed: {error}", file=sys.stderr)
        sys.exit(1)
