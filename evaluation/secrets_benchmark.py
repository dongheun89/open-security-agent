"""Evaluate the secret scanner against Gitleaks' own test fixtures."""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from open_security_agent.secret_scan import GITLEAKS_VERSION, scan

UPSTREAM_COMMIT = "6eaad039603a4de39fddd1cf5f727391efe9974e"
UPSTREAM = "https://github.com/gitleaks/gitleaks"


def evaluate(directory, gitleaks_binary):
    revision = subprocess.check_output(
        ["git", "-C", str(directory), "rev-parse", "HEAD"], text=True
    ).strip()
    if revision != UPSTREAM_COMMIT:
        raise ValueError(
            f"Expected Gitleaks checkout at {UPSTREAM_COMMIT}, got {revision}. "
            f"Run: git -C {directory} checkout {UPSTREAM_COMMIT}"
        )

    version = subprocess.run(
        [str(gitleaks_binary), "version"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True,
    ).stdout.strip()
    if version != GITLEAKS_VERSION:
        raise ValueError(
            f"Expected Gitleaks {GITLEAKS_VERSION}, got {version}. "
            f"Install the official {GITLEAKS_VERSION} release."
        )

    fixtures_dir = directory / "testdata"
    if not fixtures_dir.exists():
        raise ValueError(f"Missing testdata folder at {fixtures_dir}")

    results = []
    for path in sorted(fixtures_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(directory).as_posix()
        try:
            out = scan(gitleaks_binary, directory, rel)
        except ValueError:
            results.append({"fixture": rel, "unsupported": True})
            continue
        evidence = json.loads(out["projected_export_json"])
        results.append({
            "fixture": rel,
            "rule_ids": sorted({item["RuleID"] for item in evidence}),
            "count": len(evidence),
        })

    return {
        "upstream": UPSTREAM,
        "revision": revision,
        "cases": len(results),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="path to a Gitleaks git checkout")
    parser.add_argument("--gitleaks", type=Path, default=shutil.which("gitleaks"),
                        help="path to the Gitleaks executable (default: search PATH)")
    parser.add_argument("--check", type=Path,
                        help="fail if result differs from published baseline")
    args = parser.parse_args()

    if args.gitleaks is None:
        parser.error("Gitleaks executable not found; pass --gitleaks <path> or add it to PATH")

    data = evaluate(args.checkout, args.gitleaks)

    if args.check and json.loads(args.check.read_text()) != data:
        parser.exit(1, "Benchmark differs from baseline.\n")

    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
    
