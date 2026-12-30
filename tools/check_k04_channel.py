#!/usr/bin/env python3
"""Exercise the local registered channel, then compile it freestanding."""

from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import setup_k02_toolchain as setup
from tools.check_k02_core import digest, execute, test_count


def build(work: Path, target: str | None) -> str:
    command = [str(setup.PREFIX / "bin/rustc"), "--edition=2024", "-Dwarnings",
               "-Copt-level=1", "--remap-path-prefix", f"{ROOT}=.",
               "--out-dir", str(work), "-L", f"dependency={work}"]
    if target:
        command.extend(["--target", target])
    for crate, source in (("tessryn_owned_memory", "lib"), ("tessryn_channel", "channel")):
        execute([*command, "--crate-type=rlib", "--crate-name", crate,
                 f"kernel-core/{source}.rs"], work=work)
        command.extend(["--extern", f"{crate}={work}/lib{crate}.rlib"])
    example = "kernel-core/channel_example.rs"
    if target:
        execute([*command, "--crate-type=rlib", example], work=work)
        return digest(work / "libchannel_example.rlib")
    execute([*command, "--test", example], work=work)
    return execute([str(work / "channel_example"), "--test-threads=1"], work=work)


def main() -> int:
    try:
        identity = setup.verified_setup()
        with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="k04-") as directory:
            work = Path(directory)
            host = build(work, None)
            print(host)
            if test_count(host) != 17:
                raise ValueError("unexpected number of registered-channel tests")
            target = "x86_64-unknown-none"
            example_hash = build(work, target)
            if setup.verified_setup() != identity:
                raise ValueError("toolchain changed during verification")
            print(f"{target} channel example compiled, SHA-256 {example_hash}")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"K04 verification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
