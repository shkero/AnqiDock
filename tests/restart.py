"""Measured offline crash exercise. The injected exit only occurs in a disposable child."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tracemalloc

from anqidock.dockcore import transfer
from anqidock.dockcore.guard import digest
from simulator.service import Lab


def report(root, event, **evidence):
    data = dict(event=event, python_peak=tracemalloc.get_traced_memory()[1], **evidence)
    if os.name == "posix":
        import resource

        data["rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    with (root / "events").open("a", encoding="utf-8") as f:
        f.write(json.dumps(data) + "\n")


def child(root, mib):
    lab = Lab(root, count=3, anomalies=False, fixture_transfer=True)
    uid = next(iter(lab.src.state()["instances"]))
    target = next(iter(lab.dst.state()["instances"]))
    flow = lab.flow
    gen = lab.src.state()["dbs"]["b_example_com"]["gen"]
    source = lab.src.volume(gen) / "files/public/uploads/stream.bin"
    h = hashlib.sha256()
    with source.open("xb") as f:
        for _ in range(mib * 4):
            piece = os.urandom(262144)
            f.write(piece)
            h.update(piece)
    tracemalloc.start()
    code = flow.receive(target, 1, (mib * 6 + 8) * 1024**2)
    j = flow.pair(uid, [3], code)
    flow.approve(j["id"], j["hash"], True)
    flow.confirm(j["id"], j["hash"], True)
    chunks = 0

    def fault(step, sid):
        nonlocal chunks
        if step == "chunk":
            chunks += 1
            if chunks == 5:
                report(
                    root,
                    "interrupted",
                    chunks=chunks,
                    job=j["id"],
                    gen=j["rows"][0]["generation"],
                    control=digest(lab.src.state()),
                    source=h.hexdigest(),
                    stride=flow.chunk_size,
                )
                os._exit(72)

    flow.interrupt = fault
    flow.run(j["id"])
    raise RuntimeError("crash injection did not run")


def resume(root):
    first = json.loads((root / "events").read_text("utf-8").splitlines()[0])
    partial = transfer.get_receive_status(root / "target/stage" / first["gen"] / "files.tgz")
    assert partial and not partial["completed"] and partial["generation"] == first["gen"]
    tracemalloc.start()
    # Opening an old ledger in the default lab must not restart an import.
    idle = Lab(root)
    idle.close()
    assert idle.flow.job(first["job"])["rows"][0]["phase"] == "IMPORTING"
    assert digest(idle.src.state()) == first["control"]
    # Only the disposable fixture may exercise the legacy import path.
    lab = Lab(root, fixture_transfer=True)
    lab.close()
    j = lab.flow.job(first["job"])
    r = j["rows"][0]
    assert r["phase"] == "PENDING_CUTOVER" and r["generation"] == first["gen"], r.get("error")
    assert digest(lab.src.state()) == first["control"]
    actual = lab.dst.volume(first["gen"]) / "files/public/uploads/stream.bin"
    assert transfer.sha256_file(actual) == first["source"]
    assert not any(lab.src.stage.iterdir()) and not any(lab.dst.stage.iterdir())
    report(
        root,
        "verified",
        phase=r["phase"],
        resumed_file_bytes=partial["received_bytes"],
        attachment_bytes=actual.stat().st_size,
        source_unchanged=True,
        stages_released=True,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mib", type=int, default=32)
    parser.add_argument("--child", type=Path)
    parser.add_argument("--resume", type=Path)
    args = parser.parse_args()
    if args.child:
        return child(args.child, args.mib)
    if args.resume:
        return resume(args.resume)
    if not 2 <= args.mib <= 256:
        parser.error("choose a size from 2 through 256 MiB")
    with tempfile.TemporaryDirectory(prefix="anqidock-restart-") as tmp:
        start = time.monotonic()
        command = [sys.executable, "-B", "-m", "tests.restart", "--mib", str(args.mib)]
        result = subprocess.run(command + ["--child", tmp], timeout=300)
        if result.returncode != 72:
            raise RuntimeError("unexpected subprocess exit")
        subprocess.run(command + ["--resume", tmp], timeout=300, check=True)
        for line in (Path(tmp) / "events").read_text("utf-8").splitlines():
            data = json.loads(line)
            for key in ("control", "gen", "source", "job"):
                data.pop(key, None)
            print(json.dumps(data))
        print("Wall seconds", round(time.monotonic() - start, 2))


if __name__ == "__main__":
    main()
