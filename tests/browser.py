"""End-to-end browser tests against a real loopback lab with two independent ledgers."""

import os
from pathlib import Path
import subprocess
import tempfile
import threading

from simulator.__main__ import make_server
from simulator.service import Lab


def main():
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder), instances=2)
        try:
            with make_server(lab) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    env = os.environ.copy()
                    env["LAB_URL"] = "http://127.0.0.1:" + str(server.server_port)
                    env["NODE_PATH"] = env.get(
                        "NODE_PATH",
                        str(
                            Path.home()
                            / ".cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules"
                        ),
                    )
                    subprocess.run(["node", "tests/ui.cjs"], env=env, check=True, timeout=150)
                finally:
                    server.shutdown()
                    thread.join()
        finally:
            lab.close()


if __name__ == "__main__":
    main()
