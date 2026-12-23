"""Exercise the production reader across processes in a disposable Linux fixture."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "events"))
from events import FILE, Reader
from test_events import line


def read(root, expected):
    assert os.getuid() == 65532 and os.getgid() == 101
    received = []
    reader = Reader(root / "input", root / "state/offset.json", received.extend)
    try:
        while reader.poll():
            pass
        assert len(received) == expected, (len(received), expected)
    finally:
        reader.close()


def fixture():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        logs = root / "input"
        logs.mkdir()
        os.chown(logs, 0, 101)
        logs.chmod(0o750)
        state = root / "state"
        state.mkdir(mode=0o700)
        os.chown(state, 65532, 101)
        active = logs / FILE

        def check(count):
            subprocess.run([sys.executable, "-B", __file__, tmp, str(count)], check=True,
                           user=65532, group=101, extra_groups=[])

        active.write_bytes(line())
        active.chmod(0o644)
        check(0)  # Initial start skips existing history.
        with active.open("ab") as stream:
            stream.write(line())
        check(1)
        check(0)
        active.rename(logs / "old")
        active.write_bytes(line())
        os.chown(active, 101, 101)
        active.chmod(0o640)
        check(1)  # New inode while stopped. Expect a possible_gap diagnostic.
        check(0)
        print("PASS reader UID 65532, checkpoint restart and replacement file")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        fixture()
    else:
        read(Path(sys.argv[1]), int(sys.argv[2]))
