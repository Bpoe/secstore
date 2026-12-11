"""Exercise the packaged CLI with synthetic input, PTYs, and concurrent processes."""

import concurrent.futures
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import termios

BINARY = str(Path(sys.argv[1]).resolve())
NAME = "app/nested/password"
PROMPT = b"Enter secret: "


def run(env, *args, input=None, stdin=None, success=True):
    result = subprocess.run(
        [BINARY, *args], env=env, input=input, stdin=stdin, capture_output=True, timeout=10
    )
    assert (result.returncode == 0) == success, (args, result.stderr)
    return result


def get(env, name=NAME, *args):
    result = run(env, "get", "--name", name, *args)
    assert not result.stderr
    return result.stdout


def add(env, value, name=NAME):
    return run(env, "add", "--name", name, input=value)


def interactive(env, keys, success, lock_path=None):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)

    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    try:
        with subprocess.Popen(
            [BINARY, "add", "--name", NAME],
            env=env,
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
            preexec_fn=controlling_terminal,
        ) as child:
            transcript = bytearray()
            try:
                while PROMPT not in transcript:
                    assert select.select([master], [], [], 5)[0], "missing prompt"
                    transcript.extend(os.read(master, 4096))
                assert not termios.tcgetattr(slave)[3] & termios.ECHO
                if lock_path is not None:
                    with lock_path.open("rb") as lock:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.write(master, keys)
                assert child.communicate(timeout=5)[0] == b""
                assert (child.returncode == 0) == success
                assert termios.tcgetattr(slave) == before, "terminal settings changed"
                while select.select([master], [], [], 0)[0]:
                    try:
                        transcript.extend(os.read(master, 4096))
                    except OSError as err:
                        if err.errno != errno.EIO:
                            raise
                        break
                assert b"synthetic" not in transcript, "interactive input was echoed"
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)


def main():
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        vault, runtime = base / "vault", base / "runtime"
        env = dict(os.environ, SECSTORE_VAULT_DIR=str(vault), SECSTORE_RUN_DIR=str(runtime))
        assert get(env) == b""
        assert not vault.exists()
        interactive(env, b"synthetic-cancel\x03", success=False)
        assert not vault.exists()
        interactive(env, b"synthetic-enter\r", success=True)
        assert get(env) == b"synthetic-enter"

        lock = vault / ".lock"
        interactive(env, b"synthetic-cancel\x03", success=False, lock_path=lock)
        interactive(env, b"\x04", success=False, lock_path=lock)
        assert get(env) == b"synthetic-enter"
        assert get(env, NAME, "--vault", "secstore") == b"synthetic-enter"
        for other in ("unknown", "../vault", ""):
            assert get(env, NAME, "--vault", other) == b""
        assert not run(env, "get", "--name", "../identity.txt", success=False).stdout
        assert b"unknown command" in run(env, "init", success=False).stderr

        values = (b" \t\n\xff\x00\n", b"", b" \tend\n\n")
        for value in values:
            result = add(env, value)
            assert not result.stdout and PROMPT not in result.stderr
            assert get(env) == value
        with tempfile.TemporaryFile() as redirected:
            redirected.write(values[0])
            redirected.seek(0)
            result = run(env, "add", "--name", NAME, stdin=redirected)
            assert not result.stdout and PROMPT not in result.stderr
        with lock.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                assert list(pool.map(lambda _: get(env), range(8))) == [values[0]] * 8
        assert not runtime.exists()

        # Every racing first add must be readable with the one published key.
        fresh = base / "new" / "vault"
        env["SECSTORE_VAULT_DIR"] = str(fresh)

        def first_add(i):
            add(env, f"synthetic-{i}".encode(), f"race/key-{i}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(first_add, range(8)))
        identity = (fresh / "identity.txt").read_bytes()
        for i in range(8):
            assert get(env, f"race/key-{i}") == f"synthetic-{i}".encode()
        add(env, b"synthetic-replacement", "race/key-0")
        assert (fresh / "identity.txt").read_bytes() == identity
        assert not runtime.exists()


if __name__ == "__main__":
    main()
