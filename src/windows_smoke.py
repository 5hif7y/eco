"""Exercise ECO end to end on an interactive Windows x64 host with Python 3."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import msvcrt
import os
from pathlib import Path
import queue
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

if sys.platform == "win32":
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel.WaitNamedPipeW.restype = wintypes.BOOL
    kernel.PeekNamedPipe.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.PeekNamedPipe.restype = wintypes.BOOL
    kernel.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    kernel.GetNamedPipeServerProcessId.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    user = ctypes.WinDLL("user32", use_last_error=True)
    user.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user.FindWindowW.restype = wintypes.HWND
    user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user.PostMessageW.restype = wintypes.BOOL

WM_COMMAND, IDYES, IDNO = 0x0111, 6, 7


def await_pipe(name, process):
    until = time.monotonic() + 5
    while time.monotonic() < until and process.poll() is None:
        if kernel.WaitNamedPipeW(name, 50):
            return
        time.sleep(0.02)
    raise AssertionError(f"Named Pipe did not start ({process.poll()})")


def read_exact(pipe, size, deadline):
    data = bytearray()
    handle = msvcrt.get_osfhandle(pipe.fileno())
    while len(data) < size:
        available = wintypes.DWORD()
        if not kernel.PeekNamedPipe(handle, None, 0, None, ctypes.byref(available), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if available.value:
            part = pipe.read(min(available.value, size-len(data)))
            if not part:
                raise EOFError("Named Pipe closed")
            data += part
        else:
            if time.monotonic() >= deadline:
                raise TimeoutError("Timed out reading from Named Pipe")
            time.sleep(0.005)
    return bytes(data)


def receive(pipe, deadline):
    size = int.from_bytes(read_exact(pipe, 2, deadline), "little")
    assert 0 < size <= 1136
    frame = read_exact(pipe, size, deadline)
    if frame[0] == 38:
        raise AssertionError(frame[1:].decode(errors="replace"))
    return frame[0], frame[1:]


def transmit(pipe, op, body=b""):
    frame = struct.pack("<HB", len(body)+1, op) + body
    assert pipe.write(frame) == len(frame)


def check_pty(name):
    command = (
        "import os,sys; "
        "print('ECO_READY', flush=True); sys.stdin.readline(); "
        "sz=os.get_terminal_size(); print(f'ECO_SIZE_{sz.columns}_{sz.lines}', flush=True)"
    )
    body = struct.pack("<IBHH", 10000, 1, 25, 80) + (
        "\0".join([".", sys.executable, "-u", "-c", command]) + "\0"
    ).encode()
    with open(name, "r+b", buffering=0) as pipe:
        transmit(pipe, 9, body)
        output = bytearray()
        deadline = time.monotonic() + 8
        while b"ECO_READY" not in output:
            op, data = receive(pipe, deadline)
            assert op == 32, (op, data)
            output += data
        transmit(pipe, 22, struct.pack("<HH", 30, 110))
        transmit(pipe, 20, b"\r")
        while True:
            op, data = receive(pipe, deadline)
            if op == 37:
                assert data == bytes(4), data
                break
            assert op == 32, (op, data)
            output += data
        assert b"ECO_SIZE_110_30" in output, output



def stop_test_daemon(name):
    # The generated pipe name belongs exclusively to this test.
    with open(name, "r+b", buffering=0) as pipe:
        pid = wintypes.ULONG()
        if not kernel.GetNamedPipeServerProcessId(msvcrt.get_osfhandle(pipe.fileno()), ctypes.byref(pid)):
            raise ctypes.WinError(ctypes.get_last_error())
        process = kernel.OpenProcess(1, False, pid.value)
        if not process:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not kernel.TerminateProcess(process, 0):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(process)


def tunnel_refused(kind, local, payload):
    # The relay accepts locally and the server refuses the target, so no echo ever comes back.
    deadline = time.monotonic() + 4
    while True:
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.settimeout(1)
            address = ("127.0.0.1", local)
            try:
                if kind == socket.SOCK_DGRAM:
                    probe.sendto(payload, address)
                    probe.recvfrom(1024)
                    return False
                probe.connect(address)
                try:
                    probe.sendall(payload)
                    probe.shutdown(socket.SHUT_WR)
                    return b"".join(iter(lambda: probe.recv(1024), b"")) == b""
                except (ConnectionAbortedError, ConnectionResetError):
                    return True  # The relay drops the connection the server refused.
            except TimeoutError:
                return True
            except (ConnectionRefusedError, ConnectionResetError):
                # Not listening yet, or a datagram sent before the relay listened.
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)


def check_tunnels(background, base, env, expose):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as service, ThreadPoolExecutor(max_workers=1) as pool:
            service.bind(("127.0.0.1", 0))
            service.settimeout(8)
            if kind == socket.SOCK_STREAM:
                service.listen()

            def echo():
                if kind == socket.SOCK_DGRAM:
                    data, origin = service.recvfrom(1024)
                    service.sendto(data, origin)
                else:
                    # A probe that timed out before the relay listened can still connect when
                    # Windows retries its SYN; the relay forwards it empty, so skip it.
                    data = bytearray()
                    while not data:
                        conn, _ = service.accept()
                        with conn:
                            conn.settimeout(5)
                            for block in iter(lambda: conn.recv(1024), b""):
                                data += block
                            conn.sendall(data)

            expected = pool.submit(echo)
            with socket.socket(socket.AF_INET, kind) as reserve:
                reserve.bind(("127.0.0.1", 0))
                local = reserve.getsockname()[1]
            target = service.getsockname()[1]
            command = "forward" if kind == socket.SOCK_STREAM else "forward-udp"
            protocol = "tcp" if kind == socket.SOCK_STREAM else "udp"
            with background(command, f"127.0.0.1:{local}", f"127.0.0.1:{target}",
                            directory=base, env=env) as relay:
                payload = b"eco tunnel test" * 10
                # Tunneling is closed until the operator exposes this target to this peer.
                assert tunnel_refused(kind, local, payload), f"{protocol} target reachable unexposed"
                expose(protocol, f"127.0.0.1:{target}")
                deadline = time.monotonic() + 4
                while True:
                    assert relay.poll() is None
                    with socket.socket(socket.AF_INET, kind) as probe:
                        probe.settimeout(0.5)
                        address = ("127.0.0.1", local)
                        try:
                            if kind == socket.SOCK_DGRAM:
                                probe.sendto(payload, address)
                                output, _ = probe.recvfrom(1024)
                            else:
                                probe.connect(address)
                                probe.sendall(payload)
                                probe.shutdown(socket.SHUT_WR)
                                output = b"".join(iter(lambda: probe.recv(1024), b""))
                            assert output == payload
                            break
                        # Windows reports a datagram sent before the relay listens as a reset.
                        except (TimeoutError, ConnectionRefusedError, ConnectionResetError):
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.02)
                expected.result(timeout=2)
                expose(protocol, f"127.0.0.1:{target}", revoke=True)
                assert tunnel_refused(kind, local, payload), f"{protocol} target reachable after revocation"


def check_breakaway(run, base, env):
    # A grandchild that asks to break away from the job outlives `run`; an ordinary one ends
    # with the command, as the session start of an editor and a stray helper do.
    detached, attached = base / "detached-alive", base / "attached-alive"
    later = "import sys,time;time.sleep(2);open(sys.argv[1],'w').close()"
    script = ("import subprocess as s,sys;"
              "quiet=dict(stdin=s.DEVNULL,stdout=s.DEVNULL,stderr=s.DEVNULL);"
              f"s.Popen([sys.executable,'-c',{later!r},sys.argv[1]],"
              "creationflags=s.CREATE_BREAKAWAY_FROM_JOB|s.DETACHED_PROCESS,**quiet);"
              f"s.Popen([sys.executable,'-c',{later!r},sys.argv[2]],"
              "creationflags=s.CREATE_NO_WINDOW,**quiet)")
    run("run", "--", sys.executable, "-c", script, detached, attached, env=env)
    deadline = time.monotonic() + 8
    while not detached.exists():
        assert time.monotonic() < deadline, "a process that broke away did not outlive run"
        time.sleep(0.05)
    time.sleep(1)
    assert not attached.exists(), "an ordinary child outlived run"


def check_pairing(binary, base, run, root):
    home, server_key, client_key = base / "pair-home", base / "pair-server.key", base / "pair-client.key"
    home.mkdir()
    server_public = run("keygen", server_key).stdout.decode().strip()
    client_public = run("keygen", client_key).stdout.decode().strip()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{reserve.getsockname()[1]}"
    clients = base / "pair-clients"
    env = {**os.environ, "ECO_HOME": str(home), "ECO_KEY": str(client_key),
           "ECO_ADDR": address, "ECO_SOCKET": r"\\.\pipe\eco-win-pair-" + uuid.uuid4().hex}
    for name in ("ECO_PEER", "ECO_CAPABILITY", "ECO_BULK_TCP", "ECO_INVITE"):
        env.pop(name, None)
    invites = Path(str(clients) + ".invites")

    def invite(label):
        secret = run("invite", clients, label).stdout.decode().strip()
        assert len(secret) == 64, secret
        return secret
    server = subprocess.Popen([binary, "serve", address, server_key, clients, root, "read"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(line) for line in server.stdout], daemon=True).start()

    def server_line(text):
        deadline = time.monotonic() + 10
        while True:
            line = lines.get(timeout=max(deadline - time.monotonic(), 0.01)).decode()
            if text in line:
                return line

    def request(button, secret):
        client = subprocess.Popen([binary, "pair", address, "laptop"], env={**env, "ECO_INVITE": secret},
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # The server shows the operator's label for the invitation and, apart, the client's name.
        logged = server_line("pairing request from tester (calls itself laptop)")
        code = client.stdout.readline().decode().split()[2]
        assert logged.rstrip().endswith(f"with code {code}"), (logged, code)
        # The dialog's title carries the server's code, so finding it proves both codes match.
        title, deadline = f"eco pairing {code}", time.monotonic() + 10
        while not (dialog := user.FindWindowW(None, title)):
            assert time.monotonic() < deadline, f"no dialog titled {title}"
            time.sleep(0.05)
        assert user.PostMessageW(dialog, WM_COMMAND, button, 0)
        output, error = client.communicate(timeout=10)
        return client.returncode, output, error

    try:
        server_line("listening")
        assert run("ping", env=env, checked=False).returncode != 0  # Unknown server.
        # Pairing is closed without an invitation: no reply, and no request reaches the operator.
        closed = run("pair", address, "laptop", env=env, checked=False)
        assert closed.returncode != 0 and b"ECO_INVITE" in closed.stderr, closed.stderr
        made_up = run("pair", address, "laptop", env={**env, "ECO_INVITE": "ab" * 32}, checked=False)
        assert made_up.returncode != 0 and b"no pairing reply" in made_up.stderr, made_up.stderr
        assert lines.empty(), "a request without an invitation reached the server"
        denied = invite("tester")
        status, _, error = request(IDNO, denied)
        assert status != 0 and b"denied" in error, error
        assert not clients.exists()
        # A denial revokes the invitation, so it cannot raise a second request.
        assert run("trust", "list", invites).stdout.decode().split("\t")[4].strip() == "revoked"
        reused = run("pair", address, "laptop", env={**env, "ECO_INVITE": denied}, checked=False)
        assert reused.returncode != 0 and b"no pairing reply" in reused.stderr, reused.stderr
        status, output, error = request(IDYES, invite("tester"))
        assert status == 0, error
        assert server_public.encode() in output, output
        assert run("trust", "list", clients).stdout.decode().split("\t")[:2] == [client_public, "tester"]
        # The new invitation dropped the revoked one, and the approval removed the new one.
        assert run("trust", "list", invites).stdout == b"", run("trust", "list", invites).stdout
        assert run("trust", "list", home / "servers").stdout.decode().split("\t")[:2] == [server_public, address]
        assert run("ping", env=env).stdout.startswith(b"pong")
        assert run("stat", ".", env=env).stdout.startswith(b"directory")
        stop_test_daemon(env["ECO_SOCKET"])
        run("trust", "revoke", clients, client_public)  # Revocation applies to the next handshake.
        assert run("ping-early", address, client_key, server_public, env=env, checked=False).returncode != 0
    finally:
        server.terminate()
        server.wait(timeout=5)


def main():
    if sys.platform != "win32":
        raise SystemExit("This smoke test requires Windows.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default=Path(__file__).resolve().parents[1] / "bin/eco.exe")
    binary = parser.parse_args().binary.resolve()

    def run(*args, env=None, data=None, checked=True):
        result = subprocess.run([binary, *args], env=env, input=data, capture_output=True,
                                timeout=18, check=False)
        if checked:
            assert result.returncode == 0, (args, result.returncode, result.stderr)
        return result

    @contextmanager
    def background(*args, directory, env):
        with tempfile.TemporaryFile(dir=directory) as log:
            process = subprocess.Popen([binary, *args], env=env, stdout=log, stderr=log)
            try:
                yield process
            except BaseException:
                log.seek(0)
                print(log.read().decode(errors="replace"), file=sys.stderr)
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=5)

    with tempfile.TemporaryDirectory(prefix="eco-win-") as folder:
        base = Path(folder)
        root, home = base / "remote-é", base / "home"
        root.mkdir()
        nested = root / "nested directory"
        nested.mkdir()
        outside = base / "outside"
        outside.mkdir()
        (outside / "outside.txt").write_bytes(b"outside the scope")

        server_key = base / "server.key"
        client_key = base / "client.key"
        server_public = run("keygen", server_key).stdout.decode().strip()
        client_public = run("keygen", client_key).stdout.decode().strip()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        address = f"127.0.0.1:{port}"
        pipe = r"\\.\pipe\eco-win-test-" + uuid.uuid4().hex
        # Without ECO_JOBS the server keeps jobs in a private ECO_HOME/jobs that it creates.
        env = {**os.environ, "ECO_SOCKET": pipe, "ECO_ADDR": address,
               "ECO_KEY": str(client_key), "ECO_PEER": server_public, "ECO_HOME": str(home)}
        for name in ("ECO_CAPABILITY", "ECO_BULK_TCP", "ECO_JOBS"):
            env.pop(name, None)
        bulk = {**env, "ECO_BULK_TCP": "1"}
        clients = base / "clients"
        run("trust", "add", clients, client_public, "smoke")
        server_args = ("serve", address, server_key, clients, root, "run")
        client_args = ("client", pipe, address, client_key, server_public)
        with background(*server_args, directory=base, env=bulk):
            with background(*client_args, directory=base, env=env) as client:
                await_pipe(pipe, client)
                assert run("ping", env=env).stdout.startswith(b"pong")
                run("ping-early", address, client_key, server_public, env=env)

                for cwd, expected in (((), root), (("--cwd", nested.name), nested)):
                    result = run("run", *cwd, "--", "cmd.exe", "/d", "/u", "/c", "cd", env=env)
                    assert not result.stderr, result.stderr
                    assert Path(result.stdout.decode("utf-16-le").strip()).samefile(expected), result.stdout

                data = bytes(range(256)) * 1000
                source, copied = base / "source-é", base / "copied-é"
                source.write_bytes(data)
                run("put", source, "payload-é", env=env)
                assert run("stat", "payload-é", env=env).stdout.startswith(b"file\t256000\t")
                assert run("get", "payload-é", copied, env=env).returncode == 0
                assert copied.read_bytes() == data
                # write reads stdin until the pipe closes, which Windows reports as a broken pipe.
                for size in (0, 1, len(data)):
                    run("write", "piped-é", env=env, data=data[:size])
                    assert run("read", "piped-é", env=env).stdout == data[:size]
                run("put", source, "payload-é", env=bulk)  # Exercise atomic replacement.
                run("get", "payload-é", copied, env=bulk)
                assert copied.read_bytes() == data
                # A handshake that completes without a poll left the accepted socket with the
                # listener's event selection, and blocking mode then failed for about half of the
                # transfers; repeating them makes such a race show up.
                for _ in range(20):
                    run("put", source, "payload-é", env=bulk)

                junction = root / "junction"
                subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                               capture_output=True, check=True)
                try:
                    for path in ("../outside/outside.txt", r"..\outside\outside.txt",
                                 str(outside / "outside.txt")):
                        result = run("stat", path, env=env, checked=False)
                        assert result.returncode and b"path escapes the server root" in result.stderr, result
                    for path in ("junction", "junction/outside.txt"):
                        result = run("stat", path, env=env, checked=False)
                        assert result.returncode and b"symlink or reparse point" in result.stderr, result
                    assert run("read", "payload-é:stream", env=env, checked=False).returncode != 0
                finally:
                    os.rmdir(junction)

                command = ("run", "--", sys.executable, "-c",
                           "import sys;print(*sys.argv[1:],sep='|');print('err',file=sys.stderr);sys.exit(7)",
                           'spaces " quotes \\', 'plain\\', '')
                result = run(*command, env=env, checked=False)
                assert result.returncode == 7 and result.stdout.strip() == b'spaces " quotes \\|plain\\|'
                assert result.stderr.strip() == b"err"
                argument = ('first line "in quotes"\r\nsecond line café\n' * 300) + "end \\"
                large = run("run", "--", sys.executable, "-c",
                            "import sys;sys.stdout.buffer.write(sys.argv[1].encode())", argument, env=env)
                assert large.stdout == argument.encode()
                # --sh runs Git Bash, never WSL's System32 bash.exe, and its parameters arrive intact.
                words = (argument, "*", "'q'", "a\\b", "a\\\\b\\", "x\r\ny", "{a,b}", "~", "")
                script = run("run", "--sh", "--", 'printf "%s|" "$0" "$@"; command -v cygpath >/dev/null; cat; exit 3',
                             *words, env=env, data="stdin-é".encode(), checked=False)
                expected = "|".join(("sh", *words, "stdin-é")).encode()
                assert (script.returncode, script.stdout) == (3, expected), (script.returncode, script.stdout[-300:])
                assert run("run", "--sh", "--", 'printf %s "$#"', *"x" * 63, env=env).stdout == b"63"
                status = 0xC0000005
                for options in ((), ("--stdin",)):
                    result = run("run", *options, "--", sys.executable, "-c", "raise SystemExit(-1073741819)",
                                 env=env, checked=False)
                    assert result.returncode == status and b"0xC0000005" in result.stderr, result
                auto_echo = run("run", "--", sys.executable, "-c",
                                "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())", env=env, data=b"auto-stdin")
                assert auto_echo.stdout == b"auto-stdin", auto_echo.stdout
                no_stdin = run("run", "--no-stdin", "--", sys.executable, "-c",
                               "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())", env=env, data=b"ignored")
                assert no_stdin.stdout == b"", no_stdin.stdout
                echo = run("run", "--stdin", "--", sys.executable, "-c",
                           "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())", env=env, data=data)
                assert echo.stdout == data
                with ThreadPoolExecutor(max_workers=4) as pool:
                    assert all(item.stdout.startswith(b"pong") for item in
                               pool.map(lambda _: run("ping", env=env), range(8)))
                check_pty(pipe)
                def expose(protocol, target, revoke=False):
                    run("expose", *(("revoke",) if revoke else ()), clients, "smoke", protocol, target)
                check_tunnels(background, base, env, expose)
                check_breakaway(run, base, env)

                job = run("start", "--", sys.executable, "-c",
                          "import time;print('before',flush=True);time.sleep(2);print('after',flush=True)",
                          env=env).stdout.decode().strip()
                assert len(job) == 32, job

        with background(*server_args, directory=base, env=bulk):
            with background(*client_args, directory=base, env=env) as client:
                await_pipe(pipe, client)
                result = run("attach", job, env=env)
                assert result.stdout.splitlines() == [b"before", b"after"], result.stdout

        # Verify the CLI can start its own daemon under the same user's security descriptor.
        # A unique pipe name avoids touching an existing daemon.
        auto_env = {**env, "ECO_SOCKET": pipe + "-auto"}
        with background(*server_args, directory=base, env=bulk):
            assert run("ping", env=auto_env).stdout.startswith(b"pong")
            stop_test_daemon(auto_env["ECO_SOCKET"])

        check_pairing(binary, base, run, root)

    print("Windows native ECO smoke passed")


if __name__ == "__main__":
    main()
