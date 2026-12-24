#!/usr/bin/env python3
"""Live e2e stress scenarios for UDP shim races through a real pxy launcher.

Runs multithreaded/multiprocess clients under the real launcher and broker
against local UDP echo servers reached through a live SOCKS5 proxy's UDP
ASSOCIATE path.  Covers fork/connected-peer isolation, concurrent close and
fd reuse with dup2 retargeting, fork with active pinned recv / in-flight close,
and exec with FD_CLOEXEC and fd reuse.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


FORK_PEER_CLIENT = r"""
import json, os, select, signal, socket, sys, time

HOST = sys.argv[1]
dest_a = (HOST, int(sys.argv[2]))
dest_b = (HOST, int(sys.argv[3]))

def roundtrip(sock, dest, token):
    sock.send(token)
    data, source = sock.recvfrom(4096)
    if data != token:
        raise RuntimeError("payload mismatch: got %r want %r" % (data, token))
    if source != dest:
        raise RuntimeError("source mismatch: got %r want %r" % (source, dest))
    peer = sock.getpeername()
    if peer != dest:
        raise RuntimeError("peer mismatch: got %r want %r" % (peer, dest))
    return {"payload": data.decode(), "source": list(source), "peer": list(peer)}

def wait_child(pid, timeout):
    deadline = time.monotonic() + timeout
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            return status
        if time.monotonic() >= deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            raise RuntimeError("forked child pid %d timed out" % pid)
        time.sleep(0.01)

def read_all(fd, timeout):
    chunks = []
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("timed out reading forked child pipe")
        ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
        if not ready:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(15.0)
sock.connect(dest_a)
roundtrip(sock, dest_a, b"fork-parent-a-before")

r, w = os.pipe()
pid = os.fork()
if pid == 0:
    try:
        os.close(r)
        before = sock.getpeername()
        if before != dest_a:
            raise RuntimeError("child inherited peer %r want %r" % (before, dest_a))
        sock.connect(dest_b)
        result = {"before": list(before)}
        result.update(roundtrip(sock, dest_b, b"fork-child-b-reconnected"))
        sock.close()
        os.write(w, json.dumps(result).encode())
        os.close(w)
        os._exit(0)
    except BaseException as exc:
        try:
            os.write(w, json.dumps({"error": str(exc)}).encode())
        except OSError:
            pass
        try:
            os.close(w)
        except OSError:
            pass
        os._exit(1)

os.close(w)
raw = read_all(r, 30.0)
os.close(r)
status = wait_child(pid, 30.0)
if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
    raise RuntimeError("forked child failed: status=%r output=%r" % (status, raw))
child = json.loads(raw.decode())
if "error" in child:
    raise RuntimeError("forked child error: %s" % child["error"])
if child["before"] != list(dest_a):
    raise RuntimeError("child inherited peer %r want %r" % (child["before"], list(dest_a)))
if child["payload"] != "fork-child-b-reconnected":
    raise RuntimeError("child payload mismatch: %r" % child["payload"])
if child["source"] != list(dest_b) or child["peer"] != list(dest_b):
    raise RuntimeError("child reply not from B: %r" % child)

parent = roundtrip(sock, dest_a, b"fork-parent-a-after")
sock.close()
print(json.dumps({"child": child, "parent": parent}))
"""


STRESS_CLIENT = r"""
import errno, json, os, socket, sys, threading, time

HOST = sys.argv[1]
dest_a = (HOST, int(sys.argv[2]))
dest_b = (HOST, int(sys.argv[3]))
WORKERS = 3
ITERATIONS = 8

lock = threading.Lock()
hard_errors = []
transient = []
worker_success = [0]
target_success = [0]

def record_hard(exc, context):
    with lock:
        hard_errors.append("%s: %s: %s" % (context, type(exc).__name__, exc))

def connected_socket(dest, timeout=12.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.connect(dest)
    return s

def roundtrip(s, dest, token):
    s.send(token)
    data, source = s.recvfrom(4096)
    if data != token:
        raise RuntimeError("payload mismatch got %r want %r" % (data, token))
    if source != dest:
        raise RuntimeError("source mismatch got %r want %r" % (source, dest))
    peer = s.getpeername()
    if peer != dest:
        raise RuntimeError("peer mismatch got %r want %r" % (peer, dest))

base_a = connected_socket(dest_a, 15.0)
base_b = connected_socket(dest_b, 15.0)
roundtrip(base_a, dest_a, b"stress-warm-a")
roundtrip(base_b, dest_b, b"stress-warm-b")
base_a_fd = base_a.fileno()
base_b_fd = base_b.fileno()
target_fd = os.dup(base_a_fd)
stop = threading.Event()

def worker(wid):
    for i in range(ITERATIONS):
        dest = dest_a if ((wid + i) % 2 == 0) else dest_b
        token = ("stress-w%d-i%d" % (wid, i)).encode()
        try:
            s = connected_socket(dest)
            try:
                roundtrip(s, dest, token)
            finally:
                s.close()
            with lock:
                worker_success[0] += 1
        except Exception as exc:
            record_hard(exc, "worker %d iteration %d" % (wid, i))

def retarget():
    toggle = False
    while not stop.is_set():
        src = base_b_fd if toggle else base_a_fd
        toggle = not toggle
        try:
            os.dup2(src, target_fd)
        except OSError as exc:
            record_hard(exc, "retarget dup2")
        time.sleep(0.05)

def closer():
    toggle = False
    while not stop.is_set():
        src = base_b_fd if toggle else base_a_fd
        toggle = not toggle
        try:
            dup = os.dup(src)
        except OSError as exc:
            record_hard(exc, "closer dup")
            continue
        try:
            os.close(dup)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                record_hard(exc, "closer close")
        time.sleep(0.0005)

def target_io():
    seq = 0
    while not stop.is_set():
        seq += 1
        token = ("target-%d" % seq).encode()
        t = None
        try:
            t = socket.socket(fileno=target_fd)
            t.settimeout(0.5)
            t.send(token)
            data, source = t.recvfrom(4096)
            if source not in (dest_a, dest_b):
                raise RuntimeError("target reply source %r not A/B" % (source,))
            if data == token:
                with lock:
                    target_success[0] += 1
            elif not data.startswith(b"target-"):
                raise RuntimeError("target malformed reply %r" % (data,))
            else:
                with lock:
                    transient.append("target stale reply")
        except OSError as exc:
            # Concurrent dup2 retargeting and timeouts can surface as EBADF or
            # a timeout on a swapped-in association; only hard failures matter
            # as long as successful round trips stay correct.
            with lock:
                transient.append("target: %s" % exc)
        except Exception as exc:
            record_hard(exc, "target io")
        finally:
            if t is not None:
                t.detach()

chaos = [
    threading.Thread(target=retarget, name="retarget", daemon=True),
    threading.Thread(target=closer, name="closer", daemon=True),
    threading.Thread(target=target_io, name="target-io", daemon=True),
]
for thread in chaos:
    thread.start()
workers = [
    threading.Thread(target=worker, args=(i,), name="worker-%d" % i, daemon=True)
    for i in range(WORKERS)
]
for thread in workers:
    thread.start()
for thread in workers:
    thread.join(timeout=45.0)
    if thread.is_alive():
        record_hard(RuntimeError("worker thread hung"), thread.name)

deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    with lock:
        if target_success[0] >= 12:
            break
    time.sleep(0.05)

stop.set()
for thread in chaos:
    thread.join(timeout=10.0)
    if thread.is_alive():
        record_hard(RuntimeError("chaos thread hung"), thread.name)

try:
    os.close(target_fd)
except OSError:
    pass
base_a.close()
base_b.close()

if hard_errors:
    raise RuntimeError("; ".join(hard_errors[:8]))
expected = WORKERS * ITERATIONS
if worker_success[0] != expected:
    raise RuntimeError("worker success %d want %d" % (worker_success[0], expected))
if target_success[0] < 5:
    raise RuntimeError("too few target round trips: %d (transient=%d)" % (
        target_success[0], len(transient)))
print(json.dumps({
    "worker_success": worker_success[0],
    "target_success": target_success[0],
    "transient": len(transient),
}))
"""


FORK_RACE_CLIENT = r"""
import errno, json, os, signal, socket, sys, threading, time

HOST = sys.argv[1]
port_a = int(sys.argv[2])
port_b = int(sys.argv[3])
ITERATIONS = int(sys.argv[4]) if len(sys.argv) > 4 else 12
CLOSE_SOCKETS = 24

def wait_child(pid, timeout):
    deadline = time.monotonic() + timeout
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            return status
        if time.monotonic() >= deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            raise RuntimeError("forked child pid %d timed out" % pid)
        time.sleep(0.01)

def fork_child_close_and_exit(fds):
    pid = os.fork()
    if pid == 0:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        os._exit(0)
    return pid

def check_status(status, label):
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("%s: child status %r" % (label, status))

recv_success = 0
close_rounds = 0
for i in range(ITERATIONS):
    if i % 2 == 0:
        dest = (HOST, port_a if ((i // 2) % 2 == 0) else port_b)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(15.0)
        s.connect(dest)
        warm = ("fork-recv-warm-%d" % i).encode()
        s.send(warm)
        data, source = s.recvfrom(2048)
        if data != warm or source != dest:
            raise RuntimeError("recv iteration %d warmup mismatch" % i)
        extra = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        extra_fd = extra.detach()
        entered = threading.Event()
        result = {}
        def recv_worker(sock=s, ev=entered, out=result):
            ev.set()
            try:
                data, source = sock.recvfrom(2048)
                out["data"] = data
                out["source"] = source
            except BaseException as exc:
                out["error"] = "%s: %s" % (type(exc).__name__, exc)
        thread = threading.Thread(target=recv_worker)
        thread.start()
        if not entered.wait(5.0):
            raise RuntimeError("recv worker did not start")
        # Let the worker enter the blocking recv hook, pinning the object.
        time.sleep(0.05)
        # Blocking mode with no timeout keeps the Python thread inside the
        # libc recvfrom hook while fork() runs.
        fd = s.fileno()
        pid = fork_child_close_and_exit([fd, extra_fd])
        status = wait_child(pid, 20.0)
        check_status(status, "recv fork iteration %d" % i)
        wake = ("fork-recv-wake-%d" % i).encode()
        s.send(wake)
        thread.join(timeout=10.0)
        if thread.is_alive():
            raise RuntimeError("recv worker hung after fork iteration %d" % i)
        if "error" in result:
            raise RuntimeError("recv worker error iteration %d: %s" % (i, result["error"]))
        if result.get("data") != wake or result.get("source") != dest:
            raise RuntimeError("recv iteration %d got data=%r source=%r want %r/%r" % (
                i, result.get("data"), result.get("source"), wake, dest))
        if s.getpeername() != dest:
            raise RuntimeError("recv iteration %d parent peer changed" % i)
        s.close()
        try:
            os.close(extra_fd)
        except OSError as exc:
            if exc.errno != errno.EBADF:
                raise
        recv_success += 1
    else:
        fds = []
        for _ in range(CLOSE_SOCKETS):
            so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            fds.append(so.detach())
        started = threading.Event()
        closer_errors = []
        def closer(fds=fds, ev=started, errs=closer_errors):
            ev.set()
            for fd in fds:
                try:
                    os.close(fd)
                except OSError as exc:
                    if exc.errno != errno.EBADF:
                        errs.append(str(exc))
        thread = threading.Thread(target=closer)
        thread.start()
        if not started.wait(5.0):
            raise RuntimeError("closer did not start")
        time.sleep(0.0005)
        pid = fork_child_close_and_exit(fds)
        status = wait_child(pid, 20.0)
        check_status(status, "close fork iteration %d" % i)
        thread.join(timeout=10.0)
        if thread.is_alive():
            raise RuntimeError("closer hung iteration %d" % i)
        if closer_errors:
            raise RuntimeError("closer errors iteration %d: %r" % (i, closer_errors))
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        close_rounds += 1

print(json.dumps({
    "iterations": ITERATIONS,
    "recv_success": recv_success,
    "close_rounds": close_rounds,
}))
"""


EXEC_PARENT_CLIENT = r"""
import errno, fcntl, json, os, select, signal, socket, sys, time

HOST = sys.argv[1]
dest_a = (HOST, int(sys.argv[2]))
dest_b = (HOST, int(sys.argv[3]))

CHILD_CODE = r'''
import errno, fcntl, json, os, socket, sys

HOST = sys.argv[1]
keep_fd = int(sys.argv[2])
clo_fd = int(sys.argv[3])
dest = (HOST, int(sys.argv[4]))
token = sys.argv[5].encode()

if os.getenv("LD_PRELOAD") is None:
    raise RuntimeError("exec image did not inherit LD_PRELOAD")

err = None
try:
    os.fstat(clo_fd)
except OSError as exc:
    err = exc.errno
if err != errno.EBADF:
    raise RuntimeError("FD_CLOEXEC descriptor survived exec: errno=%r" % err)

flags = fcntl.fcntl(keep_fd, fcntl.F_GETFD)
if flags < 0 or (flags & fcntl.FD_CLOEXEC):
    raise RuntimeError("inherited fd missing or has FD_CLOEXEC: %r" % flags)
os.fstat(keep_fd)  # still an open descriptor

# Under the shim contract (TestUDPExec) a non-CLOEXEC inherited descriptor is
# the bare AF_UNIX/SOCK_SEQPACKET endpoint with no shim state in this image.
raw = socket.socket(fileno=keep_fd)
try:
    stype = raw.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
    if stype != socket.SOCK_SEQPACKET:
        raise RuntimeError("inherited fd type %r want SOCK_SEQPACKET" % stype)
finally:
    raw.detach()

def roundtrip(sock, dest_addr, payload):
    sock.send(payload)
    data, source = sock.recvfrom(4096)
    if data != payload:
        raise RuntimeError("payload mismatch got %r want %r" % (data, payload))
    if source != dest_addr:
        raise RuntimeError("source mismatch got %r want %r" % (source, dest_addr))
    if sock.getpeername() != dest_addr:
        raise RuntimeError("peer changed from %r" % (dest_addr,))
    return source

fresh = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fresh.settimeout(15.0)
fresh.connect(dest)
fresh_fd = fresh.fileno()
roundtrip(fresh, dest, token)
fresh.close()

# Close the inherited covered fd (uncovered in this exec image) and allocate a
# fresh covered socket, reusing a kernel fd number through the new shim table.
os.close(keep_fd)
reuse = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
reuse.settimeout(15.0)
reuse_fd = reuse.fileno()
reuse.connect(dest)
roundtrip(reuse, dest, token + b"-reuse")
if reuse_fd == keep_fd:
    reused_inherited_number = True
else:
    reused_inherited_number = False
reuse.close()

print(json.dumps({
    "cloexec_closed": True,
    "inherited_preserved": True,
    "fresh_fd": fresh_fd,
    "inherited_fd": keep_fd,
    "reuse_fd": reuse_fd,
    "reused_inherited_number": reused_inherited_number,
}))
'''

def roundtrip(sock, dest, token):
    sock.send(token)
    data, source = sock.recvfrom(4096)
    if data != token:
        raise RuntimeError("payload mismatch got %r want %r" % (data, token))
    if source != dest:
        raise RuntimeError("source mismatch got %r want %r" % (source, dest))
    if sock.getpeername() != dest:
        raise RuntimeError("peer mismatch")

def wait_child(pid, timeout):
    deadline = time.monotonic() + timeout
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            return status
        if time.monotonic() >= deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            raise RuntimeError("exec child pid %d timed out" % pid)
        time.sleep(0.01)

def read_all(fd, timeout):
    chunks = []
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("timed out reading exec child output")
        ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
        if not ready:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(15.0)
sock.connect(dest_a)
roundtrip(sock, dest_a, b"exec-parent-before")
keep_fd = sock.fileno()
# Python creates descriptors non-inheritable by default; clear FD_CLOEXEC
# explicitly for the inherited covered socket.
os.set_inheritable(keep_fd, True)
if fcntl.fcntl(keep_fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC:
    raise RuntimeError("keep fd still has FD_CLOEXEC")

clo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
clo.settimeout(15.0)
clo.connect(dest_b)
roundtrip(clo, dest_b, b"exec-cloexec-before")
clo_fd = clo.fileno()
os.set_inheritable(clo_fd, False)
if not (fcntl.fcntl(clo_fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC):
    raise RuntimeError("cloexec fd missing FD_CLOEXEC")

r, w = os.pipe()
pid = os.fork()
if pid == 0:
    try:
        os.close(r)
        os.dup2(w, 1)
        if w != 1:
            os.close(w)
        token = b"exec-child-fresh"
        os.execv(sys.executable, [
            sys.executable, "-c", CHILD_CODE,
            HOST, str(keep_fd), str(clo_fd), str(dest_b[1]), token.decode(),
        ])
    except BaseException as exc:
        try:
            os.write(2, ("exec child failed: %s\n" % exc).encode())
        except OSError:
            pass
        os._exit(127)

os.close(w)
raw = read_all(r, 30.0)
os.close(r)
status = wait_child(pid, 30.0)
if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
    raise RuntimeError("exec child failed: status=%r output=%r" % (status, raw))
child = json.loads(raw.decode())

# The parent association copies remain usable after the child exec.
roundtrip(sock, dest_a, b"exec-parent-after")
roundtrip(clo, dest_b, b"exec-cloexec-after")
sock.close()
clo.close()

parent_reuse = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
parent_reuse_fd = parent_reuse.fileno()
parent_reuse.settimeout(15.0)
parent_reuse.connect(dest_b)
roundtrip(parent_reuse, dest_b, b"exec-parent-reused")
parent_reuse.close()

print(json.dumps({"child": child, "parent_reuse_fd": parent_reuse_fd}))
"""


PROBE_CLIENT = r"""
import socket, sys

host = sys.argv[1]
port = int(sys.argv[2])
token = sys.argv[3].encode()
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    sock.connect((host, port))
    sock.send(token)
    data, source = sock.recvfrom(4096)
    if data != token or source != (host, port) or sock.getpeername() != (host, port):
        sys.exit(1)
    sock.close()
except BaseException:
    sys.exit(1)
"""


class UDPEcho:
    def __init__(self, label, host):
        self.label = label
        self.host = host
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.hits = 0
        self.errors = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits += 1
            try:
                self.sock.sendto(data, addr)
            except OSError as exc:
                self.errors.append(str(exc))

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)


def clean_env(library=None):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PXY_") and key != "LD_PRELOAD"
    }
    if library is not None:
        env["PXY_LIB"] = library
    return env


def checked(args, env, timeout, label):
    result = subprocess.run(args, env=env, capture_output=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(
            f"{label}: exit {result.returncode}\nstdout:\n"
            + result.stdout.decode(errors="replace")
            + "\nstderr:\n"
            + result.stderr.decode(errors="replace")
        )
    return result.stdout.decode(errors="replace")


def yaml_string(value):
    return json.dumps(value, ensure_ascii=True)


def live_config(host, port, user, password):
    lines = [
        "chain: {mode: strict}",
        "dns: {proxy: true, remote_subnet: 198.18.0.0/15, tcp: false}",
        "timeouts: {connect: 15s, read: 30s}",
        "proxies:",
        "  - type: socks5",
        f"    host: {yaml_string(host)}",
        f"    port: {int(port)}",
    ]
    if password and not user:
        raise RuntimeError("SMOKE_PROXY_PASSWORD requires SMOKE_PROXY_USER")
    if user:
        lines.append(f"    username: {yaml_string(user)}")
    if password:
        lines.append(f"    password: {yaml_string(password)}")
    return "\n".join(lines) + "\n"


def parse_client(output, label):
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{label}: invalid client JSON {output!r}: {exc}")


def local_host_candidates():
    """Return local IPv4 echo host candidates, preferring 127.0.0.1."""
    candidates = ["127.0.0.1"]

    def add(address):
        if (
            address
            and address not in candidates
            and not address.startswith("127.")
            and address != "0.0.0.0"
        ):
            candidates.append(address)

    try:
        result = subprocess.run(
            ["hostname", "-I"], capture_output=True, text=True, timeout=5
        )
        for address in result.stdout.split():
            add(address)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass
    return candidates


def main():
    launcher = os.environ["PXY_SMOKE_LAUNCHER"]
    library = os.environ["PXY_SMOKE_LIB"]
    proxy_host = os.environ["PXY_SMOKE_PROXY_HOST"]
    proxy_port = int(os.environ["PXY_SMOKE_PROXY_PORT"])
    proxy_user = os.environ.get("PXY_SMOKE_PROXY_USER", "")
    proxy_password = os.environ.get("PXY_SMOKE_PROXY_PASSWORD", "")
    proxy_env = clean_env(library)
    proxy_prefix = [launcher, "--quiet", "--file"]

    echo_a = None
    echo_b = None
    try:
        with tempfile.TemporaryDirectory(prefix="pxy-smoke-e2e-shim-") as temp:
            config = Path(temp) / "pxy.yaml"
            config.write_text(
                live_config(proxy_host, proxy_port, proxy_user, proxy_password),
                encoding="utf-8",
            )

            def run_client(code, args, timeout, label):
                return checked(
                    proxy_prefix
                    + [str(config), sys.executable, "-c", code]
                    + [str(arg) for arg in args],
                    proxy_env,
                    timeout,
                    label,
                )

            # Prefer loopback when the live proxy can reach it. A proxy whose
            # exit is remote cannot route 127.0.0.1 back to this host, so probe
            # local interface addresses and let the echo servers bind the
            # reachable one; every destination still goes through UDP ASSOCIATE.
            probe_token = f"shim-probe-{os.getpid()}-{time.monotonic_ns()}"
            chosen_host = None
            tried = []
            for host in local_host_candidates():
                tried.append(host)
                candidate = UDPEcho("probe", host)
                try:
                    result = subprocess.run(
                        proxy_prefix
                        + [
                            str(config),
                            sys.executable,
                            "-c",
                            PROBE_CLIENT,
                            host,
                            str(candidate.port),
                            probe_token,
                        ],
                        env=proxy_env,
                        capture_output=True,
                        timeout=10,
                    )
                except subprocess.TimeoutExpired:
                    candidate.close()
                    continue
                if result.returncode == 0:
                    chosen_host = host
                    echo_a = candidate
                    break
                candidate.close()
            if echo_a is None:
                raise RuntimeError(
                    "no local UDP echo address reachable through the live proxy; tried "
                    + ", ".join(tried)
                )
            echo_b = UDPEcho("B", chosen_host)
            print(
                "PASS: local UDP echo reachable through live proxy "
                f"at {chosen_host} (A:{echo_a.port}, B:{echo_b.port})",
                flush=True,
            )

            result = parse_client(
                run_client(
                    FORK_PEER_CLIENT,
                    [chosen_host, echo_a.port, echo_b.port],
                    60,
                    "fork connected peer isolation",
                ),
                "fork connected peer isolation",
            )
            if result["child"]["source"] != [chosen_host, echo_b.port]:
                raise RuntimeError("fork child reply source mismatch")
            if result["parent"]["source"] != [chosen_host, echo_a.port]:
                raise RuntimeError("fork parent reply source mismatch")
            print(
                "PASS: fork connected peer isolation "
                f"(parent -> A:{echo_a.port}, child -> B:{echo_b.port})",
                flush=True,
            )

            result = parse_client(
                run_client(
                    STRESS_CLIENT,
                    [chosen_host, echo_a.port, echo_b.port],
                    120,
                    "concurrent close + fd reuse stress",
                ),
                "concurrent close + fd reuse stress",
            )
            print(
                "PASS: concurrent close + fd reuse stress "
                f"({result['worker_success']} worker and "
                f"{result['target_success']} retargeted round trips, "
                f"{result['transient']} transient)",
                flush=True,
            )

            result = parse_client(
                run_client(
                    FORK_RACE_CLIENT,
                    [chosen_host, echo_a.port, echo_b.port, 12],
                    120,
                    "fork with active pin / in-flight close",
                ),
                "fork with active pin / in-flight close",
            )
            if result["recv_success"] < 1 or result["close_rounds"] < 1:
                raise RuntimeError(f"fork race scenarios incomplete: {result}")
            print(
                "PASS: fork with active pin / in-flight close "
                f"({result['iterations']} iterations, "
                f"{result['recv_success']} blocked-recv, "
                f"{result['close_rounds']} in-flight-close)",
                flush=True,
            )

            result = parse_client(
                run_client(
                    EXEC_PARENT_CLIENT,
                    [chosen_host, echo_a.port, echo_b.port],
                    60,
                    "exec CLOEXEC + fd reuse",
                ),
                "exec CLOEXEC + fd reuse",
            )
            child = result["child"]
            if not child.get("cloexec_closed") or not child.get("inherited_preserved"):
                raise RuntimeError(f"exec CLOEXEC/inheritance contract failed: {child}")
            print(
                "PASS: exec CLOEXEC + fd reuse "
                f"(fresh_fd={child['fresh_fd']}, inherited_fd={child['inherited_fd']}, "
                f"reuse_fd={child['reuse_fd']}, "
                f"same_number={child['reused_inherited_number']})",
                flush=True,
            )

            if echo_a.hits == 0 or echo_b.hits == 0:
                raise RuntimeError(
                    f"local UDP echo traffic missing: A={echo_a.hits}, B={echo_b.hits}"
                )
            if echo_a.errors or echo_b.errors:
                raise RuntimeError(
                    f"UDP echo server errors: A={echo_a.errors}, B={echo_b.errors}"
                )
    finally:
        if echo_a is not None:
            echo_a.close()
        if echo_b is not None:
            echo_b.close()

    print(
        "PASS: shim race live e2e completed "
        "(fork peers, concurrent close/dup2/fd reuse, fork races, exec CLOEXEC)."
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
