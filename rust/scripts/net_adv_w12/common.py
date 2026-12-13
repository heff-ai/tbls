"""Shared pieces of the W12 net/TLS sweep (Go ./tbls vs the Rust front door, new cases only).
Uses ../core_adv_w12/harness.py for running and comparing; servers are openssl s_server
(-WWW, serving schema.json) or small Python servers, all on 127.0.0.1, started per case.

Environment: W12_WORK (scratch, required), TBLS_GO, TBLS_RS as in harness.py."""
import os, socket, subprocess, sys, time, contextlib, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "core_adv_w12"))
sys.path.insert(0, HERE)
import harness as H  # noqa: E402
import pki  # noqa: E402

WORK = H.WORK
PKI = os.path.join(WORK, "pki")
WWW = os.path.join(WORK, "www")

def setup():
    if not os.path.exists(os.path.join(PKI, "ca.pem")):
        pki.make(PKI)
    os.makedirs(WWW, exist_ok=True)
    sj = os.path.join(WWW, "schema.json")
    if not os.path.exists(sj):
        db = os.path.join(WORK, "db.sqlite3")
        subprocess.run(["cp", H.DB, db], check=True)
        out = subprocess.run([H.GO, "out", "-t", "json", "sq://" + db], check=True,
                             capture_output=True).stdout
        open(sj, "wb").write(out)

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

def wait_port(port, t=10.0):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} not listening")

@contextlib.contextmanager
def s_server(cert, opts=(), key=None):
    """openssl s_server -WWW with <cert>.pem/.key (+ .chain) from the scratch PKI."""
    port = free_port()
    a = ["openssl", "s_server", "-quiet", "-WWW", "-accept", f"127.0.0.1:{port}",
         "-cert", os.path.join(PKI, cert + ".pem"), "-key", os.path.join(PKI, (key or cert) + ".key")]
    ch = os.path.join(PKI, cert + ".chain")
    if os.path.exists(ch) and os.path.getsize(ch) > 0:
        a += ["-cert_chain", ch]
    a += list(opts)
    p = subprocess.Popen(a, cwd=WWW, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    try:
        try:
            wait_port(port, 5.0)
        except RuntimeError:
            raise RuntimeError("s_server failed: " + " ".join(a))
        yield port
    finally:
        p.kill()
        p.wait()

@contextlib.contextmanager
def raw_server(handler):
    """A threaded TCP server: handler(conn, n) per accepted connection (n counts from 0)."""
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(16)
    port = ls.getsockname()[1]
    stop = threading.Event()
    def loop():
        n = 0
        while not stop.is_set():
            try:
                c, _ = ls.accept()
            except OSError:
                return
            threading.Thread(target=_serve, args=(handler, c, n), daemon=True).start()
            n += 1
    def _serve(h, c, n):
        try:
            h(c, n)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    try:
        yield port
    finally:
        stop.set()
        ls.close()

def read_request(c):
    data = b""
    while b"\r\n\r\n" not in data:
        b = c.recv(65536)
        if not b:
            break
        data += b
    return data

def gotls_bin():
    """Builds gotls.go.txt (Go 1.27.3 stdlib) in the scratch directory once."""
    d = os.path.join(WORK, "gotls")
    b = os.path.join(d, "gotls")
    src = os.path.join(HERE, "gotls.go.txt")
    if not os.path.exists(b) or os.path.getmtime(b) < os.path.getmtime(src):
        os.makedirs(d, exist_ok=True)
        subprocess.run(["cp", os.path.join(HERE, "gotls.go.txt"), os.path.join(d, "main.go")], check=True)
        env = dict(os.environ, GOTOOLCHAIN="go1.27.3")
        if not os.path.exists(os.path.join(d, "go.mod")):
            subprocess.run(["go", "mod", "init", "gotls"], cwd=d, env=env, check=True, capture_output=True)
        subprocess.run(["go", "mod", "edit", "-go=1.27.3"], cwd=d, env=env, check=True)
        subprocess.run(["go", "build", "-o", "gotls", "."], cwd=d, env=env, check=True)
    if not os.path.exists(os.path.join(PKI, "mldsa65.crt")):
        subprocess.run([b, "mlcerts", PKI], check=True)
    return b

@contextlib.contextmanager
def go_server(cert, key, extra=()):
    """gotls serve: a Go 1.27.3 HTTPS server (cert/key paths inside the scratch PKI)."""
    b = gotls_bin()
    addr = os.path.join(WORK, f"addr-{os.getpid()}")
    if os.path.exists(addr):
        os.remove(addr)
    p = subprocess.Popen([b, "serve", os.path.join(PKI, cert), os.path.join(PKI, key), WWW, addr] + list(extra),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.time() + 10
        while not (os.path.exists(addr) and os.path.getsize(addr) > 0):
            if time.time() > end:
                raise RuntimeError("gotls did not start")
            time.sleep(0.05)
        yield int(open(addr).read().rsplit(":", 1)[1])
    finally:
        p.kill()
        p.wait()

@contextlib.contextmanager
def go_h2proxy(cert, key, upstream_port):
    """gotls h2proxy: an HTTPS (h2) forward proxy tunnelling CONNECT to 127.0.0.1:upstream."""
    b = gotls_bin()
    addr = os.path.join(WORK, f"paddr-{os.getpid()}")
    if os.path.exists(addr):
        os.remove(addr)
    p = subprocess.Popen([b, "h2proxy", os.path.join(PKI, cert), os.path.join(PKI, key), addr,
                          f"127.0.0.1:{upstream_port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.time() + 10
        while not (os.path.exists(addr) and os.path.getsize(addr) > 0):
            if time.time() > end:
                raise RuntimeError("gotls h2proxy did not start")
            time.sleep(0.05)
        yield int(open(addr).read().rsplit(":", 1)[1])
    finally:
        p.kill()
        p.wait()
