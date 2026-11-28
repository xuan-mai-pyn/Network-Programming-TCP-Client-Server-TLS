# -*- coding: utf-8 -*-
"""
test_all.py - Kiểm thử tự động TCP + TLS cho ứng dụng tính tổng số chẵn.
"""
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

BASE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
ENV = dict(os.environ)
ENV["PYTHONIOENCODING"] = "utf-8"
ENV["PYTHONUTF8"] = "1"
SERVER_TIMEOUT = 15
CLIENT_TIMEOUT = 15
_next_port = 5200
results = []


def next_port():
    global _next_port
    _next_port += 1
    return _next_port


def server_start(port):
    process = subprocess.Popen(
        [PY, "server.py", "--host", "127.0.0.1", "--port", str(port)],
        cwd=BASE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=ENV,
    )
    process._captured = []

    def capture():
        try:
            for line in process.stdout:
                process._captured.append(line)
        except (OSError, ValueError):
            pass

    thread = threading.Thread(target=capture, daemon=True)
    thread.start()
    deadline = time.monotonic() + SERVER_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            probe = socket.create_connection(("127.0.0.1", port), timeout=0.25)
            probe.close()
            return process
        except OSError:
            time.sleep(0.05)
    output = server_stop(process)
    raise RuntimeError(
        "Server không khởi động trong thời gian 15 giây\n"
        + output
    )
    return process


def server_stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    if process.stdout:
        process.stdout.close()
    time.sleep(0.05)
    return "".join(getattr(process, "_captured", []))


def run_client(port, text, extra=None):
    command = [PY, "client.py", "--host", "127.0.0.1",
               "--port", str(port)] + (extra or [])
    try:
        run = subprocess.run(
            command,
            cwd=BASE,
            input=text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=CLIENT_TIMEOUT,
            env=ENV,
        )
        return run.returncode, run.stdout + run.stderr
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        return 124, output + "\n[FAIL] Client vượt timeout"


def check(name, condition, detail=""):
    ok = bool(condition)
    results.append((name, ok))
    print("  => PASS: " + name + (" " + detail if detail else "") if ok
          else "  => FAIL: " + name + (" " + detail if detail else ""))


def banner(title):
    print("=" * 70)
    print(title)
    print("=" * 70)


def tls_raw_client(port, chunks, close_early=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(os.path.join(BASE, "cert.pem"))
    sock = context.wrap_socket(
        socket.create_connection(("127.0.0.1", port), timeout=CLIENT_TIMEOUT),
        server_hostname="127.0.0.1",
    )
    for chunk in chunks:
        sock.sendall(chunk)
        time.sleep(0.05)
    if close_early:
        sock.close()
        return None
    data = bytearray()
    sock.settimeout(CLIENT_TIMEOUT)
    try:
        while not data.endswith(b"\n"):
            part = sock.recv(1024)
            if not part:
                break
            data += part
    finally:
        sock.close()
    return bytes(data).decode("utf-8", errors="replace").strip()


# 5 trường hợp bắt buộc
mandatory = [
    ("TC1", [1, 2, 3, 4, 5, 0], 6),
    ("TC2", [2, 4, 6, 8, 0], 20),
    ("TC3", [1, 3, 5, 7, 0], 0),
    ("TC4", [-2, -4, 3, 5, 0], -6),
    ("TC5", [0], 0),
]
for name, numbers, expected in mandatory:
    banner(f"{name}: nhập {numbers} -> mong đợi {expected}")
    port = next_port()
    server = server_start(port)
    code, client_output = run_client(
        port, "\n".join(str(number) for number in numbers) + "\n"
    )
    server_output = server_stop(server)
    print("---- OUTPUT CLIENT ----")
    print(client_output)
    print("---- OUTPUT SERVER ----")
    print(server_output)
    check(
        name,
        code == 0
        and f"Tổng các số chẵn = {expected}" in client_output
        and "TLSv1.3" in client_output
        and "TLSv1.3" in server_output
        and "Certificate Verification: SUCCESS" in client_output
        and "Secure Connection: ESTABLISHED" in client_output
        and "Đã đóng phiên TLS an toàn." in client_output
        and "Đã đóng phiên TLS an toàn với" in server_output,
        f"(mong đợi {expected})",
    )

# Server chưa khởi động
banner("TC6: Client kết nối khi Server chưa khởi động")
code, output = run_client(5999, "1\n0\n")
print(output)
check("TC6", code == 1 and "chưa khởi động" in output)

# Dữ liệu nhập không hợp lệ
banner("TC7: Nhập ký tự/số thực xen kẽ")
port = next_port()
server = server_start(port)
code, client_output = run_client(port, "abc\n4\n1.5\n6\nxyz\n0\n")
server_output = server_stop(server)
print("---- OUTPUT CLIENT ----")
print(client_output)
print("---- OUTPUT SERVER ----")
print(server_output)
check(
    "TC7",
    "Tổng các số chẵn = 10" in client_output
    and client_output.count("Không phải số nguyên") == 3,
)

# Ngắt kết nối bất thường
banner("TC8: Client đóng đột ngột trước khi gửi 0")
port = next_port()
server = server_start(port)
try:
    tls_raw_client(port, [b"2\n", b"4\n"], close_early=True)
except (OSError, ssl.SSLError):
    pass
time.sleep(0.5)
server_output = server_stop(server)
print("---- OUTPUT SERVER ----")
print(server_output)
check(
    "TC8",
    ("mất kết nối đột ngột" in server_output
     or "forcibly closed" in server_output
     or "Lỗi với client" in server_output)
    and "Đã ngắt kết nối" in server_output,
)

# Phân mảnh/gộp gói
banner("TC9: Phân mảnh và gộp gói dữ liệu")
port = next_port()
server = server_start(port)
try:
    reply = tls_raw_client(port, [b"2\n4", b"\n6\n8\n0\n"])
except (OSError, ssl.SSLError) as exc:
    reply = f"[ERROR] {exc}"
server_output = server_stop(server)
print("Client nhận:", reply)
print("---- OUTPUT SERVER ----")
print(server_output)
check("TC9", reply == "SUM 20")

# Số lớn và số âm
banner("TC10: Số lớn và số âm lẻ/chẵn")
port = next_port()
server = server_start(port)
code, output = run_client(port, "-3\n-8\n1000000000000\n7\n0\n")
server_output = server_stop(server)
print(output)
check("TC10", code == 0 and "= 999999999992" in output)

# Chứng chỉ không tin cậy
banner("TC11: Client không tin cậy chứng chỉ")
other = os.path.join(BASE, "_other_cert.pem")
import datetime
import ipaddress
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]),
        critical=False,
    )
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(key, hashes.SHA256())
)
with open(other, "wb") as file:
    file.write(cert.public_bytes(serialization.Encoding.PEM))

port = next_port()
server = server_start(port)
code, output = run_client(port, "2\n0\n", ["--cafile", other])
server_output = server_stop(server)
print(output)
print("---- OUTPUT SERVER ----")
print(server_output)
try:
    os.remove(other)
except FileNotFoundError:
    pass
check("TC11", code == 1 and "Xác thực chứng chỉ thất bại" in output)

# Client plaintext gửi tới Server TLS
banner("TC12: Client không TLS tới Server TLS")
port = next_port()
server = server_start(port)
plain = socket.create_connection(("127.0.0.1", port), timeout=CLIENT_TIMEOUT)
try:
    plain.sendall(b"2\n4\n0\n")
    time.sleep(0.5)
    plain.settimeout(1)
    try:
        received = plain.recv(1024)
    except (TimeoutError, socket.timeout, ConnectionResetError, OSError):
        received = b""
except (ConnectionResetError, OSError):
    received = b""
plain.close()
time.sleep(0.5)
server_output = server_stop(server)
print("Dữ liệu nhận lại:", received[:40])
print("---- OUTPUT SERVER ----")
print(server_output)
check("TC12", b"SUM" not in received and "Bắt tay TLS thất bại" in server_output)

# Proxy bắt gói
banner("TC13: Xác minh dữ liệu qua proxy không có dạng rõ")
server_port = next_port()
proxy_port = next_port()
server = server_start(server_port)
c2s = bytearray()
s2c = bytearray()
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", proxy_port))
listener.listen(1)
listener.settimeout(CLIENT_TIMEOUT)


def pipe(source, destination, capture):
    try:
        source.settimeout(CLIENT_TIMEOUT)
        while True:
            data = source.recv(4096)
            if not data:
                break
            capture.extend(data)
            destination.sendall(data)
    except OSError:
        pass
    finally:
        for side in (source, destination):
            try:
                side.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def proxy_loop():
    try:
        client, _ = listener.accept()
        upstream = socket.create_connection(("127.0.0.1", server_port), timeout=CLIENT_TIMEOUT)
        first = threading.Thread(target=pipe, args=(client, upstream, c2s), daemon=True)
        second = threading.Thread(target=pipe, args=(upstream, client, s2c), daemon=True)
        first.start()
        second.start()
        first.join(CLIENT_TIMEOUT)
        second.join(CLIENT_TIMEOUT)
        client.close()
        upstream.close()
    except (OSError, TimeoutError):
        pass


proxy_thread = threading.Thread(target=proxy_loop, daemon=True)
proxy_thread.start()
code, output = run_client(proxy_port, "10\n20\n30\n0\n")
proxy_thread.join(CLIENT_TIMEOUT)
listener.close()
server_output = server_stop(server)
print(output)
print("Client->Server bytes:", len(c2s))
print("Server->Client bytes:", len(s2c))
check(
    "TC13",
    code == 0
    and "= 60" in output
    and "TLSv1.3" in output
    and "Certificate Verification: SUCCESS" in output
    and b"10\n20\n30" not in c2s
    and b"SUM 60" not in s2c
    and len(c2s) >= 6
    and c2s[0] == 0x16,
)

# Server chỉ cho phép TLS 1.3
banner("TC14: Server từ chối TLS 1.2")
port = next_port()
server = server_start(port)
legacy_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
legacy_context.minimum_version = ssl.TLSVersion.TLSv1_2
legacy_context.maximum_version = ssl.TLSVersion.TLSv1_2
legacy_context.load_verify_locations(os.path.join(BASE, "cert.pem"))
rejected = False
try:
    raw = socket.create_connection(("127.0.0.1", port), timeout=CLIENT_TIMEOUT)
    try:
        legacy_context.wrap_socket(raw, server_hostname="127.0.0.1")
    except ssl.SSLError:
        rejected = True
        raw.close()
    else:
        rejected = False
except OSError:
    rejected = True
server_output = server_stop(server)
print("---- OUTPUT SERVER ----")
print(server_output)
check(
    "TC14",
    rejected and "Bắt tay TLS thất bại" in server_output,
)

print("=" * 70)
passed = sum(ok for _, ok in results)
failed = len(results) - passed
print(f"TỔNG KẾT: {passed}/{len(results)} trường hợp đạt")
for name, ok in results:
    print(f"  {name:6s} {'PASS' if ok else 'FAIL'}")
sys.exit(0 if failed == 0 else 1)
