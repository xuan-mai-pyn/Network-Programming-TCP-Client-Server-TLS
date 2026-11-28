# -*- coding: utf-8 -*-
"""
server.py - Server TCP + SSL/TLS: nhận các số nguyên từ Client cho đến khi
nhận số 0, tính tổng các số CHẴN (không tính 0) và gửi kết quả về Client.

Chạy:  python server.py [--host IP] [--port PORT] [--once]
"""
import argparse
import socket
import ssl
import threading

from common import (LineReader, ConnectionClosed, ProtocolError, send_line,
                    load_config, resolve)

print_lock = threading.Lock()      # tránh các luồng in chồng chéo lên nhau


def log(msg):
    with print_lock:
        print(msg, flush=True)


def handle_client(conn, addr):
    """Xử lý một Client (chạy trong một luồng riêng)."""
    tag = f"[{addr[0]}:{addr[1]}]"
    result_sent = False
    try:
        # conn là SSLSocket; recv() trả về dữ liệu ứng dụng sau giải mã TLS.
        cipher_name, tls_proto, bits = conn.cipher()
        log(f"[+] TLS handshake thành công với Client: {tag}")
        log(f"    Phiên bản TLS : {conn.version()}")
        log(f"    Cipher Suite  : {cipher_name} ({bits} bit)")

        reader = LineReader(
            conn,
            on_chunk=lambda chunk: log(
                f"    Dữ liệu thô nhận qua TLS (bytes): {chunk!r}"
            ),
        )
        total_even = 0            # tổng các số chẵn (cộng dồn)
        count = 0                 # số lượng số hợp lệ đã nhận

        while True:
            log(f"    Đang chờ dữ liệu từ {tag}...")
            line = reader.read_line()          # đọc đúng 1 thông điệp
            log(f"    Đã giải mã dòng dữ liệu: {line!r}")
            try:
                n = int(line)                  # số âm, dương đều hợp lệ
            except ValueError:
                log(f"    [!] Dữ liệu không hợp lệ: {line!r} -> bỏ qua")
                send_line(conn, "ERR Du lieu khong phai so nguyen")
                continue

            log(f"    Đã phân tích số nguyên: {n}")
            if n == 0:                         # số 0: điều kiện kết thúc
                log("    Nhận số: 0  -> kết thúc nhận dữ liệu")
                break

            count += 1
            log(f"    Nhận số thứ {count}: {n}")
            if n % 2 == 0:                     # chẵn (đúng với cả số âm)
                total_even += n
                log(f"      -> Đã cập nhật tổng số chẵn = {total_even}")
            else:
                log(f"      -> {n} là số lẻ; tổng giữ nguyên = {total_even}")

        log(f"    Tổng các số chẵn = {total_even}")
        send_line(conn, f"SUM {total_even}")   # gửi kết quả về Client (qua TLS)
        result_sent = True
        log(f"    Đã gửi kết quả về Client: SUM {total_even}")

    except ConnectionClosed:
        log(f"    [!] Client {tag} mất kết nối đột ngột trước khi gửi số 0")
    except (ProtocolError, ssl.SSLError, OSError) as e:
        log(f"    [!] Lỗi với client {tag}: {e}")
    finally:
        try:
            if result_sent:
                raw_conn = conn.unwrap()
                raw_conn.close()
                log(f"    Đã đóng phiên TLS an toàn với {tag}")
            else:
                conn.close()
        except (ssl.SSLError, OSError) as e:
            log(f"    [!] Không thể đóng phiên TLS đúng cách với {tag}: {e}")
            conn.close()
        log(f"[-] Đã ngắt kết nối với {tag}")


def main():
    cfg = load_config()
    ap = argparse.ArgumentParser(description="Server TCP/TLS tính tổng số chẵn")
    ap.add_argument("--host", default=cfg["host"], help="IP lắng nghe (0.0.0.0 = mọi card mạng)")
    ap.add_argument("--port", type=int, default=cfg["port"])
    ap.add_argument("--cert", default=cfg["certfile"])
    ap.add_argument("--key", default=cfg["keyfile"])
    ap.add_argument("--once", action="store_true", help="Phục vụ 1 client rồi thoát (dùng khi kiểm thử)")
    args = ap.parse_args()

    print("=" * 62, flush=True)
    print("   SERVER TÍNH TỔNG SỐ NGUYÊN CHẴN - TCP SOCKET + SSL/TLS", flush=True)
    print("=" * 62, flush=True)

    # Chỉ cho phép TLS 1.3.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        ctx.load_cert_chain(resolve(args.cert), resolve(args.key))
    except (FileNotFoundError, ssl.SSLError) as e:
        print(f"[LỖI] Không nạp được chứng chỉ/khóa: {e}", flush=True)
        print("      Hãy chạy:  python generate_cert.py", flush=True)
        return

    # Tạo socket TCP (IPv4, SOCK_STREAM) thông thường rồi bind/listen
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        # Trên Windows, tránh SO_REUSEADDR cho phép nhiều Server chiếm cùng port.
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((args.host, args.port))
    except OSError as e:
        print(f"[LỖI] Không thể bind {args.host}:{args.port} - {e}", flush=True)
        return
    srv.listen(5)
    srv.settimeout(1.0)       # để vòng lặp kiểm tra được Ctrl+C

    print(f"Địa chỉ IP : {args.host}", flush=True)
    print(f"Cổng (Port): {args.port}", flush=True)
    print(f"TLS được phép: TLS 1.3 | Chứng chỉ: {args.cert}", flush=True)
    print("Server đang chờ kết nối... (Ctrl+C để dừng)", flush=True)

    try:
        while True:
            try:
                raw_conn, addr = srv.accept()          # chấp nhận kết nối TCP
            except socket.timeout:
                continue
            log(f"\n[+] Đã chấp nhận kết nối TCP từ {addr[0]}:{addr[1]}")
            raw_conn.settimeout(60)                    # tránh treo vô hạn
            try:
                # Nâng kết nối TCP lên TLS (bắt tay TLS diễn ra tại đây)
                conn = ctx.wrap_socket(raw_conn, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log(f"\n[!] Bắt tay TLS thất bại từ {addr[0]}:{addr[1]}: {e}")
                raw_conn.close()
                continue
            cipher_name, _, bits = conn.cipher()
            log(
                f"[+] TLS handshake thành công với {addr[0]}:{addr[1]} "
                f"({conn.version()}, {cipher_name}, {bits} bit)"
            )
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
            if args.once:
                t.join()
                break
    except KeyboardInterrupt:
        print("\nServer dừng theo yêu cầu (Ctrl+C).")
    finally:
        srv.close()
        print("Server đã đóng.")


if __name__ == "__main__":
    main()
