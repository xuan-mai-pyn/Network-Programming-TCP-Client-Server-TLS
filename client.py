# -*- coding: utf-8 -*-
"""
client.py - Client TCP + SSL/TLS: nhập liên tục các số nguyên, gửi lên Server,
kết thúc khi nhập 0, sau đó nhận và hiển thị tổng các số chẵn từ Server.

Chạy:  python client.py [--host IP_SERVER] [--port PORT]
"""
import argparse
import socket
import ssl
import sys

from common import (LineReader, ConnectionClosed, ProtocolError, send_line,
                    load_config, resolve)


def main():
    cfg = load_config()
    ap = argparse.ArgumentParser(description="Client TCP/TLS gửi số nguyên")
    ap.add_argument("--host", default=cfg["host"], help="IP/tên máy của Server")
    ap.add_argument("--port", type=int, default=cfg["port"])
    ap.add_argument("--cafile", default=cfg["certfile"], help="Chứng chỉ tin cậy (cert.pem của Server)")
    args = ap.parse_args()

    def log(message):
        print(message, flush=True)

    log("=" * 62)
    log("   CLIENT GỬI SỐ NGUYÊN - TCP SOCKET + SSL/TLS")
    log("=" * 62)

    # Bắt buộc TLS 1.3 và xác thực cả chuỗi chứng chỉ lẫn hostname/IP.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    try:
        # Chứng chỉ tự ký của Server được dùng làm "CA tin cậy"
        ctx.load_verify_locations(resolve(args.cafile))
    except (FileNotFoundError, ssl.SSLError) as e:
        log(f"[LỖI] Không nạp được chứng chỉ tin cậy '{args.cafile}': {e}")
        sys.exit(1)

    log(f"Đang kết nối tới {args.host}:{args.port} ...")
    sock = None
    try:
        raw = socket.create_connection((args.host, args.port), timeout=10)
        # server_hostname dùng để kiểm tra tên/IP có khớp trong chứng chỉ (SAN)
        sock = ctx.wrap_socket(raw, server_hostname=args.host)
    except ConnectionRefusedError:
        log("[LỖI] Server chưa khởi động hoặc sai IP/Port (kết nối bị từ chối).")
        sys.exit(1)
    except socket.timeout:
        log("[LỖI] Hết thời gian chờ kết nối tới Server.")
        sys.exit(1)
    except ssl.SSLCertVerificationError as e:
        log(f"[LỖI] Xác thực chứng chỉ thất bại: {e.verify_message}")
        log("      Gợi ý: IP/tên Server phải nằm trong chứng chỉ (chạy lại generate_cert.py kèm IP).")
        sys.exit(1)
    except (ssl.SSLError, OSError) as e:
        log(f"[LỖI] Không thể kết nối: {e}")
        sys.exit(1)

    cipher_name, _, bits = sock.cipher()
    log("[OK] Kết nối TCP/TLS thành công!")
    log(f"TLS Version: {sock.version()}")
    log(f"Cipher Suite: {cipher_name} ({bits} bit)")
    log("Certificate Verification: SUCCESS")
    log("Secure Connection: ESTABLISHED")
    log("-" * 62)
    log("Nhập các số nguyên (mỗi lần một số). Nhập 0 để kết thúc.")
    log("Bắt đầu gửi dữ liệu khi bạn nhập số.")

    reader = LineReader(sock)
    sent = 0
    received_result = False
    try:
        while True:
            try:
                text = input(f"Nhập số nguyên #{sent + 1}: ").strip()
            except EOFError:
                log("\n[!] Hết dữ liệu đầu vào (EOF) khi chưa nhập 0 -> ngắt kết nối.")
                return
            try:
                n = int(text)                      # kiểm tra là số nguyên hợp lệ
            except ValueError:
                log("   [!] Không phải số nguyên, vui lòng nhập lại.")
                continue

            payload = f"{n}\n".encode("utf-8")
            log(f"   Bắt đầu gửi dữ liệu trước khi TLS mã hóa: {payload!r}")
            send_line(sock, str(n))                # sendall() gửi từng dòng qua TLS
            log(f"   Đã gửi dữ liệu thành công qua TLS: {payload!r}")
            if n == 0:
                log("   Đã gửi số 0 -> kết thúc nhập dữ liệu.")
                break
            sent += 1
            log(f"   Đã gửi: {n}")

        log("Đang chờ phản hồi từ Server ...")
        reply = reader.read_line()                 # nhận kết quả (có thể sau nhiều recv)
        if reply.startswith("SUM "):
            log("=" * 62)
            log(f"KẾT QUẢ: Tổng các số chẵn = {reply[4:]}")
            log("=" * 62)
            received_result = True
        else:
            log(f"[!] Server trả về thông điệp không mong đợi: {reply!r}")

    except KeyboardInterrupt:
        log("\n[!] Người dùng ngắt chương trình (Ctrl+C).")
    except ConnectionClosed:
        log("[LỖI] Mất kết nối với Server.")
    except (ssl.SSLError, ProtocolError, OSError) as e:
        log(f"[LỖI] {e}")
    finally:
        try:
            if received_result:
                raw_sock = sock.unwrap()
                raw_sock.close()
                log("Đã đóng phiên TLS an toàn.")
            else:
                sock.close()
        except (ssl.SSLError, OSError) as e:
            log(f"[!] Không thể đóng phiên TLS đúng cách: {e}")
            sock.close()
        log("Đã đóng kết nối.")


if __name__ == "__main__":
    main()
