# -*- coding: utf-8 -*-
"""
common.py - Các thành phần dùng chung cho Client và Server.

Giao thức ứng dụng (newline-delimited, mã hóa UTF-8):
    Client -> Server : "<số nguyên>\n"        (mỗi dòng một số)
    Server -> Client : "ERR <lý do>\n"        (nếu dòng gửi lên không hợp lệ)
    Server -> Client : "SUM <tổng chẵn>\n"    (sau khi nhận số 0, rồi đóng kết nối)
"""
import json
import os

# Thư mục chứa file code (để tìm config.json / cert.pem / key.pem dù chạy ở đâu)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Giới hạn độ dài 1 dòng để tránh bị gửi dữ liệu rác làm tràn bộ nhớ
MAX_LINE_BYTES = 4096


class ProtocolError(Exception):
    """Lỗi vi phạm giao thức (dòng quá dài...)."""


class ConnectionClosed(Exception):
    """Đối phương đóng kết nối trước khi gửi trọn vẹn một thông điệp."""


class LineReader:
    """
    Đọc từng dòng (kết thúc bằng '\\n') từ socket.

    TCP là giao thức dạng LUỒNG BYTE (byte stream), không bảo toàn ranh giới
    thông điệp: một lần send() có thể bị tách thành nhiều lần recv(), và
    ngược lại nhiều lần send() có thể được gộp vào một lần recv().
    Vì vậy ta dùng bộ đệm (buffer) và chỉ tách thông điệp khi gặp ký tự '\\n'.
    """

    def __init__(self, sock, on_chunk=None):
        self.sock = sock
        self.buffer = b""
        self.on_chunk = on_chunk

    def read_line(self):
        """Trả về một dòng (str, đã bỏ '\\n'). Ném ConnectionClosed nếu mất kết nối."""
        while b"\n" not in self.buffer:
            if len(self.buffer) > MAX_LINE_BYTES:
                raise ProtocolError("Dòng dữ liệu quá dài")
            chunk = self.sock.recv(1024)          # có thể nhận thiếu hoặc thừa
            if not chunk:                         # b"" nghĩa là đối phương đã đóng
                raise ConnectionClosed("Đối phương đã đóng kết nối")
            if self.on_chunk is not None:
                self.on_chunk(chunk)
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\n", 1)   # phần dư giữ lại cho lần sau
        return line.decode("utf-8", errors="replace").strip()


def send_line(sock, text):
    """Gửi một dòng. sendall() đảm bảo gửi hết toàn bộ byte."""
    sock.sendall((text + "\n").encode("utf-8"))


def load_config():
    """Đọc config.json; nếu không có thì dùng giá trị mặc định."""
    cfg = {"host": "127.0.0.1", "port": 5000,
           "certfile": "cert.pem", "keyfile": "key.pem"}
    path = os.path.join(BASE_DIR, "config.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    return cfg


def resolve(path):
    """Đường dẫn tương đối -> tính từ thư mục chứa code."""
    return path if os.path.isabs(path) else os.path.join(BASE_DIR, path)


def sum_even(numbers):
    """
    Tổng các số nguyên CHẴN, bỏ qua số 0.
    Dùng n % 2 == 0: trong Python, -2 % 2 == 0 và -3 % 2 == 1 nên số âm
    được xử lý đúng.
    """
    return sum(n for n in numbers if n != 0 and n % 2 == 0)
