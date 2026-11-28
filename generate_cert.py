# -*- coding: utf-8 -*-
"""
generate_cert.py - Tạo chứng chỉ TLS tự ký (cert.pem) và khóa riêng (key.pem).

Dùng:   python generate_cert.py                       (localhost, 127.0.0.1)
        python generate_cert.py 192.168.1.10          (thêm IP của Server trong LAN)
        python generate_cert.py 192.168.1.10 my-pc    (thêm nhiều IP / tên máy)

Ưu tiên thư viện 'cryptography' (pip install cryptography); nếu chưa cài sẽ
dùng lệnh 'openssl' có sẵn trên máy.
LƯU Ý: key.pem là khóa riêng, chỉ dùng cho thực hành, không chia sẻ công khai.
"""
import ipaddress
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(BASE, "cert.pem")
KEY = os.path.join(BASE, "key.pem")
DAYS = 365


def split_names(extra):
    ips, dns = ["127.0.0.1"], ["localhost"]
    for item in extra:
        try:
            ipaddress.ip_address(item)
            if item not in ips:
                ips.append(item)
        except ValueError:
            if item not in dns:
                dns.append(item)
    return ips, dns


def with_cryptography(ips, dns):
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns[0])])
    san = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=DAYS))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    with open(KEY, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(CERT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def with_openssl(ips, dns):
    san = ",".join([f"DNS:{d}" for d in dns] + [f"IP:{i}" for i in ips])
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", KEY, "-out", CERT, "-days", str(DAYS),
                    "-subj", f"/CN={dns[0]}", "-addext", f"subjectAltName={san}"],
                   check=True)


def main():
    ips, dns = split_names(sys.argv[1:])
    print(f"Tạo chứng chỉ tự ký cho: IP={ips}  DNS={dns}")
    try:
        with_cryptography(ips, dns)
        print("Đã tạo bằng thư viện cryptography.")
    except ImportError:
        print("Chưa có thư viện 'cryptography' -> dùng lệnh openssl.")
        try:
            with_openssl(ips, dns)
        except (FileNotFoundError, subprocess.CalledProcessError) as e:
            print(f"[LỖI] Không tạo được chứng chỉ: {e}")
            print("Hãy chạy: pip install cryptography   rồi chạy lại file này.")
            sys.exit(1)
    print(f"Đã tạo: {CERT}\n        {KEY}")
    print(f"Hiệu lực {DAYS} ngày. Không chia sẻ key.pem công khai.")


if __name__ == "__main__":
    main()
