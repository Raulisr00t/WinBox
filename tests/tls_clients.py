# tls_clients.py - OpenSSL clients for the fake internet's TLS server (tests/tls_selftest.cpp):
# every version / cipher suite / curve it speaks. Used by run_tests.ps1 when Python is present.
import socket, ssl, sys
port = int(sys.argv[1])
cases = [
    ("tls13 x25519", ssl.TLSVersion.TLSv1_3, None, "X25519"),
    ("tls13 p256", ssl.TLSVersion.TLSv1_3, None, "prime256v1"),
    ("tls12 ecdhe x25519", ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-GCM-SHA256", "X25519"),
    ("tls12 ecdhe p256", ssl.TLSVersion.TLSv1_2, "ECDHE-RSA-AES128-GCM-SHA256", "prime256v1"),
    ("tls12 rsa", ssl.TLSVersion.TLSv1_2, "AES128-GCM-SHA256", None),
]
for name, ver, ciphers, curve in cases:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = ver
    if ciphers:
        ctx.set_ciphers(ciphers)
    if curve:
        ctx.set_ecdh_curve(curve)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname="example.test") as t:
                t.sendall(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
                data = b""
                while True:
                    c = t.recv(4096)
                    if not c:
                        break
                    data += c
                print(name, "->", t.version(), t.cipher()[0], "|", data.split(b"\r\n\r\n", 1)[-1].decode())
    except Exception as e:
        print(name, "-> ERROR", type(e).__name__, e)
