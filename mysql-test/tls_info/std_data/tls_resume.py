"""Connect twice, the second time resuming the TLS session of the first, which
the MariaDB clients don't do. Prints the result of the query for both.

tls_resume.py <port> <1.2|1.3> <query returning one string>
"""
import socket
import ssl
import struct
import sys

PROTOCOL_41, SSL, SECURE, PLUGIN_AUTH = 0x200, 0x800, 0x8000, 0x80000
CAPABILITIES = 1 | PROTOCOL_41 | SSL | SECURE | PLUGIN_AUTH


def read_exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("connection closed by the server")
        data += chunk
    return data


def read_packet(sock):
    header = read_exactly(sock, 4)
    data = read_exactly(sock, int.from_bytes(header[:3], "little"))
    if data[:1] == b"\xff":
        raise RuntimeError(data[3:].decode("utf8", "replace"))
    return data


def write_packet(sock, seq, data):
    sock.sendall(len(data).to_bytes(3, "little") + bytes([seq]) + data)


def run(context, session, port, query):
    raw = socket.create_connection(("127.0.0.1", port), 30)
    read_packet(raw)
    start = struct.pack("<IIB23x", CAPABILITIES, 1 << 24, 33)
    write_packet(raw, 1, start)
    sock = context.wrap_socket(raw, session=session)
    write_packet(sock, 2, start + b"root\0\0mysql_native_password\0")
    read_packet(sock)
    write_packet(sock, 0, b"\x03" + query.encode())
    read_packet(sock)                   # number of columns
    read_packet(sock)                   # column definition
    read_packet(sock)                   # EOF
    row = read_packet(sock)
    read_packet(sock)                   # EOF
    session = sock.session
    write_packet(sock, 0, b"\x01")      # COM_QUIT
    sock.close()
    return row[1:].decode(), session


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    version = {"1.2": ssl.TLSVersion.TLSv1_2,
               "1.3": ssl.TLSVersion.TLSv1_3}[sys.argv[2]]
    context.minimum_version = context.maximum_version = version
    session = None
    for title in "full handshake", "resumed":
        result, session = run(context, session, int(sys.argv[1]), sys.argv[3])
        print("%s: %s" % (title, result))


main()
