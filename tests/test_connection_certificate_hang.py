"""Connection attempts must finish when the peer presents a certificate.

pipelinewise-tap-postgres connects through psycopg2. With sslmode unset, libpq
still negotiates TLS when the peer accepts it; with sslmode require, TLS is
mandatory. Either way the handshake parses the peer certificate. These tests
present a certificate whose explicit elliptic-curve parameters make that parse
loop on the OpenSSL build shipped with psycopg2-binary 2.8.6, and require the
call to open_connection to return.

Every sync path opens Postgres through tap_postgres.db.open_connection. The
cases below are the ssl modes the tap actually selects and both connection
factories that function uses.
"""

import os
import signal
import socket
import struct
import threading
import time
from multiprocessing import get_context

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Observation window for "the call returned". The vulnerable parse does not
# return at all; a rejected certificate returns immediately.
RETURN_DEADLINE_SECONDS = 5
POSTGRES_SSL_REQUEST = struct.pack(">II", 8, 80877103)


def _der_len(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _tlv(tag, content):
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(value):
    if value == 0:
        body = b"\x00"
    else:
        body = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if body[0] & 0x80:
            body = b"\x00" + body
    return _tlv(0x02, body)


def _der_seq(*parts):
    return _tlv(0x30, b"".join(parts))


def crafted_certificate():
    """Certificate whose explicit curve makes certificate parsing loop.

    Field prime 65 is composite and congruent to 1 (mod 8). The compressed
    generator has x = 1 on the curve y^2 = x^3 + 13, so decompression asks
    for a square root of 14 modulo 65. On the bundled OpenSSL that call
    never returns.
    """
    sha256_with_rsa = _tlv(0x06, bytes.fromhex("2a864886f70d01010b"))
    ec_public_key = _tlv(0x06, bytes.fromhex("2a8648ce3d0201"))
    prime_field = _tlv(0x06, bytes.fromhex("2a8648ce3d0101"))
    common_name = _tlv(0x06, bytes.fromhex("550403"))
    algorithm = _der_seq(sha256_with_rsa, b"\x05\x00")
    name = _der_seq(_tlv(0x31, _der_seq(common_name, _tlv(0x13, b"x"))))
    validity = _der_seq(
        _tlv(0x17, b"200101000000Z"),
        _tlv(0x17, b"400101000000Z"),
    )
    explicit_curve = _der_seq(
        _der_int(1),
        _der_seq(prime_field, _der_int(65)),
        _der_seq(_tlv(0x04, b"\x00"), _tlv(0x04, b"\x0d")),
        _tlv(0x04, b"\x02\x01"),
        _der_int(1),
    )
    public_key = _der_seq(
        _der_seq(ec_public_key, explicit_curve),
        _tlv(0x03, b"\x00\x00"),
    )
    tbs = _der_seq(
        _tlv(0xA0, _der_int(2)),
        _der_int(1),
        algorithm,
        name,
        validity,
        name,
        public_key,
    )
    return _der_seq(tbs, algorithm, _tlv(0x03, b"\x00\x00"))


def _read_exact(conn, count):
    buf = b""
    while len(buf) < count:
        chunk = conn.recv(count - len(buf))
        if not chunk:
            raise EOFError("peer closed before the handshake record was read")
        buf += chunk
    return buf


def _tls_record(body):
    return bytes([22, 3, 3]) + struct.pack(">H", len(body)) + body


def _handshake(msg_type, body):
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def _tls12_cipher(client_hello):
    """First TLS 1.2 cipher suite offered by the client."""
    pos = 34
    session_len = client_hello[pos]
    pos += 1 + session_len
    suites_len = int.from_bytes(client_hello[pos:pos + 2], "big")
    pos += 2
    suites = client_hello[pos:pos + suites_len]
    for offset in range(0, len(suites), 2):
        value = int.from_bytes(suites[offset:offset + 2], "big")
        if value == 0x00FF or value >= 0x1300:
            continue
        # GREASE values are reserved and are not real cipher suites.
        if (value & 0x0F0F) == 0x0A0A:
            continue
        return suites[offset:offset + 2]
    raise AssertionError("client hello offered no TLS 1.2 cipher suite")


def _server_hello_and_certificate(client_hello, certificate):
    cipher = _tls12_cipher(client_hello)
    server_random = bytearray(os.urandom(32))
    # TLS 1.3 clients reject a ServerHello whose random ends in the
    # downgrade sentinel. Keep the negotiated version TLS 1.2.
    if bytes(server_random[-8:]) in (b"DOWNGRD\x01", b"DOWNGRD\x00"):
        server_random[-1] = 0x22
    server_hello = _handshake(
        2, b"\x03\x03" + bytes(server_random) + b"\x00" + cipher + b"\x00"
    )
    certificate_list = len(certificate).to_bytes(3, "big") + certificate
    certificate_msg = _handshake(
        11, len(certificate_list).to_bytes(3, "big") + certificate_list
    )
    hello_done = _handshake(14, b"")
    return _tls_record(server_hello + certificate_msg + hello_done)


def serve_crafted_certificate(ready, certificate):
    """Accept one Postgres connection and present certificate during TLS."""
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    ready.append(server.getsockname()[1])
    server.settimeout(RETURN_DEADLINE_SECONDS + 5)
    conn = None
    try:
        conn, _addr = server.accept()
        conn.settimeout(RETURN_DEADLINE_SECONDS)
        header = _read_exact(conn, 8)
        if header == POSTGRES_SSL_REQUEST:
            conn.sendall(b"S")
        record_header = _read_exact(conn, 5)
        record_len = struct.unpack(">H", record_header[3:5])[0]
        record = _read_exact(conn, record_len)
        if not record or record[0] != 1:
            raise AssertionError("expected a TLS ClientHello")
        hello_len = int.from_bytes(record[1:4], "big")
        client_hello = record[4:4 + hello_len]
        conn.sendall(_server_hello_and_certificate(client_hello, certificate))
    finally:
        if conn is not None:
            conn.close()
        server.close()


def _attempt(repo_root, port, sslmode, logical_replication, result):
    import sys
    sys.path.insert(0, repo_root)
    from tap_postgres.db import open_connection

    conn_config = {
        "host": "127.0.0.1",
        "port": port,
        "dbname": "db",
        "user": "replication_user",
        "password": "placeholder",
    }
    if sslmode:
        conn_config["sslmode"] = sslmode
    result.put("started")
    try:
        conn = open_connection(conn_config, logical_replication=logical_replication)
        conn.close()
    except Exception as exc:  # pylint: disable=broad-except
        # Any completed failure is the safe outcome. Hanging is not.
        result.put(type(exc).__name__)
    else:
        result.put("returned")


@pytest.mark.parametrize("sslmode", [None, "require"])
@pytest.mark.parametrize("logical_replication", [False, True])
def test_open_connection_returns_when_peer_presents_crafted_certificate(
        sslmode, logical_replication):
    """open_connection must return while parsing the peer certificate.

    sslmode None is the tap default (libpq prefer). sslmode require is what
    main sets when the config says ssl is true. logical_replication selects
    the other connection factory inside open_connection.
    """
    certificate = crafted_certificate()
    ready = []
    server = threading.Thread(
        target=serve_crafted_certificate,
        args=(ready, certificate),
    )
    server.daemon = True
    server.start()
    deadline = time.time() + 5
    while not ready:
        if not server.is_alive() or time.time() > deadline:
            raise AssertionError("crafted-certificate peer failed to listen")
        time.sleep(0.01)

    ctx = get_context("spawn")
    result = ctx.Queue()
    proc = ctx.Process(
        target=_attempt,
        args=(REPO_ROOT, ready[0], sslmode, logical_replication, result),
    )
    proc.start()
    try:
        try:
            started = result.get(timeout=RETURN_DEADLINE_SECONDS)
        except Exception:
            pytest.fail("connection attempt did not start")
        assert started == "started"
        try:
            outcome = result.get(timeout=RETURN_DEADLINE_SECONDS)
        except Exception:
            pytest.fail(
                "open_connection did not return after the peer presented "
                "the crafted certificate (sslmode=%s, logical_replication=%s)"
                % (sslmode, logical_replication)
            )
        assert outcome
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(2)
            if proc.is_alive():
                os.kill(proc.pid, signal.SIGKILL)
                proc.join(2)
        server.join(2)
