"""Sessions opened by the tap must use a post-quantum key exchange.

The database password and copied rows travel on the TLS session created by
``tap_postgres.db.open_connection``. Every sync path uses that function
(discovery, full table, incremental, logical replication, stream refresh,
and connectivity checks). A recorded handshake can be decrypted later when
the key share is only a classical group.
"""

import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading

import tap_postgres.db as post_db


# IANA TLS Supported Groups that carry ML-KEM (FIPS 203) or the pre-standard
# Kyber hybrids those ML-KEM groups replaced. Classical groups, including
# X25519 and P-384, do not qualify.
PQ_KEM_GROUPS = {
    512,    # MLKEM512
    513,    # MLKEM768
    514,    # MLKEM1024
    4585,   # SecP256r1MLKEM512
    4586,   # MLKEM512X25519
    4587,   # SecP256r1MLKEM768
    4588,   # X25519MLKEM768
    4589,   # SecP384r1MLKEM1024
    4591,   # MLKEM1024X448
    25497,  # X25519Kyber768Draft00
    25498,  # SecP256r1Kyber768Draft00
}

# Obvious placeholder. Not a credential.
PLACEHOLDER_PASSWORD = 'placeholder-db-password'
ROW_MARKER = 'copied-row'

NEGOTIATE_SSL_CODE = 80877103


class _CapturedSession(object):
    def __init__(self):
        self.supported_groups = set()
        self.key_share_groups = set()
        self.password_was_placeholder = False
        self.row_was_delivered = False
        self.events = []
        self.error = None


def _read_exact(sock, count):
    buf = b''
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError('peer closed the socket')
        buf += chunk
    return buf


def _read_tls_record(sock):
    header = _read_exact(sock, 5)
    length = struct.unpack('!H', header[3:5])[0]
    return header + _read_exact(sock, length)


def _parse_client_hello(record):
    """Return (supported_groups, key_share_groups) from a ClientHello record."""
    if record[0] != 22:
        raise AssertionError('first TLS record was not a handshake')
    record_len = struct.unpack('!H', record[3:5])[0]
    fragment = record[5:5 + record_len]
    if not fragment or fragment[0] != 1:
        raise AssertionError('handshake did not start with ClientHello')
    hello_len = int.from_bytes(fragment[1:4], 'big')
    hello = fragment[4:4 + hello_len]
    index = 34  # legacy_version + random
    session_len = hello[index]
    index += 1 + session_len
    cipher_len = struct.unpack('!H', hello[index:index + 2])[0]
    index += 2 + cipher_len
    comp_len = hello[index]
    index += 1 + comp_len
    supported = set()
    shares = set()
    if index + 2 > len(hello):
        return supported, shares
    ext_len = struct.unpack('!H', hello[index:index + 2])[0]
    index += 2
    end = index + ext_len
    while index + 4 <= end and index + 4 <= len(hello):
        ext_type, ext_size = struct.unpack('!HH', hello[index:index + 4])
        index += 4
        data = hello[index:index + ext_size]
        index += ext_size
        if ext_type == 10 and len(data) >= 2:  # supported_groups
            list_len = struct.unpack('!H', data[:2])[0]
            groups = data[2:2 + list_len]
            supported.update(
                struct.unpack('!H', groups[i:i + 2])[0]
                for i in range(0, len(groups) - 1, 2))
        elif ext_type == 51 and len(data) >= 2:  # key_share
            list_len = struct.unpack('!H', data[:2])[0]
            pos = 2
            limit = 2 + list_len
            while pos + 4 <= limit and pos + 4 <= len(data):
                group_id, key_len = struct.unpack('!HH', data[pos:pos + 4])
                shares.add(group_id)
                pos += 4 + key_len
    return supported, shares


def _msg(tag, payload):
    return bytes([tag]) + struct.pack('!I', 4 + len(payload)) + payload


def _row_description():
    name = b'payload\x00'
    field = name + struct.pack('!ihihih', 0, 0, 25, -1, -1, 0)
    return struct.pack('!H', 1) + field


def _data_row():
    value = ROW_MARKER.encode('utf-8')
    return struct.pack('!Hi', 1, len(value)) + value


class _PostgresPeer(threading.Thread):
    """Just enough of a Postgres TLS server to complete open_connection."""

    def __init__(self, certfile, keyfile):
        super(_PostgresPeer, self).__init__(name='postgres-peer')
        self.certfile = certfile
        self.keyfile = keyfile
        self.captured = _CapturedSession()
        self.ready = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(('127.0.0.1', 0))
        self._listener.listen(1)
        self.port = self._listener.getsockname()[1]

    def run(self):
        self.ready.set()
        try:
            conn, _addr = self._listener.accept()
        except OSError as exc:
            self.captured.error = exc
            return
        conn.settimeout(15)
        try:
            self._serve(conn)
        except Exception as exc:  # pragma: no cover - surfaced through captured.error
            self.captured.error = exc
            self.captured.events.append('server-error:%s' % type(exc).__name__)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._listener.close()

    def _serve(self, sock):
        request = _read_exact(sock, 8)
        length, code = struct.unpack('!II', request)
        if length != 8 or code != NEGOTIATE_SSL_CODE:
            raise AssertionError('client did not send a Postgres SSLRequest')
        sock.sendall(b'S')

        client_hello = _read_tls_record(sock)
        supported, shares = _parse_client_hello(client_hello)
        self.captured.supported_groups = supported
        self.captured.key_share_groups = shares
        self.captured.events.append('key-share:%s' % sorted(shares))

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.certfile, self.keyfile)
        incoming = ssl.MemoryBIO()
        outgoing = ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_side=True)
        incoming.write(client_hello)

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                pending = outgoing.read()
                if pending:
                    sock.sendall(pending)
                incoming.write(_read_tls_record(sock))
            except ssl.SSLWantWriteError:
                sock.sendall(outgoing.read())
        pending = outgoing.read()
        if pending:
            sock.sendall(pending)
        self.captured.events.append('handshake-complete')

        app = _AppBuffer(sock, tls, incoming, outgoing)
        startup = app.read_startup()
        self.captured.events.append('startup-bytes:%s' % len(startup))
        app.write(_msg(ord('R'), struct.pack('!I', 3)))  # cleartext password
        kind, payload = app.read_message()
        self.captured.events.append('auth-response:%s' % chr(kind))
        if kind == ord('p'):
            password = payload.split(b'\x00', 1)[0]
            self.captured.password_was_placeholder = (
                password == PLACEHOLDER_PASSWORD.encode('utf-8'))

        app.write(_msg(ord('R'), struct.pack('!I', 0)))  # AuthenticationOk
        for name, value in (
                ('server_version', '11.5'),
                ('client_encoding', 'UTF8'),
                ('DateStyle', 'ISO, MDY'),
                ('integer_datetimes', 'on'),
                ('standard_conforming_strings', 'on')):
            app.write(_msg(ord('S'), name.encode() + b'\x00' + value.encode() + b'\x00'))
        app.write(_msg(ord('K'), struct.pack('!ii', 1, 1)))
        app.write(_msg(ord('Z'), b'I'))

        while True:
            try:
                kind, payload = app.read_message()
            except ConnectionError:
                break
            self.captured.events.append('msg:%s' % chr(kind))
            if kind == ord('Q'):
                sql = payload.split(b'\x00', 1)[0].strip()
                self.captured.events.append('sql:%s' % sql.decode('utf-8', 'replace')[:60])
                if sql[:6].upper() == b'SELECT':
                    self._send_result(app, ready=True)
                else:
                    verb = sql.split()[0] if sql else b'OK'
                    app.write(_msg(ord('C'), verb + b'\x00'))
                    app.write(_msg(ord('Z'), b'I'))
            elif kind == ord('P'):
                app.write(_msg(ord('1'), b''))
            elif kind == ord('B'):
                app.write(_msg(ord('2'), b''))
            elif kind == ord('D'):
                app.write(_msg(ord('T'), _row_description()))
            elif kind == ord('E'):
                self._send_result(app, ready=False)
            elif kind == ord('S'):
                app.write(_msg(ord('Z'), b'I'))
            elif kind == ord('X') or kind == ord('H'):
                if kind == ord('X'):
                    break
            elif kind == ord('C'):
                app.write(_msg(ord('3'), b''))
            else:
                app.write(_msg(ord('Z'), b'I'))

    def _send_result(self, app, ready):
        app.write(_msg(ord('T'), _row_description()))
        app.write(_msg(ord('D'), _data_row()))
        app.write(_msg(ord('C'), b'SELECT 1\x00'))
        if ready:
            app.write(_msg(ord('Z'), b'I'))


class _AppBuffer(object):
    def __init__(self, sock, tls, incoming, outgoing):
        self.sock = sock
        self.tls = tls
        self.incoming = incoming
        self.outgoing = outgoing
        self.buf = b''

    def _flush(self):
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)

    def _pull(self):
        while True:
            try:
                chunk = self.tls.read(4096)
                self._flush()
                if chunk:
                    self.buf += chunk
                    return
            except ssl.SSLWantReadError:
                self._flush()
                self.incoming.write(_read_tls_record(self.sock))
            except ssl.SSLWantWriteError:
                self._flush()

    def _readn(self, count):
        while len(self.buf) < count:
            self._pull()
        data = self.buf[:count]
        self.buf = self.buf[count:]
        return data

    def read_startup(self):
        raw_len = self._readn(4)
        length = struct.unpack('!I', raw_len)[0]
        return raw_len + self._readn(length - 4)

    def read_message(self):
        kind = self._readn(1)[0]
        length = struct.unpack('!I', self._readn(4))[0]
        payload = self._readn(length - 4)
        return kind, payload

    def write(self, packet):
        self.tls.write(packet)
        self._flush()


def _certificate():
    directory = tempfile.mkdtemp(prefix='tap-pg-tls-')
    keyfile = os.path.join(directory, 'key.pem')
    certfile = os.path.join(directory, 'cert.pem')
    subprocess.check_call([
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyfile, '-out', certfile, '-days', '1',
        '-subj', '/CN=localhost',
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return certfile, keyfile


def _open_tap_connection(sslmode, logical_replication, fetch_row):
    certfile, keyfile = _certificate()
    # A missing root store keeps sslmode=require from verifying the peer.
    # libpq still negotiates TLS; it just does not demand a trusted CA.
    os.environ['PGSSLROOTCERT'] = os.path.join(tempfile.gettempdir(), 'no-such-root.crt')
    os.environ.pop('PGSSLMODE', None)

    peer = _PostgresPeer(certfile, keyfile)
    peer.start()
    peer.ready.wait(5)

    conn_config = {
        'application_name': 'pipelinewise',
        'host': '127.0.0.1',
        'dbname': 'tapdb',
        'user': 'tapuser',
        'password': PLACEHOLDER_PASSWORD,
        'port': peer.port,
    }
    # main() sets sslmode only when the tap config says ssl=true.
    # Otherwise libpq's compiled default (prefer) is left in place.
    if sslmode is not None:
        conn_config['sslmode'] = sslmode

    conn = None
    try:
        conn = post_db.open_connection(
            conn_config, logical_replication=logical_replication)
        if fetch_row:
            cursor = conn.cursor()
            cursor.execute('SELECT payload')
            row = cursor.fetchone()
            peer.captured.events.append('fetched:%s' % (row,))
            if row and row[0] == ROW_MARKER:
                peer.captured.row_was_delivered = True
            cursor.close()
    except Exception as exc:
        peer.captured.events.append('client-error:%s' % exc.__class__.__name__)
        peer.captured.error = peer.captured.error or exc
    finally:
        if conn is not None:
            conn.close()
        peer.join(timeout=10)
    return peer.captured


def _assert_session_is_post_quantum(captured):
    assert captured.password_was_placeholder, (
        'the database password did not arrive on the TLS session '
        '(events=%s)' % captured.events)
    offered = captured.key_share_groups & PQ_KEM_GROUPS
    assert offered, (
        'the TLS key share that protected the database password was '
        'classical only: key_share=%s supported_groups=%s'
        % (sorted(captured.key_share_groups),
           sorted(captured.supported_groups)))


def test_ssl_require_session_uses_post_quantum_key_exchange():
    captured = _open_tap_connection(
        sslmode='require', logical_replication=False, fetch_row=True)
    assert captured.row_was_delivered, (
        'copied row did not arrive on the TLS session (events=%s)'
        % captured.events)
    _assert_session_is_post_quantum(captured)


def test_default_sslmode_session_uses_post_quantum_key_exchange():
    captured = _open_tap_connection(
        sslmode=None, logical_replication=False, fetch_row=True)
    assert captured.row_was_delivered, (
        'copied row did not arrive on the TLS session (events=%s)'
        % captured.events)
    _assert_session_is_post_quantum(captured)


def test_logical_replication_session_uses_post_quantum_key_exchange():
    captured = _open_tap_connection(
        sslmode='require', logical_replication=True, fetch_row=False)
    _assert_session_is_post_quantum(captured)
