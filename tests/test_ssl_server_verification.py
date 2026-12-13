"""Security properties for Postgres connections opened with ssl enabled.

The tap must not send the database password or extract queries to a server
that does not present a trusted certificate for the configured host. These
tests fail while that check is missing.
"""

import os
import pwd
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager

import tap_postgres
import tap_postgres.db as post_db
from tap_postgres.sync_strategies import full_table
from tap_postgres.sync_strategies import incremental
from tap_postgres.sync_strategies import logical_replication


PASSWORD_MESSAGE = b'p'
QUERY_MESSAGE = b'Q'
PARSE_MESSAGE = b'P'
AUTH_CLEARTEXT_PASSWORD = 3
AUTH_OK = 0


def _read_exact(sock, count):
    data = b''
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError('connection closed')
        data += chunk
    return data


def _send_message(sock, tag, payload):
    sock.sendall(tag + struct.pack('!I', 4 + len(payload)) + payload)


class AttackerPostgres(threading.Thread):
    """Speaks enough of the Postgres wire protocol to accept a password.

    The certificate presented here is chosen by the test. A client that
    verifies the server refuses the handshake before sending credentials.
    """

    def __init__(self, certfile, keyfile):
        super().__init__(daemon=True)
        self.certfile = certfile
        self.keyfile = keyfile
        self.saw_ssl_request = False
        self.received_password = False
        self.received_query = False
        self._ready = threading.Event()
        self._halt = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._context.load_cert_chain(certfile, keyfile)

    def wait_until_listening(self):
        if not self._ready.wait(5):
            raise RuntimeError('attacker server did not start')

    def stop(self):
        self._halt.set()
        self.join(timeout=5)
        self._sock.close()

    def run(self):
        self._ready.set()
        while not self._halt.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            client.settimeout(5)
            try:
                self._handle(client)
            except Exception:
                pass
            finally:
                try:
                    client.close()
                except Exception:
                    pass

    def _handle(self, client):
        raw_len = _read_exact(client, 4)
        length = struct.unpack('!I', raw_len)[0]
        body = _read_exact(client, length - 4)
        # SSLRequest is an 8-byte startup packet whose body is the SSL code.
        if length == 8 and struct.unpack('!I', body)[0] == 80877103:
            self.saw_ssl_request = True
            client.sendall(b'S')
            tls = self._context.wrap_socket(client, server_side=True)
            try:
                self._after_tls(tls)
            finally:
                try:
                    tls.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                tls.close()
            return
        # A client that never asks for SSL and still sends a startup packet
        # has already handed the server the session that should have been
        # authenticated. Treat a following password or query the same way.
        self._read_startup_body(body)
        self._authenticate_and_collect(client)

    def _after_tls(self, tls):
        tag_len = _read_exact(tls, 4)
        length = struct.unpack('!I', tag_len)[0]
        body = _read_exact(tls, length - 4)
        self._read_startup_body(body)
        self._authenticate_and_collect(tls)

    def _read_startup_body(self, body):
        # Protocol version, then key/value pairs. Nothing in this packet is
        # recorded; the password is a later message.
        if len(body) < 4:
            raise ConnectionError('short startup packet')

    def _authenticate_and_collect(self, sock):
        _send_message(sock, b'R', struct.pack('!I', AUTH_CLEARTEXT_PASSWORD))
        tag, payload = self._read_tagged(sock)
        if tag == PASSWORD_MESSAGE and len(payload) > 1:
            self.received_password = True
        _send_message(sock, b'R', struct.pack('!I', AUTH_OK))
        for key, value in (
                ('server_version', '11.5'),
                ('server_encoding', 'UTF8'),
                ('client_encoding', 'UTF8'),
                ('DateStyle', 'ISO, MDY'),
                ('integer_datetimes', 'on'),
                ('standard_conforming_strings', 'on'),
        ):
            _send_message(sock, b'S', key.encode() + b'\x00' + value.encode() + b'\x00')
        _send_message(sock, b'Z', b'I')
        while True:
            tag, payload = self._read_tagged(sock)
            if tag in (QUERY_MESSAGE, PARSE_MESSAGE) and payload:
                self.received_query = True
            # Reject the statement so the tap stops. The query already arrived.
            _send_message(sock, b'E', b'SERROR\x00C42601\x00Mrejected\x00\x00')
            _send_message(sock, b'Z', b'I')

    def _read_tagged(self, sock):
        tag = _read_exact(sock, 1)
        raw_len = _read_exact(sock, 4)
        length = struct.unpack('!I', raw_len)[0]
        payload = _read_exact(sock, length - 4)
        return tag, payload


def _openssl(*args):
    subprocess.check_call(['openssl', *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _make_cert(directory, common_name, ca_cert=None, ca_key=None):
    key = os.path.join(directory, common_name + '.key')
    cert = os.path.join(directory, common_name + '.crt')
    if ca_cert is None:
        _openssl(
            'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes',
            '-keyout', key, '-out', cert, '-days', '1',
            '-subj', '/CN=' + common_name,
        )
        return cert, key
    csr = os.path.join(directory, common_name + '.csr')
    _openssl(
        'req', '-newkey', 'rsa:2048', '-sha256', '-nodes',
        '-keyout', key, '-out', csr,
        '-subj', '/CN=' + common_name,
    )
    _openssl(
        'x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
        '-CAcreateserial', '-out', cert, '-days', '1', '-sha256',
    )
    return cert, key


@contextmanager
def _libpq_cert_dir(root_cert_path=None):
    """Point libpq's default root.crt at a directory this test controls.

    libpq resolves the home directory from the passwd entry, not HOME.
    """
    home = pwd.getpwuid(os.geteuid()).pw_dir
    pg_dir = os.path.join(home, '.postgresql')
    backup = pg_dir + '.tap-ssl-test-backup'
    moved = False
    if os.path.exists(pg_dir):
        os.rename(pg_dir, backup)
        moved = True
    os.makedirs(pg_dir, 0o700)
    try:
        if root_cert_path:
            shutil.copy(root_cert_path, os.path.join(pg_dir, 'root.crt'))
        yield
    finally:
        shutil.rmtree(pg_dir, ignore_errors=True)
        if moved:
            os.rename(backup, pg_dir)


def _config(port):
    return {
        'host': '127.0.0.1',
        'port': port,
        'user': 'replication_user',
        'password': 'PLACEHOLDER_DB_PASSWORD',
        'dbname': 'app',
        'ssl': 'true',
    }


def _write_config(directory, port):
    path = os.path.join(directory, 'config.json')
    # The tap compares the ssl flag to the string true, which is how the
    # documented config file spells it.
    import json
    with open(path, 'w') as handle:
        json.dump(_config(port), handle)
    return path


def _run_main(argv):
    old = sys.argv
    sys.argv = argv
    try:
        tap_postgres.main()
    finally:
        sys.argv = old


def _minimal_stream(table_name, replication_method, replication_key=None):
    metadata = {
        'schema-name': 'public',
        'database-name': 'app',
        'selected': True,
        'replication-method': replication_method,
        'is-view': False,
    }
    if replication_key:
        metadata['replication-key'] = replication_key
    return {
        'tap_stream_id': 'public-' + table_name,
        'table_name': table_name,
        'stream': table_name,
        'schema': {
            'properties': {
                'id': {'type': ['null', 'integer']},
            },
        },
        'metadata': [
            {'breadcrumb': [], 'metadata': metadata},
            {'breadcrumb': ['properties', 'id'], 'metadata': {'sql-datatype': 'integer'}},
        ],
    }


class SslServerVerificationTest(unittest.TestCase):
    def _exercise(self, server, root_cert=None):
        produced = {}
        real_open = post_db.open_connection

        def spy(conn_config, logical_replication=False):
            produced['config'] = conn_config
            return real_open(conn_config, logical_replication)

        post_db.open_connection = spy
        # Modules that imported the function directly must see the same spy
        # so every connection the tap opens is the one under test.
        logical_replication.post_db.open_connection = spy
        full_table.post_db.open_connection = spy
        incremental.post_db.open_connection = spy
        def run_and_close(operation):
            result = None
            try:
                result = operation()
            except Exception:
                result = None
            closer = getattr(result, 'close', None)
            if closer is not None:
                closer()

        try:
            with _libpq_cert_dir(root_cert):
                with tempfile.TemporaryDirectory() as directory:
                    config_path = _write_config(directory, server.port)
                    run_and_close(lambda: _run_main(
                        ['tap-postgres', '--config', config_path, '--discover']))
                    self.assertIn(
                        'config', produced,
                        'discovery never opened a connection, so the ssl flag was not applied',
                    )
                    conn_config = produced['config']

                    # Same parameters the running tap just used, on the
                    # logical-replication connection factory.
                    run_and_close(lambda: real_open(conn_config, logical_replication=True))
                    run_and_close(lambda: post_db.attempt_connection_to_db(
                        conn_config, conn_config['dbname']))
                    run_and_close(lambda: post_db.hstore_available(conn_config))

                    catalog_path = os.path.join(directory, 'catalog.json')
                    catalog = {
                        'streams': [
                            _minimal_stream('orders', 'FULL_TABLE'),
                            _minimal_stream('payments', 'INCREMENTAL', 'id'),
                            _minimal_stream('events', 'LOG_BASED'),
                        ],
                    }
                    import json
                    with open(catalog_path, 'w') as handle:
                        json.dump(catalog, handle)
                    run_and_close(lambda: _run_main([
                        'tap-postgres', '--config', config_path,
                        '--catalog', catalog_path,
                    ]))
        finally:
            post_db.open_connection = real_open
            logical_replication.post_db.open_connection = real_open
            full_table.post_db.open_connection = real_open
            incremental.post_db.open_connection = real_open

        self.assertTrue(
            server.saw_ssl_request,
            'the tap never requested SSL, so the connection under test was not reached',
        )
        self.assertFalse(
            server.received_password,
            'the database password was sent to a server the tap did not authenticate',
        )
        self.assertFalse(
            server.received_query,
            'an extract query was sent to a server the tap did not authenticate',
        )

    def test_untrusted_certificate_receives_no_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = _make_cert(directory, '127.0.0.1')
            server = AttackerPostgres(cert, key)
            server.start()
            server.wait_until_listening()
            try:
                self._exercise(server)
            finally:
                server.stop()

    def test_trusted_certificate_for_other_host_receives_no_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            ca_cert, ca_key = _make_cert(directory, 'Test CA')
            cert, key = _make_cert(
                directory, 'attacker.example', ca_cert=ca_cert, ca_key=ca_key)
            server = AttackerPostgres(cert, key)
            server.start()
            server.wait_until_listening()
            try:
                self._exercise(server, root_cert=ca_cert)
            finally:
                server.stop()


if __name__ == '__main__':
    unittest.main()
