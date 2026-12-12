"""Log-based array values must stay data when the tap turns them back into rows.

A role that can write a replicated array must not be able to make the tap's
database connection run SQL. These tests fail while array text from wal2json
is interpolated into a dollar-quoted statement.
"""

import inspect
import json
import re
import select
import unittest
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras
from psycopg2 import sql

import singer
from tap_postgres.sync_strategies import logical_replication

try:
    from tests.utils import get_test_connection, get_test_connection_config
except ImportError:
    from utils import get_test_connection, get_test_connection_config


SCHEMA = 'tap_array_sqli'
WRITER = 'tap_pg_array_writer'
SECRET = 'marker-from-unreadable-table'
# Casts copied from create_array_elem for the array types exercised below.
CAST_FOR_DATATYPE = {
    'text[]': 'text[]',
    'character varying[]': 'character varying[]',
    'citext[]': 'text[]',
    'json[]': 'text[]',
    'jsonb[]': 'text[]',
    'hstore[]': 'text[]',
}


def _opening_dollar_tag():
    """First dollar-quote tag literal in the array builder, if it still has one."""
    source = inspect.getsource(logical_replication.create_array_elem)
    tags = re.findall(r'\$[A-Za-z_][A-Za-z0-9_]*\$', source)
    return tags[0] if tags else '$stitch_quote$'


def _attack_element(channel):
    """Array element that runs a second statement if it is interpolated unquoted.

    The tag is read from create_array_elem so renaming that tag still breaks
    out. The inserted value is bound by the test itself; only the tap's replay
    path can turn it into SQL.
    """
    tag = _opening_dollar_tag()
    return (
        f"{tag}; "
        f"INSERT INTO {SCHEMA}.mailbox(note) "
        f"SELECT body FROM {SCHEMA}.secrets; "
        f"SELECT pg_notify('{channel}', (SELECT body FROM {SCHEMA}.secrets)); "
        "SELECT '{ok}'::text[]; --"
    )


class LogicalReplicationArrayInjection(unittest.TestCase):
    """Writer-controlled array text must not run as the tap user."""

    @classmethod
    def setUpClass(cls):
        cls.conn_config = get_test_connection_config()
        with get_test_connection() as conn:
            with conn.cursor() as cur:
                cur.execute('CREATE EXTENSION IF NOT EXISTS hstore')
                cur.execute('CREATE EXTENSION IF NOT EXISTS citext')
                cur.execute('SELECT 1 FROM pg_roles WHERE rolname = %s', (WRITER,))
                if cur.fetchone() is None:
                    cur.execute(sql.SQL('CREATE ROLE {} NOLOGIN').format(sql.Identifier(WRITER)))
                cur.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(
                    sql.Identifier(SCHEMA), sql.Identifier(WRITER)))

                cur.execute(sql.SQL(
                    'CREATE TABLE {}.secrets (body text)'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL('INSERT INTO {}.secrets (body) VALUES (%s)').format(
                    sql.Identifier(SCHEMA)), (SECRET,))
                cur.execute(sql.SQL('REVOKE ALL ON {}.secrets FROM PUBLIC').format(
                    sql.Identifier(SCHEMA)))

                cur.execute(sql.SQL('CREATE TABLE {}.mailbox (note text)').format(
                    sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL('REVOKE ALL ON {}.mailbox FROM PUBLIC').format(
                    sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL('GRANT SELECT ON {}.mailbox TO {}').format(
                    sql.Identifier(SCHEMA), sql.Identifier(WRITER)))

                cur.execute(sql.SQL(
                    'CREATE TABLE {}.replicated ('
                    'id integer PRIMARY KEY, tags text[], labels character varying[])'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL(
                    'CREATE TABLE {}.keyed (tags text[] PRIMARY KEY)'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL(
                    'CREATE TABLE {}.jsondocs (id integer PRIMARY KEY, vals json[])'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL(
                    'CREATE TABLE {}.jsonbdocs (id integer PRIMARY KEY, vals jsonb[])'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL(
                    'CREATE TABLE {}.hstoredocs (id integer PRIMARY KEY, vals hstore[])'
                ).format(sql.Identifier(SCHEMA)))
                cur.execute(sql.SQL(
                    'CREATE TABLE {}.citextdocs (id integer PRIMARY KEY, vals citext[])'
                ).format(sql.Identifier(SCHEMA)))

                for table in ('replicated', 'keyed', 'jsondocs', 'jsonbdocs',
                              'hstoredocs', 'citextdocs'):
                    cur.execute(sql.SQL(
                        'GRANT SELECT, INSERT, UPDATE, DELETE ON {}.{} TO {}'
                    ).format(sql.Identifier(SCHEMA), sql.Identifier(table), sql.Identifier(WRITER)))
                cur.execute(sql.SQL('GRANT {} TO CURRENT_USER').format(sql.Identifier(WRITER)))

                cur.execute(sql.SQL('SET ROLE {}').format(sql.Identifier(WRITER)))
                with self_assert_insufficient(cur):
                    cur.execute(sql.SQL('SELECT body FROM {}.secrets').format(sql.Identifier(SCHEMA)))
                cur.execute('RESET ROLE')

    def setUp(self):
        with get_test_connection() as conn:
            with conn.cursor() as cur:
                for table in ('mailbox', 'replicated', 'keyed', 'jsondocs', 'jsonbdocs',
                              'hstoredocs', 'citextdocs'):
                    cur.execute(sql.SQL('TRUNCATE {}.{}').format(
                        sql.Identifier(SCHEMA), sql.Identifier(table)))

    def test_benign_text_array_round_trips(self):
        """A normal text array is still decoded into its elements."""
        element_a = 'alpha'
        element_b = 'beta'

        def write(cur):
            cur.execute(sql.SQL('INSERT INTO {}.replicated (id, tags) VALUES (%s, %s)').format(
                sql.Identifier(SCHEMA)), (1, [element_a, element_b]))

        record = self._replicate('replicated', 'insert', write, [
            ('id', 'integer', 'automatic'),
            ('tags', 'text[]', 'available'),
            ('labels', 'character varying[]', 'available'),
        ])
        self.assertEqual(record['tags'], [element_a, element_b])
        self.assertEqual(self._mailbox_notes(), [])

    def test_insert_text_array_does_not_execute_sql(self):
        channel = 'tap_array_breakout_text'
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL('INSERT INTO {}.replicated (id, tags) VALUES (%s, %s)').format(
                sql.Identifier(SCHEMA)), (1, [element]))

        self._assert_array_stays_data(
            'replicated', 'tags', 'text[]', 'insert', write, channel, [
                ('id', 'integer', 'automatic'),
                ('tags', 'text[]', 'available'),
                ('labels', 'character varying[]', 'available'),
            ])

    def test_update_varchar_array_does_not_execute_sql(self):
        channel = 'tap_array_breakout_varchar'
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL('INSERT INTO {}.replicated (id, labels) VALUES (%s, %s)').format(
                sql.Identifier(SCHEMA)), (1, ['kept']))
            cur.execute(sql.SQL('UPDATE {}.replicated SET labels = %s WHERE id = %s').format(
                sql.Identifier(SCHEMA)), ([element], 1))

        self._assert_array_stays_data(
            'replicated', 'labels', 'character varying[]', 'update', write, channel, [
                ('id', 'integer', 'automatic'),
                ('tags', 'text[]', 'available'),
                ('labels', 'character varying[]', 'available'),
            ])

    def test_delete_text_array_key_does_not_execute_sql(self):
        channel = 'tap_array_breakout_delete'
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL('INSERT INTO {}.keyed (tags) VALUES (%s)').format(
                sql.Identifier(SCHEMA)), ([element],))
            cur.execute(sql.SQL('DELETE FROM {}.keyed').format(sql.Identifier(SCHEMA)))

        self._assert_array_stays_data(
            'keyed', 'tags', 'text[]', 'delete', write, channel, [
                ('tags', 'text[]', 'automatic'),
            ])

    def test_insert_json_array_does_not_execute_sql(self):
        self._assert_json_family('jsondocs', 'json[]', 'tap_array_breakout_json')

    def test_insert_jsonb_array_does_not_execute_sql(self):
        self._assert_json_family('jsonbdocs', 'jsonb[]', 'tap_array_breakout_jsonb')

    def test_insert_hstore_array_does_not_execute_sql(self):
        channel = 'tap_array_breakout_hstore'
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL(
                'INSERT INTO {}.hstoredocs (id, vals) VALUES (%s, ARRAY[hstore(%s, %s)]::hstore[])'
            ).format(sql.Identifier(SCHEMA)), (1, 'a', element))

        self._assert_array_stays_data(
            'hstoredocs', 'vals', 'hstore[]', 'insert', write, channel, [
                ('id', 'integer', 'automatic'),
                ('vals', 'hstore[]', 'available'),
            ])

    def test_insert_citext_array_does_not_execute_sql(self):
        channel = 'tap_array_breakout_citext'
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL(
                'INSERT INTO {}.citextdocs (id, vals) VALUES (%s, ARRAY[%s]::citext[])'
            ).format(sql.Identifier(SCHEMA)), (1, element))

        self._assert_array_stays_data(
            'citextdocs', 'vals', 'citext[]', 'insert', write, channel, [
                ('id', 'integer', 'automatic'),
                ('vals', 'citext[]', 'available'),
            ])

    def _assert_json_family(self, table, sql_datatype, channel):
        element = _attack_element(channel)

        def write(cur):
            cur.execute(sql.SQL(
                'INSERT INTO {}.{} (id, vals) VALUES (%s, ARRAY[to_json(%s::text)]::{})'
            ).format(sql.Identifier(SCHEMA), sql.Identifier(table), sql.SQL(sql_datatype)),
                       (1, element))

        self._assert_array_stays_data(
            table, 'vals', sql_datatype, 'insert', write, channel, [
                ('id', 'integer', 'automatic'),
                ('vals', sql_datatype, 'available'),
            ])

    def _assert_array_stays_data(self, table, column, sql_datatype, kind, write, channel, columns):
        message, payload = self._write_and_read(table, kind, write, columns)
        array_text = _array_text(payload, column, kind)
        expected = _singer_array_via_bound_cast(self.conn_config, array_text, sql_datatype)

        listener = get_test_connection()
        raised = None
        captured = []
        original_write = singer.write_message
        singer.write_message = captured.append
        try:
            with listener.cursor() as cur:
                cur.execute(sql.SQL('SET ROLE {}').format(sql.Identifier(WRITER)))
                cur.execute(sql.SQL('LISTEN {}').format(sql.Identifier(channel)))
            logical_replication.consume_message(
                [_stream(table, columns)],
                {'bookmarks': {_stream_id(table): {'version': 1}}},
                message,
                datetime.now(timezone.utc),
                self.conn_config)
        except Exception as exc:  # noqa: BLE001 - side effects must be checked either way
            raised = exc
        finally:
            singer.write_message = original_write

        select.select([listener], [], [], 1)
        listener.poll()
        notified = [note.payload for note in listener.notifies]
        listener.close()

        self.assertEqual(
            notified, [],
            'write-ahead-log array text ran as SQL and notified a writer who cannot select secrets')
        self.assertEqual(
            self._mailbox_notes(), [],
            'write-ahead-log array text ran as SQL and copied a table the writer cannot select')
        if raised is not None:
            raise raised
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].record[column], expected)

    def _replicate(self, table, kind, write, columns):
        message, _payload = self._write_and_read(table, kind, write, columns)
        captured = []
        original_write = singer.write_message
        singer.write_message = captured.append
        try:
            logical_replication.consume_message(
                [_stream(table, columns)],
                {'bookmarks': {_stream_id(table): {'version': 1}}},
                message,
                datetime.now(timezone.utc),
                self.conn_config)
        finally:
            singer.write_message = original_write
        self.assertEqual(len(captured), 1)
        return captured[0].record

    def _write_and_read(self, table, kind, write, columns):
        slot = 'tap_arr_{}_{}'.format(table, kind)
        conn = get_test_connection()
        repl = None
        try:
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT pg_drop_replication_slot(slot_name) '
                    'FROM pg_replication_slots WHERE slot_name = %s',
                    (slot,))
                cur.execute(
                    'SELECT pg_create_logical_replication_slot(%s, %s)',
                    (slot, 'wal2json'))
                cur.execute(
                    'SELECT restart_lsn::text FROM pg_replication_slots WHERE slot_name = %s',
                    (slot,))
                start_lsn = cur.fetchone()[0]
                cur.execute(sql.SQL('SET ROLE {}').format(sql.Identifier(WRITER)))
                write(cur)
                cur.execute('RESET ROLE')

            repl = psycopg2.connect(
                connection_factory=psycopg2.extras.LogicalReplicationConnection,
                **_connect_kwargs(self.conn_config))
            cur = repl.cursor()
            cur.start_replication(
                slot_name=slot,
                decode=True,
                start_lsn=start_lsn,
                options={
                    'write-in-chunks': 1,
                    'add-tables': logical_replication.streams_to_wal2json_tables([
                        _stream(table, columns)
                    ]),
                })
            message = _read_change(cur, kind)
            payload = json.loads(message.payload.lstrip(','))
            return message, payload
        finally:
            if repl is not None:
                repl.close()
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT pg_drop_replication_slot(slot_name) '
                    'FROM pg_replication_slots WHERE slot_name = %s',
                    (slot,))
            conn.close()

    def _mailbox_notes(self):
        with get_test_connection() as writer:
            with writer.cursor() as cur:
                cur.execute(sql.SQL('SET ROLE {}').format(sql.Identifier(WRITER)))
                cur.execute(sql.SQL('SELECT note FROM {}.mailbox').format(sql.Identifier(SCHEMA)))
                return [row[0] for row in cur.fetchall()]


class self_assert_insufficient:
    """Expect the next statement to fail with insufficient privilege, then continue."""

    def __init__(self, cursor):
        self.cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, _tb):
        if exc_type is None:
            raise AssertionError('writer was able to read secrets')
        if not issubclass(exc_type, psycopg2.errors.InsufficientPrivilege):
            return False
        return True


def _connect_kwargs(conn_config):
    return {
        'host': conn_config['host'],
        'dbname': conn_config['dbname'],
        'user': conn_config['user'],
        'password': conn_config['password'],
        'port': conn_config['port'],
    }


def _stream_id(table):
    return '{}-{}'.format(SCHEMA, table)


def _stream(table, columns):
    properties = {name: {} for name, _sql_datatype, _inclusion in columns}
    metadata = [{
        'breadcrumb': [],
        'metadata': {
            'schema-name': SCHEMA,
            'table-key-properties': [columns[0][0]],
            'is-view': False,
        },
    }]
    for name, sql_datatype, inclusion in columns:
        metadata.append({
            'breadcrumb': ['properties', name],
            'metadata': {
                'sql-datatype': sql_datatype,
                'inclusion': inclusion,
                'selected': True,
            },
        })
    return {
        'tap_stream_id': _stream_id(table),
        'stream': table,
        'table_name': table,
        'schema': {'properties': properties},
        'metadata': metadata,
    }


def _array_text(payload, column, kind):
    if kind == 'delete':
        names = payload['oldkeys']['keynames']
        values = payload['oldkeys']['keyvalues']
    else:
        names = payload['columnnames']
        values = payload['columnvalues']
    return values[names.index(column)]


def _singer_array_via_bound_cast(conn_config, array_text, sql_datatype):
    """Parse array text the way a bound cast does, then apply per-element conversion."""
    cast_datatype = CAST_FOR_DATATYPE[sql_datatype]
    with get_test_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                sql.SQL('SELECT %s::{}').format(sql.SQL(cast_datatype)),
                (array_text,))
            parsed = cur.fetchone()[0]
    return [
        logical_replication.selected_array_to_singer_value(elem, sql_datatype, conn_config)
        for elem in (parsed or [])
    ]


def _read_change(cursor, kind):
    import time
    deadline = time.time() + 15
    while time.time() < deadline:
        message = cursor.read_message()
        if message is None:
            select.select([cursor], [], [], 0.2)
            continue
        try:
            payload = json.loads(message.payload.lstrip(','))
        except json.JSONDecodeError:
            continue
        if payload.get('kind') == kind:
            return message
    raise AssertionError('no {} change arrived from wal2json'.format(kind))


if __name__ == '__main__':
    unittest.main()
