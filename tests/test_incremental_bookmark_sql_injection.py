import contextlib
import io
import json
import select
import unittest

import psycopg2
import singer
from singer import metadata

import tap_postgres

try:
    from tests.utils import (
        get_test_connection,
        get_test_connection_config,
        select_all_of_stream,
        set_replication_method_for_stream,
    )
except ImportError:
    from utils import (
        get_test_connection,
        get_test_connection_config,
        select_all_of_stream,
        set_replication_method_for_stream,
    )


SCHEMA = 'bookmark_sqli'
WRITER = 'bookmark_sqli_writer'
SECRET = 'UNREADABLE_TABLE_SENTINEL'
QUOTE_KEY = "o'brien"


def _quote_ident(identifier):
    return '"' + identifier.replace('"', '""') + '"'


def _injection_key(channel):
    """Text replication key that closes the single-quoted bookmark literal.

    The following incremental sync builds WHERE col >= '<bookmark>'::type.
    When the bookmark is interpolated, this value becomes a concatenation
    that calls pg_notify with a row from bookmark_sqli.secret.
    """
    return (
        "z'||(SELECT secret FROM (SELECT secret, pg_notify('"
        + channel
        + "', secret) AS notified FROM "
        + SCHEMA
        + ".secret) extracted LIMIT 1)||'"
    )


class IncrementalBookmarkSqlInjection(unittest.TestCase):
    """Bookmark values taken from text replication keys must stay data.

    These tests describe the secure behavior. They fail while incremental
    sync pastes replication_key_value into a SQL literal.
    """

    def setUp(self):
        self.db = 'postgres'
        self.conn_config = get_test_connection_config(self.db)
        self.conn_config['max_query_rows'] = None
        self.conn_config['filter_schemas'] = SCHEMA
        self._reset_fixtures()
        self._create_fixtures()

    def tearDown(self):
        self._reset_fixtures()

    def _admin(self):
        conn = get_test_connection(self.db)
        # get_test_connection already enables autocommit. Keep statements
        # independent so a privilege check cannot abort the next one.
        return conn

    def _reset_fixtures(self):
        with self._admin() as conn:
            with conn.cursor() as cur:
                cur.execute('RESET ROLE')
                cur.execute('DROP SCHEMA IF EXISTS {} CASCADE'.format(_quote_ident(SCHEMA)))
                cur.execute('SELECT 1 FROM pg_roles WHERE rolname = %s', [WRITER])
                if cur.fetchone():
                    cur.execute(
                        """
                        SELECT member.rolname
                          FROM pg_auth_members membership
                          JOIN pg_roles granted ON granted.oid = membership.roleid
                          JOIN pg_roles member ON member.oid = membership.member
                         WHERE granted.rolname = %s
                        """,
                        [WRITER],
                    )
                    for (member,) in cur.fetchall():
                        cur.execute(
                            'REVOKE {} FROM {}'.format(_quote_ident(WRITER), _quote_ident(member))
                        )
                    cur.execute('DROP ROLE {}'.format(_quote_ident(WRITER)))

    def _create_fixtures(self):
        with self._admin() as conn:
            with conn.cursor() as cur:
                cur.execute('CREATE SCHEMA {}'.format(_quote_ident(SCHEMA)))
                cur.execute(
                    'CREATE TABLE {}.secret (secret text)'.format(_quote_ident(SCHEMA))
                )
                cur.execute(
                    'INSERT INTO {}.secret (secret) VALUES (%s)'.format(_quote_ident(SCHEMA)),
                    [SECRET],
                )
                cur.execute('REVOKE ALL ON {}.secret FROM PUBLIC'.format(_quote_ident(SCHEMA)))
                cur.execute('CREATE ROLE {} NOLOGIN'.format(_quote_ident(WRITER)))
                cur.execute('GRANT USAGE ON SCHEMA {} TO {}'.format(
                    _quote_ident(SCHEMA), _quote_ident(WRITER)))
                cur.execute('GRANT {} TO CURRENT_USER'.format(_quote_ident(WRITER)))

    def _create_events_table(self, table_name, key_type):
        with self._admin() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    'CREATE TABLE {}.{} (rk {} PRIMARY KEY)'.format(
                        _quote_ident(SCHEMA), _quote_ident(table_name), key_type)
                )
                cur.execute('REVOKE ALL ON {}.{} FROM PUBLIC'.format(
                    _quote_ident(SCHEMA), _quote_ident(table_name)))
                cur.execute('GRANT SELECT, INSERT ON {}.{} TO {}'.format(
                    _quote_ident(SCHEMA), _quote_ident(table_name), _quote_ident(WRITER)))

    def _insert_as_writer(self, table_name, key):
        with self._admin() as conn:
            with conn.cursor() as cur:
                cur.execute('SET ROLE {}'.format(_quote_ident(WRITER)))
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute('SELECT secret FROM {}.secret'.format(_quote_ident(SCHEMA)))
                cur.execute(
                    'INSERT INTO {}.{} (rk) VALUES (%s)'.format(
                        _quote_ident(SCHEMA), _quote_ident(table_name)),
                    [key],
                )
                cur.execute('RESET ROLE')

    def _catalog(self, table_name):
        with contextlib.redirect_stdout(io.StringIO()):
            streams = tap_postgres.do_discovery(dict(self.conn_config))
        stream = [item for item in streams if item['table_name'] == table_name][0]
        stream = select_all_of_stream(stream)
        stream = set_replication_method_for_stream(stream, 'INCREMENTAL')
        md_map = metadata.to_map(stream['metadata'])
        md_map[()]['replication-key'] = 'rk'
        stream['metadata'] = metadata.to_list(md_map)
        return {'streams': [stream]}, stream['tap_stream_id']

    def _reload_state(self, state):
        """Round-trip state the way a later tap process loads it.

        The tap writes a STATE message with simplejson and the next invocation
        reads the state file with singer.utils.load_json.
        """
        message = singer.format_message(singer.StateMessage(value=state))
        value = json.loads(message)['value']
        path = '/tmp/bookmark_sqli_state.json'
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(value, handle)
        return singer.utils.load_json(path)

    def _sync(self, catalog, state):
        loaded = {} if state is None else self._reload_state(state)
        original_write = singer.write_message
        caught = []

        def _capture(message):
            caught.append(message)

        singer.write_message = _capture
        try:
            new_state = tap_postgres.do_sync(
                dict(self.conn_config), catalog, None, loaded)
        finally:
            singer.write_message = original_write
        return new_state, caught

    def _listen(self, channel):
        conn = get_test_connection(self.db)
        cur = conn.cursor()
        cur.execute('SET ROLE {}'.format(_quote_ident(WRITER)))
        cur.execute('LISTEN {}'.format(_quote_ident(channel)))
        return conn

    def _notifications(self, conn):
        conn.poll()
        pending = list(conn.notifies)
        if not pending:
            ready, _, _ = select.select([conn], [], [], 2)
            if ready:
                conn.poll()
                pending = list(conn.notifies)
        conn.notifies.clear()
        return [item.payload for item in pending]

    def _bookmark(self, state, tap_stream_id):
        return state['bookmarks'][tap_stream_id]['replication_key_value']

    def test_quoted_text_bookmark_is_compared_as_data(self):
        table_name = 'events_quote'
        self._create_events_table(table_name, 'text')
        self._insert_as_writer(table_name, 'a')
        self._insert_as_writer(table_name, QUOTE_KEY)
        catalog, tap_stream_id = self._catalog(table_name)

        state, _ = self._sync(catalog, None)
        self.assertEqual(QUOTE_KEY, self._bookmark(state, tap_stream_id))

        self._insert_as_writer(table_name, 'p')
        _, messages = self._sync(catalog, state)
        keys = [
            message.record['rk']
            for message in messages
            if isinstance(message, singer.RecordMessage)
        ]
        self.assertEqual([QUOTE_KEY, 'p'], keys)

    def _assert_bookmark_cannot_read_another_table(self, table_name, key_type, channel):
        self._create_events_table(table_name, key_type)
        payload = _injection_key(channel)
        self._insert_as_writer(table_name, 'm')
        self._insert_as_writer(table_name, payload)
        catalog, tap_stream_id = self._catalog(table_name)
        md_map = metadata.to_map(catalog['streams'][0]['metadata'])
        self.assertEqual(key_type, md_map[('properties', 'rk')]['sql-datatype'])

        state, _ = self._sync(catalog, None)
        self.assertEqual(payload, self._bookmark(state, tap_stream_id))

        listener = self._listen(channel)
        try:
            self._sync(catalog, state)
            leaked = self._notifications(listener)
        finally:
            listener.close()

        self.assertEqual([], leaked)

    def test_text_bookmark_cannot_read_another_table(self):
        self._assert_bookmark_cannot_read_another_table(
            'events_text', 'text', 'bookmark_sqli_text')

    def test_varchar_bookmark_cannot_read_another_table(self):
        self._assert_bookmark_cannot_read_another_table(
            'events_varchar', 'character varying', 'bookmark_sqli_varchar')


if __name__ == '__main__':
    unittest.main()
