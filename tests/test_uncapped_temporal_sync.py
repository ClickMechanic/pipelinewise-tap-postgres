"""Out-of-range temporal values must not abort table replication.

These tests fail while a date, date array, or timestamp array value from before
year 1 is selected raw. psycopg2 then refuses to build a Python date, the row
loop does not catch that error, and later rows and streams are not emitted.
They pass once a sync can finish and make progress with that value still stored.
"""

import unittest

import singer
from singer import metadata

import tap_postgres
from tests.utils import get_test_connection, get_test_connection_config


YEAR_ONE = '0001-01-01'

# (column type, SQL expression for a rejecting value, SQL expression for a safe value)
TEMPORAL_CASES = [
    ('date', "'0001-01-01 BC'::date", "'2020-06-15'::date"),
    ('date[]', "ARRAY['0001-01-01 BC']::date[]", "ARRAY['2020-06-15']::date[]"),
    (
        'timestamp without time zone[]',
        "ARRAY['0001-01-01 BC']::timestamp without time zone[]",
        "ARRAY['2020-06-15']::timestamp without time zone[]",
    ),
    (
        'timestamp with time zone[]',
        "ARRAY['0001-01-01 BC']::timestamp with time zone[]",
        "ARRAY['2020-06-15']::timestamp with time zone[]",
    ),
]


class UncappedTemporalSyncTest(unittest.TestCase):
    """Full-table and incremental sync must survive a rejecting temporal value."""

    def setUp(self):
        self.messages = []
        self._original_write_message = singer.write_message
        singer.write_message = self._capture_message

    def tearDown(self):
        singer.write_message = self._original_write_message

    def _capture_message(self, message):
        self.messages.append(message)

    def _conn_config(self):
        config = get_test_connection_config('tap_postgres_test')
        config['max_query_rows'] = None
        return config

    def _exec(self, statements):
        with get_test_connection('tap_postgres_test') as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                for statement in statements:
                    cur.execute(statement)

    def _record_ids(self, stream_name):
        ids = []
        for message in self.messages:
            if isinstance(message, singer.RecordMessage) and message.stream == stream_name:
                ids.append(message.record.get('id'))
        return ids

    def _selected_stream(self, conn_config, table_name, replication_method, replication_key=None):
        streams = tap_postgres.do_discovery(conn_config)
        stream = [item for item in streams if item['table_name'] == table_name][0]
        md_map = metadata.to_map(stream['metadata'])
        md_map.setdefault((), {})['selected'] = True
        md_map[()]['replication-method'] = replication_method
        if replication_key:
            md_map[()]['replication-key'] = replication_key
        for breadcrumb, column_metadata in list(md_map.items()):
            if breadcrumb and column_metadata.get('inclusion') == 'available':
                column_metadata['selected'] = True
        stream['metadata'] = metadata.to_list(md_map)
        return stream

    def _assert_source_still_rejects(self, table_name, column_name, compare_type):
        """The stored value must still be one the client cannot represent as a date."""
        with get_test_connection('tap_postgres_test') as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT ({column} < %s::{compare_type}) FROM {table} WHERE id = 2'.format(
                        column=column_name,
                        compare_type=compare_type,
                        table=table_name,
                    ),
                    (YEAR_ONE,),
                )
                still_before_year_one = cur.fetchone()[0]
        self.assertTrue(
            still_before_year_one,
            'sync must leave the rejecting temporal value stored in the source table',
        )

    def _sync_twice(self, conn_config, streams):
        poison_stream = 'public-' + streams[0]['table_name']
        follower_stream = 'public-' + streams[1]['table_name']
        state = tap_postgres.do_sync(conn_config, {'streams': streams}, None, {})
        self.assertIn(1, self._record_ids(poison_stream))
        self.assertIn(3, self._record_ids(poison_stream))
        self.assertIn(1, self._record_ids(follower_stream))

        self.messages.clear()
        state = tap_postgres.do_sync(conn_config, {'streams': streams}, None, state)
        # A bookmark stuck on the rejecting row fetches it again and raises here.
        self.assertIn(3, self._record_ids(poison_stream))
        return state

    def _assert_table_sync(self, replication_method, column_type, poison_sql, good_sql):
        suffix = '{}_{}'.format(
            replication_method.lower(),
            column_type.replace(' ', '_').replace('[]', '_array'),
        )
        table_name = 'a_poison_{}'.format(suffix)
        follower_name = 'z_follower_{}'.format(suffix)
        self._exec([
            'DROP TABLE IF EXISTS {} CASCADE'.format(follower_name),
            'DROP TABLE IF EXISTS {} CASCADE'.format(table_name),
            'CREATE TABLE {} (id integer PRIMARY KEY, payload {})'.format(table_name, column_type),
            'CREATE TABLE {} (id integer PRIMARY KEY, note text)'.format(follower_name),
            'INSERT INTO {} (id, payload) VALUES (1, {})'.format(table_name, good_sql),
            'INSERT INTO {} (id, payload) VALUES (2, {})'.format(table_name, poison_sql),
            'INSERT INTO {} (id, payload) VALUES (3, {})'.format(table_name, good_sql),
            "INSERT INTO {} (id, note) VALUES (1, 'keep going')".format(follower_name),
        ])

        conn_config = self._conn_config()
        replication_key = 'id' if replication_method == 'INCREMENTAL' else None
        poison_stream = self._selected_stream(
            conn_config, table_name, replication_method, replication_key)
        follower_stream = self._selected_stream(conn_config, follower_name, 'FULL_TABLE')

        self.messages.clear()
        self._sync_twice(conn_config, [poison_stream, follower_stream])

        compare_type = 'date' if column_type.startswith('date') else 'timestamp without time zone'
        column_expr = 'payload' if '[]' not in column_type else 'payload[1]'
        self._assert_source_still_rejects(table_name, column_expr, compare_type)

    def test_full_table_view_rejecting_temporal_columns_do_not_halt_sync(self):
        """Views are full-table synced without the scalar timestamp rewrite."""
        base_name = 'a_view_base_temporal'
        view_name = 'a_view_poison_temporal'
        follower_name = 'z_follower_view_temporal'
        self._exec([
            'DROP VIEW IF EXISTS {}'.format(view_name),
            'DROP TABLE IF EXISTS {} CASCADE'.format(follower_name),
            'DROP TABLE IF EXISTS {} CASCADE'.format(base_name),
            '''CREATE TABLE {} (
                id integer PRIMARY KEY,
                event_date date,
                event_ts timestamp without time zone,
                event_tsa timestamp without time zone[]
            )'''.format(base_name),
            'CREATE VIEW {} AS SELECT id, event_date, event_ts, event_tsa FROM {}'.format(
                view_name, base_name),
            'CREATE TABLE {} (id integer PRIMARY KEY, note text)'.format(follower_name),
            '''INSERT INTO {} (id, event_date, event_ts, event_tsa)
               VALUES (1, '2020-06-15'::date, '2020-06-15'::timestamp, ARRAY['2020-06-15']::timestamp[])
            '''.format(base_name),
            '''INSERT INTO {} (id, event_date, event_ts, event_tsa)
               VALUES (2, '0001-01-01 BC'::date, '0001-01-01 BC'::timestamp,
                       ARRAY['0001-01-01 BC']::timestamp[])
            '''.format(base_name),
            '''INSERT INTO {} (id, event_date, event_ts, event_tsa)
               VALUES (3, '2020-06-15'::date, '2020-06-15'::timestamp, ARRAY['2020-06-15']::timestamp[])
            '''.format(base_name),
            "INSERT INTO {} (id, note) VALUES (1, 'keep going')".format(follower_name),
        ])

        conn_config = self._conn_config()
        view_stream = self._selected_stream(conn_config, view_name, 'FULL_TABLE')
        follower_stream = self._selected_stream(conn_config, follower_name, 'FULL_TABLE')
        self.messages.clear()
        self._sync_twice(conn_config, [view_stream, follower_stream])

        with get_test_connection('tap_postgres_test') as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    'SELECT event_date < %s::date FROM {} WHERE id = 2'.format(base_name),
                    (YEAR_ONE,),
                )
                self.assertTrue(cur.fetchone()[0])


def _register_temporal_cases():
    def make_test(replication_method, column_type, poison_sql, good_sql):
        def test_case(self):
            self._assert_table_sync(replication_method, column_type, poison_sql, good_sql)

        test_case.__name__ = 'test_{}_{}_before_year_one_does_not_halt_sync'.format(
            replication_method.lower(),
            column_type.replace(' ', '_').replace('[]', '_array'),
        )
        test_case.__doc__ = (
            '{} sync of {} must emit later rows and other streams when a value '
            'from before year 1 is stored.'.format(replication_method, column_type)
        )
        return test_case

    for replication_method in ('FULL_TABLE', 'INCREMENTAL'):
        for column_type, poison_sql, good_sql in TEMPORAL_CASES:
            test_case = make_test(replication_method, column_type, poison_sql, good_sql)
            setattr(UncappedTemporalSyncTest, test_case.__name__, test_case)


_register_temporal_cases()
