import unittest

import singer
import tap_postgres
import tap_postgres.sync_strategies.common as pg_common
from dateutil.parser import parse
from singer import metadata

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


WRITER_ROLE = 'tap_ts_writer'
# A year the shipped database client cannot construct. PostgreSQL accepts it.
BC_TIMESTAMP = "TIMESTAMP '2020-01-02 03:04:05 BC'"
BC_TIMESTAMPTZ = "TIMESTAMPTZ '2020-01-02 03:04:05+00 BC'"
# A year past 9999. Included because the same rows are what a writer can store.
FAR_TIMESTAMP = "TIMESTAMP '10000-01-02 03:04:05'"
FAR_TIMESTAMPTZ = "TIMESTAMPTZ '10000-01-02 03:04:05+00'"
IN_RANGE_TIMESTAMP = "TIMESTAMP '2020-06-07 08:09:10'"


def _records(messages, stream_name):
    return [
        message.record for message in messages
        if isinstance(message, singer.RecordMessage) and message.stream == stream_name
    ]


def _assert_in_range_timestamp(testcase, value):
    parsed = parse(value)
    testcase.assertEqual(
        (parsed.year, parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second),
        (2020, 6, 7, 8, 9, 10),
    )


class ViewTimestampSyncHaltTest(unittest.TestCase):
    """Full-table sync of a view must keep going when a writer stores a timestamp
    the database client cannot represent, and later selected streams must still be copied.
    """

    def setUp(self):
        self.messages = []
        self._orig_write_message = singer.write_message
        self._orig_schema_message = pg_common.write_schema_message
        self._orig_dump_catalog = tap_postgres.dump_catalog
        singer.write_message = self.messages.append
        pg_common.write_schema_message = lambda message: None
        tap_postgres.dump_catalog = lambda catalog: None
        self._prepare_database()

    def tearDown(self):
        singer.write_message = self._orig_write_message
        pg_common.write_schema_message = self._orig_schema_message
        tap_postgres.dump_catalog = self._orig_dump_catalog
        self._drop_database_objects()

    def _drop_database_objects(self):
        with get_test_connection() as conn:
            with conn.cursor() as cur:
                cur.execute('DROP VIEW IF EXISTS m_ok_view')
                cur.execute('DROP VIEW IF EXISTS a_bad_view')
                cur.execute('DROP MATERIALIZED VIEW IF EXISTS b_bad_matview')
                cur.execute('DROP TABLE IF EXISTS a_bad_base CASCADE')
                cur.execute('DROP TABLE IF EXISTS m_ok_base CASCADE')
                cur.execute('DROP TABLE IF EXISTS z_later CASCADE')
                cur.execute('SELECT 1 FROM pg_roles WHERE rolname = %s', (WRITER_ROLE,))
                if cur.fetchone():
                    cur.execute('DROP OWNED BY tap_ts_writer')
                    cur.execute('DROP ROLE tap_ts_writer')

    def _prepare_database(self):
        self._drop_database_objects()
        with get_test_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE a_bad_base (
                        id integer PRIMARY KEY,
                        ts timestamp without time zone,
                        tstz timestamp with time zone
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE m_ok_base (
                        id integer PRIMARY KEY,
                        ts timestamp without time zone
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE z_later (
                        id integer PRIMARY KEY,
                        note text,
                        ts timestamp without time zone
                    )
                    """
                )
                cur.execute('CREATE ROLE tap_ts_writer NOLOGIN')
                cur.execute('GRANT USAGE ON SCHEMA public TO tap_ts_writer')
                cur.execute('GRANT INSERT ON a_bad_base TO tap_ts_writer')

                cur.execute(
                    "SELECT has_table_privilege(%s, 'public.a_bad_base', 'INSERT')",
                    (WRITER_ROLE,),
                )
                self.assertTrue(cur.fetchone()[0])
                cur.execute(
                    "SELECT has_table_privilege(%s, 'public.z_later', 'INSERT'), "
                    "has_table_privilege(%s, 'public.z_later', 'SELECT'), "
                    "has_table_privilege(%s, 'public.m_ok_base', 'INSERT')",
                    (WRITER_ROLE, WRITER_ROLE, WRITER_ROLE),
                )
                can_insert_later, can_select_later, can_insert_ok = cur.fetchone()
                self.assertFalse(can_insert_later)
                self.assertFalse(can_select_later)
                self.assertFalse(can_insert_ok)

                cur.execute(
                    "INSERT INTO m_ok_base (id, ts) VALUES (1, {})".format(IN_RANGE_TIMESTAMP)
                )
                cur.execute(
                    "INSERT INTO z_later (id, note, ts) VALUES (1, 'kept', {})".format(
                        IN_RANGE_TIMESTAMP
                    )
                )
                cur.execute(
                    "INSERT INTO z_later (id, note, ts) VALUES (2, 'table-bc', {})".format(
                        BC_TIMESTAMP
                    )
                )

                cur.execute('SET ROLE tap_ts_writer')
                cur.execute(
                    "INSERT INTO a_bad_base (id, ts, tstz) VALUES (1, {}, {})".format(
                        BC_TIMESTAMP, IN_RANGE_TIMESTAMP
                    )
                )
                cur.execute(
                    "INSERT INTO a_bad_base (id, ts, tstz) VALUES (2, {}, {})".format(
                        IN_RANGE_TIMESTAMP, BC_TIMESTAMPTZ
                    )
                )
                cur.execute(
                    "INSERT INTO a_bad_base (id, ts, tstz) VALUES (3, {}, {})".format(
                        FAR_TIMESTAMP, FAR_TIMESTAMPTZ
                    )
                )
                cur.execute('RESET ROLE')

                cur.execute('CREATE VIEW a_bad_view AS SELECT id, ts, tstz FROM a_bad_base')
                cur.execute('CREATE VIEW m_ok_view AS SELECT id, ts FROM m_ok_base')
                cur.execute(
                    'CREATE MATERIALIZED VIEW b_bad_matview AS SELECT id, ts, tstz FROM a_bad_base'
                )

    def _selected_streams(self, table_names):
        conn_config = get_test_connection_config()
        discovered = tap_postgres.do_discovery(conn_config)
        selected = []
        for stream in discovered:
            if stream['table_name'] not in table_names:
                continue
            stream = select_all_of_stream(stream)
            stream = set_replication_method_for_stream(stream, 'FULL_TABLE')
            selected.append(stream)
        self.assertEqual(set(table_names), {stream['table_name'] for stream in selected})
        for stream in selected:
            md_map = metadata.to_map(stream['metadata'])
            if stream['table_name'] in ('a_bad_view', 'b_bad_matview', 'm_ok_view'):
                self.assertTrue(md_map.get((), {}).get('is-view'))
            else:
                self.assertFalse(md_map.get((), {}).get('is-view'))
        return conn_config, selected

    def _assert_other_streams_copied(self):
        ok_records = _records(self.messages, 'public-m_ok_view')
        self.assertEqual(1, len(ok_records))
        _assert_in_range_timestamp(self, ok_records[0]['ts'])

        later_records = _records(self.messages, 'public-z_later')
        later_by_id = {record['id']: record for record in later_records}
        self.assertEqual({'kept', 'table-bc'}, {record['note'] for record in later_records})
        _assert_in_range_timestamp(self, later_by_id[1]['ts'])
        self.assertIn(2, later_by_id)

    def _sync_twice(self, table_names):
        conn_config, streams = self._selected_streams(table_names)
        catalog = {'streams': streams}
        state = tap_postgres.do_sync(conn_config, catalog, None, {})
        self._assert_other_streams_copied()
        self.assertIsNone(state.get('currently_syncing'))

        self.messages.clear()
        state = tap_postgres.do_sync(conn_config, catalog, None, state)
        self._assert_other_streams_copied()
        self.assertIsNone(state.get('currently_syncing'))

    def test_full_table_view_does_not_halt_later_streams(self):
        self._sync_twice(['a_bad_view', 'm_ok_view', 'z_later'])

    def test_full_table_materialized_view_does_not_halt_later_streams(self):
        self._sync_twice(['b_bad_matview', 'm_ok_view', 'z_later'])
