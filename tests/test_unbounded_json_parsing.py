"""Spec for bounded json/jsonb conversion during table and log-based sync.

A replicated json or jsonb value nested past the standard parser's recursion
limit must not abort the tap. These tests fail while conversion calls
json.loads with no depth guard: RecursionError leaves the sync loop before
the bookmark for that row is written, so the same value stops every later
run. They pass once each converter substitutes null, records the failure,
and lets the bookmark move past the row.
"""

import json
import unittest
from collections import namedtuple
from unittest.mock import patch

import singer

import tap_postgres.db as post_db
from tap_postgres.sync_strategies import full_table, incremental, logical_replication


def _nesting_that_exceeds_parser_recursion():
    """Smallest array document for which json.loads raises RecursionError.

    PostgreSQL 16 with the default 2MB max_stack_depth still accepts a
    document of this size in both json and jsonb columns. The tap then
    receives that text: register_default_json(loads=lambda x: str(x)) keeps
    the wire value as a string, and the converters parse it again.
    """
    found = None
    low = 1
    high = 20000
    while low <= high:
        mid = (low + high) // 2
        sample = '[' * mid + '1' + ']' * mid
        try:
            json.loads(sample)
        except RecursionError:
            found = sample
            high = mid - 1
        else:
            low = mid + 1
    if found is None:
        raise AssertionError('json.loads did not raise RecursionError; fixture is unusable')
    return found


DEEP_JSON = _nesting_that_exceeds_parser_recursion()
SHALLOW_JSON = '{"a": 1}'
WalMessage = namedtuple('WalMessage', ['payload', 'data_start'])


class XminRow(tuple):
    """Cursor row that exposes xmin the way a DictCursor row does."""

    def __new__(cls, values, xmin):
        return super().__new__(cls, tuple(values) + (xmin,))

    def __getitem__(self, item):
        if item == 'xmin':
            return tuple.__getitem__(self, -1)
        return tuple.__getitem__(self, item)


class _Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.itersize = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql):
        self.sql = sql

    def fetchone(self):
        return ('UTF8',)

    def __iter__(self):
        return iter(self.rows)


class _Connection:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self, cursor_factory=None, name=None):
        return _Cursor(self.rows)


def _table_stream(table_name, tap_stream_id):
    return {
        'stream': table_name,
        'tap_stream_id': tap_stream_id,
        'table_name': table_name,
    }


def _column_map(sql_datatype, replication_key=None):
    md_map = {
        (): {'schema-name': 'public'},
        ('properties', 'id'): {'sql-datatype': 'integer'},
        ('properties', 'doc'): {'sql-datatype': sql_datatype},
    }
    if replication_key:
        md_map[()]['replication-key'] = replication_key
    return md_map


def _logical_stream(sql_datatype):
    return {
        'tap_stream_id': 'public-widget',
        'stream': 'widget',
        'schema': {
            'properties': {
                'id': {},
                'doc': {},
            }
        },
        'metadata': [
            {
                'breadcrumb': [],
                'metadata': {
                    'schema-name': 'public',
                    'table-key-properties': ['id'],
                    'is-view': False,
                }
            },
            {
                'breadcrumb': ['properties', 'id'],
                'metadata': {
                    'sql-datatype': 'integer',
                    'inclusion': 'automatic',
                }
            },
            {
                'breadcrumb': ['properties', 'doc'],
                'metadata': {
                    'sql-datatype': sql_datatype,
                    'inclusion': 'automatic',
                    'selected': True,
                }
            },
        ],
    }


def _wal(kind, columnnames, columnvalues, data_start, oldkeys=None):
    payload = {
        'kind': kind,
        'schema': 'public',
        'table': 'widget',
        'columnnames': columnnames,
        'columnvalues': columnvalues,
    }
    if oldkeys is not None:
        payload['oldkeys'] = oldkeys
    # wal2json quotes json/jsonb output (escape_json), so the column value is a
    # JSON string. json.dumps produces that shape; the outer parse then yields
    # a str and the column converter parses it again.
    return WalMessage(payload=json.dumps(payload), data_start=data_start)


class TestJsonConverters(unittest.TestCase):
    def test_shallow_json_and_jsonb_still_parse(self):
        for datatype in ('json', 'jsonb'):
            with self.subTest(converter='table', datatype=datatype):
                self.assertEqual(
                    {'a': 1},
                    post_db.selected_value_to_singer_value_impl(SHALLOW_JSON, datatype))
            with self.subTest(converter='logical', datatype=datatype):
                self.assertEqual(
                    {'a': 1},
                    logical_replication.selected_value_to_singer_value_impl(
                        SHALLOW_JSON, datatype, None))

    def test_table_converter_substitutes_null_for_over_deep_json(self):
        for datatype in ('json', 'jsonb'):
            with self.subTest(datatype=datatype):
                with self.assertLogs('tap_postgres', level='WARNING'):
                    value = post_db.selected_value_to_singer_value_impl(DEEP_JSON, datatype)
                self.assertIsNone(value)

    def test_logical_converter_substitutes_null_for_over_deep_json(self):
        for datatype in ('json', 'jsonb'):
            with self.subTest(datatype=datatype):
                with self.assertLogs('tap_postgres', level='WARNING'):
                    value = logical_replication.selected_value_to_singer_value_impl(
                        DEEP_JSON, datatype, None)
                self.assertIsNone(value)

    def test_table_converter_nulls_one_over_deep_array_element(self):
        # json[] / jsonb[] use the same impl after the array is split. One deep
        # element must not abort conversion of the rest of the array.
        with self.assertLogs('tap_postgres', level='WARNING'):
            value = post_db.selected_value_to_singer_value(
                [DEEP_JSON, SHALLOW_JSON], 'jsonb[]')
        self.assertEqual([None, {'a': 1}], value)

    def test_row_message_keeps_sibling_columns_when_json_is_over_deep(self):
        stream = _table_stream('widget', 'public-widget')
        md_map = _column_map('json')
        with self.assertLogs('tap_postgres', level='WARNING'):
            message = post_db.selected_row_to_singer_message(
                stream, [7, DEEP_JSON], 1, ['id', 'doc'], None, md_map)
        self.assertEqual({'id': 7, 'doc': None}, message.record)


class TestSyncBookmarks(unittest.TestCase):
    def setUp(self):
        self.messages = []
        self._write_message = singer.write_message
        singer.write_message = self.messages.append
        self._full_period = full_table.UPDATE_BOOKMARK_PERIOD
        self._incremental_period = incremental.UPDATE_BOOKMARK_PERIOD
        full_table.UPDATE_BOOKMARK_PERIOD = 1
        incremental.UPDATE_BOOKMARK_PERIOD = 1

    def tearDown(self):
        singer.write_message = self._write_message
        full_table.UPDATE_BOOKMARK_PERIOD = self._full_period
        incremental.UPDATE_BOOKMARK_PERIOD = self._incremental_period

    def _records(self):
        return [msg.record for msg in self.messages if isinstance(msg, singer.RecordMessage)]

    def _state_messages(self):
        return [msg.value for msg in self.messages if isinstance(msg, singer.StateMessage)]

    def test_full_table_sync_advances_xmin_past_over_deep_json(self):
        rows = [
            XminRow([1, SHALLOW_JSON], xmin=11),
            XminRow([2, DEEP_JSON], xmin=22),
            XminRow([3, '{"a": 2}'], xmin=33),
        ]
        stream = _table_stream('widget', 'public-widget')
        md_map = _column_map('jsonb')
        with patch('tap_postgres.sync_strategies.full_table.post_db.hstore_available', return_value=False), \
                patch('tap_postgres.sync_strategies.full_table.post_db.open_connection',
                      side_effect=lambda *args, **kwargs: _Connection(rows)), \
                self.assertLogs('tap_postgres', level='WARNING'):
            state = full_table.sync_table({}, stream, {}, ['id', 'doc'], md_map)

        # A finished full-table sync clears xmin. The per-row state messages are
        # what a resume would have stored if the process died on a later row.
        self.assertIsNone(state['bookmarks']['public-widget']['xmin'])
        self.assertEqual([
            {'id': 1, 'doc': {'a': 1}},
            {'id': 2, 'doc': None},
            {'id': 3, 'doc': {'a': 2}},
        ], self._records())
        emitted = [
            value['bookmarks']['public-widget'].get('xmin')
            for value in self._state_messages()
        ]
        self.assertIn(22, emitted)
        self.assertIn(33, emitted)

        # Full-table resume uses age(xmin) <= age(saved xmin), so this value is
        # read again. A second pass must finish, not die on the same row.
        self.messages.clear()
        with patch('tap_postgres.sync_strategies.full_table.post_db.hstore_available', return_value=False), \
                patch('tap_postgres.sync_strategies.full_table.post_db.open_connection',
                      side_effect=lambda *args, **kwargs: _Connection(rows[1:])):
            state = full_table.sync_table({}, stream, state, ['id', 'doc'], md_map)
        self.assertIsNone(state['bookmarks']['public-widget']['xmin'])
        self.assertEqual({'id': 3, 'doc': {'a': 2}}, self._records()[-1])

    def test_full_table_view_sync_emits_row_and_returns(self):
        rows = [(1, DEEP_JSON), (2, SHALLOW_JSON)]
        stream = _table_stream('widget_v', 'public-widget_v')
        md_map = _column_map('json')
        with patch('tap_postgres.sync_strategies.full_table.post_db.open_connection',
                   side_effect=lambda *args, **kwargs: _Connection(rows)), \
                self.assertLogs('tap_postgres', level='WARNING'):
            state = full_table.sync_view({}, stream, {}, ['id', 'doc'], md_map)
        self.assertIn('public-widget_v', state['bookmarks'])
        self.assertEqual([
            {'id': 1, 'doc': None},
            {'id': 2, 'doc': {'a': 1}},
        ], self._records())

    def test_one_over_deep_table_does_not_stop_the_next_selected_table(self):
        bad_rows = [XminRow([1, DEEP_JSON], xmin=5)]
        good_rows = [XminRow([9, SHALLOW_JSON], xmin=9)]
        bad_stream = _table_stream('widget', 'public-widget')
        good_stream = _table_stream('orders', 'public-orders')
        md_map = _column_map('jsonb')

        def sync_selected_tables(state):
            # do_sync walks selected streams in order and does not catch
            # conversion errors, so an exception here skips every later table.
            for stream, rows in ((bad_stream, bad_rows), (good_stream, good_rows)):
                with patch('tap_postgres.sync_strategies.full_table.post_db.hstore_available',
                           return_value=False), \
                        patch('tap_postgres.sync_strategies.full_table.post_db.open_connection',
                              side_effect=lambda *args, rows=rows, **kwargs: _Connection(rows)):
                    state = full_table.sync_table({}, stream, state, ['id', 'doc'], md_map)
            return state

        with self.assertLogs('tap_postgres', level='WARNING'):
            state = sync_selected_tables({})
        self.assertIsNone(state['bookmarks']['public-widget']['xmin'])
        self.assertIsNone(state['bookmarks']['public-orders']['xmin'])
        self.assertEqual({'id': 1, 'doc': None}, self._records()[0])
        self.assertEqual({'id': 9, 'doc': {'a': 1}}, self._records()[-1])

    def test_incremental_sync_advances_replication_key_past_over_deep_json(self):
        rows = [
            (1, SHALLOW_JSON),
            (2, DEEP_JSON),
            (3, '{"a": 2}'),
        ]
        stream = _table_stream('widget', 'public-widget')
        md_map = _column_map('json', replication_key='id')
        conn_info = {'max_query_rows': None}
        with patch('tap_postgres.sync_strategies.incremental.post_db.hstore_available', return_value=False), \
                patch('tap_postgres.sync_strategies.incremental.post_db.open_connection',
                      side_effect=lambda *args, **kwargs: _Connection(rows)), \
                self.assertLogs('tap_postgres', level='WARNING'):
            state = incremental.sync_table(conn_info, stream, {}, ['id', 'doc'], md_map)

        self.assertEqual(
            3, state['bookmarks']['public-widget']['replication_key_value'])
        self.assertEqual([
            {'id': 1, 'doc': {'a': 1}},
            {'id': 2, 'doc': None},
            {'id': 3, 'doc': {'a': 2}},
        ], self._records())
        emitted = [
            value['bookmarks']['public-widget'].get('replication_key_value')
            for value in self._state_messages()
        ]
        self.assertIn(2, emitted)
        self.assertIn(3, emitted)

        # Incremental resume uses WHERE key >= bookmark, so the bad row is read
        # again. Conversion has to succeed and the bookmark must stay past it.
        self.messages.clear()
        with patch('tap_postgres.sync_strategies.incremental.post_db.hstore_available', return_value=False), \
                patch('tap_postgres.sync_strategies.incremental.post_db.open_connection',
                      side_effect=lambda *args, **kwargs: _Connection(rows[1:])):
            state = incremental.sync_table(conn_info, stream, state, ['id', 'doc'], md_map)
        self.assertEqual(3, state['bookmarks']['public-widget']['replication_key_value'])
        self.assertEqual({'id': 3, 'doc': {'a': 2}}, self._records()[-1])


class TestLogicalReplicationBookmarks(unittest.TestCase):
    def setUp(self):
        self.messages = []

    def _state(self):
        return {
            'bookmarks': {
                'public-widget': {
                    'version': 1000,
                    'lsn': 10,
                    'last_replication_method': 'LOG_BASED',
                }
            }
        }

    def test_consume_message_advances_lsn_past_over_deep_json_and_jsonb(self):
        for datatype in ('json', 'jsonb'):
            with self.subTest(datatype=datatype):
                self.messages.clear()
                streams = [_logical_stream(datatype)]
                state = self._state()
                bad = _wal('insert', ['id', 'doc'], [1, DEEP_JSON], 20)
                good = _wal('insert', ['id', 'doc'], [2, SHALLOW_JSON], 30)
                with patch('tap_postgres.sync_strategies.logical_replication.singer.write_message',
                           side_effect=self.messages.append), \
                        self.assertLogs('tap_postgres', level='WARNING'):
                    state = logical_replication.consume_message(
                        streams, state, bad, None, {})
                    state = logical_replication.consume_message(
                        streams, state, good, None, {})

                self.assertEqual(30, state['bookmarks']['public-widget']['lsn'])
                records = [msg.record for msg in self.messages
                           if isinstance(msg, singer.RecordMessage)]
                self.assertEqual(1, records[0]['id'])
                self.assertIsNone(records[0]['doc'])
                self.assertEqual({'id': 2, 'doc': {'a': 1}},
                                 {k: records[1][k] for k in ('id', 'doc')})

                # The same WAL value is delivered again on the next run when the
                # lsn was not flushed. It must not raise, and the lsn moves.
                replay = _wal('insert', ['id', 'doc'], [1, DEEP_JSON], 20)
                with patch('tap_postgres.sync_strategies.logical_replication.singer.write_message',
                           side_effect=self.messages.append):
                    state = logical_replication.consume_message(
                        streams, state, replay, None, {})
                self.assertEqual(20, state['bookmarks']['public-widget']['lsn'])

    def test_consume_message_update_and_delete_with_over_deep_json_advance_lsn(self):
        streams = [_logical_stream('jsonb')]
        state = self._state()
        updated = _wal('update', ['id', 'doc'], [4, DEEP_JSON], 40)
        deleted = _wal(
            'delete',
            [],
            [],
            50,
            oldkeys={'keynames': ['id', 'doc'], 'keyvalues': [4, DEEP_JSON]})
        extracted = singer.utils.now()
        with patch('tap_postgres.sync_strategies.logical_replication.singer.write_message',
                   side_effect=self.messages.append), \
                self.assertLogs('tap_postgres', level='WARNING'):
            state = logical_replication.consume_message(
                streams, state, updated, extracted, {})
            state = logical_replication.consume_message(
                streams, state, deleted, extracted, {})
        self.assertEqual(50, state['bookmarks']['public-widget']['lsn'])
        records = [msg.record for msg in self.messages
                   if isinstance(msg, singer.RecordMessage)]
        self.assertIsNone(records[0]['doc'])
        self.assertIsNone(records[1]['doc'])
        self.assertEqual(4, records[1]['id'])
