import json
import unittest
from collections import namedtuple
from datetime import datetime

import pytz
import singer

from tap_postgres.sync_strategies import logical_replication


WalMessage = namedtuple('WalMessage', ['payload', 'data_start'])

PRIOR_LSN = 1000
BAD_LSN = 2000
LATER_SAME_STREAM_LSN = 2500
OTHER_STREAM_LSN = 3000

DATE_STREAM_ID = 'public-events'
OTHER_STREAM_ID = 'public-orders'


def _column_metadata(name, sql_datatype):
    return {
        'breadcrumb': ['properties', name],
        'metadata': {
            'sql-datatype': sql_datatype,
            'inclusion': 'available',
            'selected': True,
        },
    }


def _stream(tap_stream_id, table_name, columns):
    properties = {name: {} for name, _sql_datatype in columns}
    metadata = [
        {
            'breadcrumb': [],
            'metadata': {
                'is-view': False,
                'table-key-properties': ['id'],
                'schema-name': 'public',
            },
        },
    ]
    metadata.extend(_column_metadata(name, sql_datatype) for name, sql_datatype in columns)
    return {
        'tap_stream_id': tap_stream_id,
        'stream': table_name,
        'table_name': table_name,
        'schema': {'properties': properties},
        'metadata': metadata,
    }


def _state():
    def bookmark():
        return {
            'last_replication_method': 'LOG_BASED',
            'lsn': PRIOR_LSN,
            'version': 1,
        }

    return {
        'bookmarks': {
            DATE_STREAM_ID: bookmark(),
            OTHER_STREAM_ID: bookmark(),
        }
    }


def _wal_message(kind, table, data_start, **payload):
    body = {'kind': kind, 'schema': 'public', 'table': table}
    body.update(payload)
    # write-in-chunks prefixes each change object with a comma.
    return WalMessage(payload=',' + json.dumps(body), data_start=data_start)


def _date_change(kind, infinite_date, data_start):
    if kind == 'delete':
        return _wal_message(
            'delete',
            'events',
            data_start,
            oldkeys={
                'keynames': ['id', 'happened_on'],
                'keyvalues': [1, infinite_date],
            },
        )
    return _wal_message(
        kind,
        'events',
        data_start,
        columnnames=['id', 'happened_on'],
        columnvalues=[1, infinite_date],
    )


class InfiniteDateLogBasedSyncTest(unittest.TestCase):
    """Log-based sync must survive PostgreSQL infinite dates.

    A writer who can insert or update a selected date column can store
    infinity or -infinity. wal2json delivers that as the text infinity or
    -infinity. Consuming the change must not raise, and the bookmark must
    move to at least that message so a later run does not read it again.
    A later change on the same stream and a change on another selected
    stream must still be consumed.
    """

    def setUp(self):
        self.streams = [
            _stream(DATE_STREAM_ID, 'events', [('id', 'integer'), ('happened_on', 'date')]),
            _stream(OTHER_STREAM_ID, 'orders', [('id', 'integer')]),
        ]
        self.extracted = datetime(2020, 1, 1, tzinfo=pytz.UTC)

    def test_infinite_dates_do_not_stall_log_based_sync(self):
        cases = [
            ('insert', 'infinity'),
            ('insert', '-infinity'),
            ('update', 'infinity'),
            ('update', '-infinity'),
            ('delete', 'infinity'),
            ('delete', '-infinity'),
        ]
        for kind, infinite_date in cases:
            with self.subTest(kind=kind, infinite_date=infinite_date):
                self._assert_sync_continues(kind, infinite_date)

    def _assert_sync_continues(self, kind, infinite_date):
        state = _state()
        state = logical_replication.consume_message(
            self.streams,
            state,
            _date_change(kind, infinite_date, BAD_LSN),
            self.extracted,
            {},
        )
        self.assertGreaterEqual(
            singer.get_bookmark(state, DATE_STREAM_ID, 'lsn'),
            BAD_LSN,
        )

        state = logical_replication.consume_message(
            self.streams,
            state,
            _date_change('insert', '2020-05-01', LATER_SAME_STREAM_LSN),
            self.extracted,
            {},
        )
        self.assertGreaterEqual(
            singer.get_bookmark(state, DATE_STREAM_ID, 'lsn'),
            LATER_SAME_STREAM_LSN,
        )

        state = logical_replication.consume_message(
            self.streams,
            state,
            _wal_message(
                'insert',
                'orders',
                OTHER_STREAM_LSN,
                columnnames=['id'],
                columnvalues=[7],
            ),
            self.extracted,
            {},
        )
        self.assertGreaterEqual(
            singer.get_bookmark(state, OTHER_STREAM_ID, 'lsn'),
            OTHER_STREAM_LSN,
        )
        self.assertGreater(
            singer.get_bookmark(state, OTHER_STREAM_ID, 'lsn'),
            PRIOR_LSN,
        )
