"""Distinct Postgres tables must stay distinct Singer streams.

A schema and table whose names meet at a hyphen, such as "shop-eu"."orders"
and shop."eu-orders", are different relations. A role that can create a table
in only one of those schemas must not be able to have that table's rows, or a
full-refresh activate-version, published as the other relation's stream.
"""

import copy
import json
import unittest
from collections import namedtuple

import psycopg2
import singer
from singer import metadata

import tap_postgres
import tap_postgres.db as post_db
import tap_postgres.sync_strategies.common as sync_common
from tap_postgres.stream_utils import refresh_streams_schema
from tap_postgres.sync_strategies import logical_replication

from tests.utils import (
    get_test_connection,
    get_test_connection_config,
    select_all_of_stream,
    set_replication_method_for_stream,
)


DB = 'tap_postgres_test'
VICTIM_ROW = 'victim-row'
ATTACKER_ROW = 'attacker-row'
LEDGER_ROW = 'ledger-row'
VIEW_ROW = 'view-row'
SLOT = 'stream_collision_probe'
WalMessage = namedtuple('WalMessage', ['payload', 'data_start'])


def _conn_config():
    config = get_test_connection_config(DB)
    # main() always supplies this optional key; incremental sync reads it.
    config['max_query_rows'] = None
    return config


def _root_metadata(stream):
    return metadata.to_map(stream['metadata']).get((), {})


def _qualified(stream):
    return (_root_metadata(stream).get('schema-name'), stream.get('table_name'))


def _published_name(stream):
    return post_db.calculate_destination_stream_name(
        stream, metadata.to_map(stream['metadata']))


def _find(streams, schema_name, table_name):
    matches = [s for s in streams if _qualified(s) == (schema_name, table_name)]
    return matches[0] if matches else None


def _prepare(stream, method, replication_key=None):
    prepared = set_replication_method_for_stream(
        select_all_of_stream(copy.deepcopy(stream)), method)
    if replication_key:
        md_map = metadata.to_map(prepared['metadata'])
        md_map[()]['replication-key'] = replication_key
        prepared['metadata'] = metadata.to_list(md_map)
    return prepared


def _parse_change(payload):
    try:
        parsed = json.loads(str(payload).lstrip(','))
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, dict) or 'kind' not in parsed:
        return None
    return parsed


class TestCollidingStreamNames(unittest.TestCase):
    """Security property: colliding hyphenated names do not share a stream."""

    @classmethod
    def setUpClass(cls):
        conn = get_test_connection(DB)
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("DROP SCHEMA IF EXISTS shop CASCADE")
                cur.execute('DROP SCHEMA IF EXISTS "shop-eu" CASCADE')
                cur.execute("DROP SCHEMA IF EXISTS ledger CASCADE")
                cur.execute('DROP SCHEMA IF EXISTS "ledger-eu" CASCADE')
                cur.execute("""
                    DO $$ BEGIN
                        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_writer') THEN
                            DROP OWNED BY shop_writer;
                            DROP ROLE shop_writer;
                        END IF;
                    END $$;
                """)

                cur.execute('CREATE SCHEMA "shop-eu"')
                cur.execute("CREATE SCHEMA shop")
                cur.execute('CREATE SCHEMA "ledger-eu"')
                cur.execute("CREATE SCHEMA ledger")
                cur.execute(
                    'CREATE TABLE "shop-eu".orders (id integer PRIMARY KEY, note text)')
                cur.execute(
                    'INSERT INTO "shop-eu".orders (id, note) VALUES (%s, %s)',
                    (1, VICTIM_ROW))
                cur.execute(
                    'CREATE TABLE "ledger-eu".entries (id integer PRIMARY KEY, note text)')
                cur.execute(
                    'INSERT INTO "ledger-eu".entries (id, note) VALUES (%s, %s)',
                    (1, LEDGER_ROW))
                cur.execute(
                    'CREATE TABLE ledger.src (id integer PRIMARY KEY, note text)')
                cur.execute(
                    'INSERT INTO ledger.src (id, note) VALUES (%s, %s)',
                    (3, VIEW_ROW))
                cur.execute(
                    'CREATE VIEW ledger."eu-entries" AS '
                    'SELECT id, note FROM ledger.src')

                cur.execute("REVOKE ALL ON SCHEMA \"shop-eu\" FROM PUBLIC")
                cur.execute('REVOKE ALL ON TABLE "shop-eu".orders FROM PUBLIC')
                cur.execute("CREATE ROLE shop_writer NOLOGIN")
                cur.execute("GRANT USAGE, CREATE ON SCHEMA shop TO shop_writer")
                cur.execute("SET ROLE shop_writer")
                try:
                    cur.execute(
                        'CREATE TABLE shop."eu-orders" (id integer PRIMARY KEY, note text)')
                    cur.execute(
                        'INSERT INTO shop."eu-orders" (id, note) VALUES (%s, %s)',
                        (7, ATTACKER_ROW))
                    with cls._assert_denied(cur):
                        cur.execute(
                            'INSERT INTO "shop-eu".orders (id, note) VALUES (%s, %s)',
                            (99, 'denied-write'))
                finally:
                    cur.execute("RESET ROLE")
        finally:
            conn.close()

    @classmethod
    def _assert_denied(cls, cur):
        """Context manager so the class setup can require a privilege error."""
        return _Denied(cur)

    @classmethod
    def tearDownClass(cls):
        conn = get_test_connection(DB)
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_drop_replication_slot(%s) "
                    "FROM pg_replication_slots WHERE slot_name = %s",
                    (SLOT, SLOT))
                cur.execute("DROP SCHEMA IF EXISTS shop CASCADE")
                cur.execute('DROP SCHEMA IF EXISTS "shop-eu" CASCADE')
                cur.execute("DROP SCHEMA IF EXISTS ledger CASCADE")
                cur.execute('DROP SCHEMA IF EXISTS "ledger-eu" CASCADE')
                cur.execute("""
                    DO $$ BEGIN
                        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_writer') THEN
                            DROP OWNED BY shop_writer;
                            DROP ROLE shop_writer;
                        END IF;
                    END $$;
                """)
        finally:
            conn.close()

    def setUp(self):
        self.messages = []
        self._write_message = singer.write_message
        self._write_schema = sync_common.write_schema_message
        self._dump_catalog = tap_postgres.dump_catalog
        singer.write_message = self.messages.append
        sync_common.write_schema_message = self.messages.append
        tap_postgres.dump_catalog = lambda catalog: None

    def tearDown(self):
        singer.write_message = self._write_message
        sync_common.write_schema_message = self._write_schema
        tap_postgres.dump_catalog = self._dump_catalog

    def _discover(self):
        self.messages.clear()
        return tap_postgres.do_discovery(_conn_config())

    def _require_victim(self, streams):
        victim = _find(streams, 'shop-eu', 'orders')
        self.assertIsNotNone(
            victim,
            'the already-replicated shop-eu.orders table must remain discoverable')
        return victim

    def _assert_pair_distinct(self, streams, victim_schema, victim_table,
                              attacker_schema, attacker_table):
        victim = _find(streams, victim_schema, victim_table)
        attacker = _find(streams, attacker_schema, attacker_table)
        self.assertIsNotNone(victim)
        if attacker is None:
            return None
        self.assertNotEqual(
            victim['tap_stream_id'], attacker['tap_stream_id'],
            'different relations produced one tap stream id')
        self.assertNotEqual(
            _published_name(victim), _published_name(attacker),
            'different relations were published as one Singer stream')
        return attacker

    def _assert_rows_stay_on_their_stream(self, victim, attacker, marker):
        victim_name = _published_name(victim)
        attacker_name = _published_name(attacker)
        victim_id = victim['tap_stream_id']
        attacker_id = attacker['tap_stream_id']
        records = [m for m in self.messages if isinstance(m, singer.RecordMessage)]
        versions = [m for m in self.messages if isinstance(m, singer.ActivateVersionMessage)]
        schemas = [m for m in self.messages
                   if isinstance(m, dict) and m.get('type') == 'SCHEMA']
        states = [m for m in self.messages if isinstance(m, singer.StateMessage)]

        self.assertTrue(
            any(m.record.get('note') == marker for m in records),
            'rows from the newly created relation were not replicated')
        for message in records:
            if message.record.get('note') == marker:
                self.assertNotEqual(message.stream, victim_name)
                self.assertEqual(message.stream, attacker_name)
            self.assertNotEqual(message.record.get('note'), VICTIM_ROW)
        for message in versions + schemas:
            stream_name = message.stream if not isinstance(message, dict) else message['stream']
            self.assertNotEqual(stream_name, victim_name)
            self.assertEqual(stream_name, attacker_name)
        self.assertTrue(states)
        bookmarks = states[-1].value.get('bookmarks', {})
        self.assertNotIn(victim_id, bookmarks)
        self.assertIn(attacker_id, bookmarks)

    def test_discovery_keeps_hyphenated_relations_distinct(self):
        streams = self._discover()
        self._require_victim(streams)
        self._assert_pair_distinct(streams, 'shop-eu', 'orders', 'shop', 'eu-orders')
        self._assert_pair_distinct(
            streams, 'ledger-eu', 'entries', 'ledger', 'eu-entries')

    def test_full_table_sync_does_not_publish_created_table_as_the_other_stream(self):
        streams = self._discover()
        victim = self._require_victim(streams)
        attacker = _find(streams, 'shop', 'eu-orders')
        if attacker is None:
            return

        self.messages.clear()
        tap_postgres.do_sync(
            _conn_config(),
            {'streams': [_prepare(attacker, 'FULL_TABLE')]},
            'FULL_TABLE',
            {})
        self._assert_rows_stay_on_their_stream(victim, attacker, ATTACKER_ROW)

    def test_incremental_sync_does_not_publish_created_table_as_the_other_stream(self):
        streams = self._discover()
        victim = self._require_victim(streams)
        attacker = _find(streams, 'shop', 'eu-orders')
        if attacker is None:
            return

        self.messages.clear()
        tap_postgres.do_sync(
            _conn_config(),
            {'streams': [_prepare(attacker, 'INCREMENTAL', replication_key='id')]},
            'INCREMENTAL',
            {})
        self._assert_rows_stay_on_their_stream(victim, attacker, ATTACKER_ROW)

    def test_log_based_initial_sync_does_not_publish_created_table_as_the_other_stream(self):
        streams = self._discover()
        victim = self._require_victim(streams)
        attacker = _find(streams, 'shop', 'eu-orders')
        if attacker is None:
            return

        self.messages.clear()
        tap_postgres.do_sync(
            _conn_config(),
            {'streams': [_prepare(attacker, 'LOG_BASED')]},
            'LOG_BASED',
            {})
        self._assert_rows_stay_on_their_stream(victim, attacker, ATTACKER_ROW)

    def test_view_full_sync_does_not_publish_created_view_as_the_other_stream(self):
        streams = self._discover()
        victim = _find(streams, 'ledger-eu', 'entries')
        self.assertIsNotNone(victim)
        attacker = _find(streams, 'ledger', 'eu-entries')
        if attacker is None:
            return
        self.assertTrue(_root_metadata(attacker).get('is-view'))

        self.messages.clear()
        tap_postgres.do_sync(
            _conn_config(),
            {'streams': [_prepare(attacker, 'FULL_TABLE')]},
            'FULL_TABLE',
            {})
        records = [m for m in self.messages if isinstance(m, singer.RecordMessage)]
        versions = [m for m in self.messages if isinstance(m, singer.ActivateVersionMessage)]
        self.assertTrue(any(m.record.get('note') == VIEW_ROW for m in records))
        victim_name = _published_name(victim)
        attacker_name = _published_name(attacker)
        for message in records:
            if message.record.get('note') == VIEW_ROW:
                self.assertNotEqual(message.stream, victim_name)
                self.assertEqual(message.stream, attacker_name)
        for message in versions:
            self.assertNotEqual(message.stream, victim_name)
            self.assertEqual(message.stream, attacker_name)

    def test_schema_refresh_keeps_each_relation_bound_to_its_schema(self):
        streams = self._discover()
        victim = self._require_victim(streams)
        attacker = _find(streams, 'shop', 'eu-orders')
        if attacker is None:
            return
        selected = [
            _prepare(victim, 'FULL_TABLE'),
            _prepare(attacker, 'FULL_TABLE'),
        ]
        refresh_streams_schema(_conn_config(), selected)
        rebound = {_qualified(stream): stream for stream in selected}
        self.assertIn(('shop-eu', 'orders'), rebound)
        self.assertIn(('shop', 'eu-orders'), rebound)
        self.assertEqual(
            _root_metadata(rebound[('shop-eu', 'orders')]).get('schema-name'),
            'shop-eu')
        self.assertEqual(
            _root_metadata(rebound[('shop', 'eu-orders')]).get('schema-name'),
            'shop')
        self.assertNotEqual(
            rebound[('shop-eu', 'orders')]['tap_stream_id'],
            rebound[('shop', 'eu-orders')]['tap_stream_id'])

    def test_logical_changes_for_both_tables_stay_on_their_own_streams(self):
        streams = self._discover()
        victim = self._require_victim(streams)
        attacker = _find(streams, 'shop', 'eu-orders')
        if attacker is None:
            return

        selected = [
            _prepare(victim, 'LOG_BASED'),
            _prepare(attacker, 'LOG_BASED'),
        ]
        table_filter = logical_replication.streams_to_wal2json_tables(selected)
        victim_name = _published_name(victim)
        attacker_name = _published_name(attacker)
        victim_lsn = 111
        state = {'bookmarks': {
            victim['tap_stream_id']: {
                'version': 1,
                'lsn': victim_lsn,
                'last_replication_method': 'LOG_BASED',
            },
        }}
        if attacker['tap_stream_id'] not in state['bookmarks']:
            state['bookmarks'][attacker['tap_stream_id']] = {
                'version': 2,
                'lsn': 222,
                'last_replication_method': 'LOG_BASED',
            }

        conn = get_test_connection(DB)
        try:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_drop_replication_slot(%s) "
                    "FROM pg_replication_slots WHERE slot_name = %s",
                    (SLOT, SLOT))
                cur.execute(
                    "SELECT pg_create_logical_replication_slot(%s, 'wal2json')",
                    (SLOT,))
                cur.execute(
                    'INSERT INTO "shop-eu".orders (id, note) VALUES (%s, %s)',
                    (2, VICTIM_ROW))
                cur.execute(
                    'INSERT INTO shop."eu-orders" (id, note) VALUES (%s, %s)',
                    (8, ATTACKER_ROW))
                cur.execute(
                    "SELECT lsn::text, data FROM pg_logical_slot_get_changes("
                    "%s, NULL, NULL, 'write-in-chunks', '1', 'add-tables', %s)",
                    (SLOT, table_filter))
                raw_changes = cur.fetchall()
                cur.execute("SELECT pg_drop_replication_slot(%s)", (SLOT,))
        finally:
            conn.close()

        changes = []
        for lsn, data in raw_changes:
            parsed = _parse_change(data)
            if parsed is not None:
                changes.append((lsn, data, parsed))

        self.assertTrue(any(
            parsed['schema'] == 'shop-eu' and parsed['table'] == 'orders'
            for _, _, parsed in changes))
        self.assertTrue(any(
            parsed['schema'] == 'shop' and parsed['table'] == 'eu-orders'
            for _, _, parsed in changes))

        self.messages.clear()
        for lsn, data, parsed in changes:
            if (parsed['schema'], parsed['table']) != ('shop', 'eu-orders'):
                continue
            state = logical_replication.consume_message(
                selected, state, WalMessage(payload=str(data), data_start=lsn),
                None, {})

        records = [m for m in self.messages if isinstance(m, singer.RecordMessage)]
        self.assertTrue(any(m.record.get('note') == ATTACKER_ROW for m in records))
        for message in records:
            if message.record.get('note') == ATTACKER_ROW:
                self.assertNotEqual(message.stream, victim_name)
                self.assertEqual(message.stream, attacker_name)
        self.assertEqual(
            state['bookmarks'][victim['tap_stream_id']].get('lsn'),
            victim_lsn)

        self.messages.clear()
        for lsn, data, parsed in changes:
            if (parsed['schema'], parsed['table']) != ('shop-eu', 'orders'):
                continue
            state = logical_replication.consume_message(
                selected, state, WalMessage(payload=str(data), data_start=lsn),
                None, {})
        victim_records = [m for m in self.messages if isinstance(m, singer.RecordMessage)]
        self.assertTrue(any(m.record.get('note') == VICTIM_ROW for m in victim_records))
        for message in victim_records:
            if message.record.get('note') == VICTIM_ROW:
                self.assertNotEqual(message.stream, attacker_name)
                self.assertEqual(message.stream, victim_name)


class _Denied:
    """Assert the next statement is rejected for the current role."""

    def __init__(self, cursor):
        self.cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if exc_type is None:
            raise AssertionError('a role without privileges wrote the other schema')
        if not issubclass(exc_type, psycopg2.Error) or exc.pgcode != '42501':
            return False
        return True
