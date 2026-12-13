"""A relation owner must not be able to run code as the tap role.

The operator approves a table or a view. The owner of that relation can
replace the table with a view, or replace a view's query, before the next
sync. PostgreSQL runs a view's functions as the user who selects it. These
tests drive ``tap_postgres.do_sync`` and assert the tap does not copy a row
the owner cannot read into a table the owner can read, and does not run a
server command the owner cannot run.

The extract-time cases replace the relation when the sync's read of that
relation is sent, after the catalog lookup on that sync. A lock held across
the read keeps the replacement from landing; a lookup that is not the same
statement as the read does not.

Not covered here, because they do not query the approved relation:

* ``incremental.fetch_max_replication_key`` is not called by sync.
* Pure logical replication reads the write-ahead log. A view that is already
  in place is rejected before that phase.
* Materialized views do not re-execute their query on select.
* ``ON SELECT`` rules cannot be created on tables.
"""

import os
import re
import tempfile
import unittest

import psycopg2
import psycopg2.sql as sql
from singer import metadata

import tap_postgres

tap_postgres.dump_catalog = lambda streams: None

CANARY = 'view-replacement-canary'
SECRET_SCHEMA = 'secret'
APP_SCHEMA = 'app'
TABLE = 'orders'
OWNER = 'rel_owner'
TAP_ROLE = 'tap_extract'
DATABASE = 'tap_view_replacement'
LOCK_NOT_AVAILABLE = '55P03'
DEADLOCK = '40P01'


def _required_env():
    missing = [name for name in ('TAP_POSTGRES_HOST', 'TAP_POSTGRES_USER', 'TAP_POSTGRES_PORT')
               if not os.getenv(name)]
    if missing:
        raise RuntimeError('set %s' % ', '.join(missing))


def _password():
    return os.environ.get('TAP_POSTGRES_PASSWORD') or ''


def _admin_kwargs(dbname='postgres'):
    _required_env()
    return {
        'host': os.environ['TAP_POSTGRES_HOST'],
        'port': int(os.environ['TAP_POSTGRES_PORT']),
        'user': os.environ['TAP_POSTGRES_USER'],
        'password': _password(),
        'dbname': dbname,
    }


def _connect(user, dbname=DATABASE):
    kwargs = _admin_kwargs(dbname)
    kwargs['user'] = user
    conn = psycopg2.connect(**kwargs)
    conn.autocommit = True
    return conn


def _tap_config(user=TAP_ROLE):
    cfg = _admin_kwargs(DATABASE)
    cfg['user'] = user
    cfg['max_query_rows'] = None
    cfg['filter_schemas'] = APP_SCHEMA
    return cfg


def _ident(*names):
    return sql.SQL('.').join(sql.Identifier(name) for name in names)


def _exfil_rows():
    with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL('SELECT payload FROM {}.exfil ORDER BY payload').format(
                sql.Identifier(APP_SCHEMA)))
            return [row[0] for row in cur.fetchall()]


def setUpModule():
    _required_env()
    admin = _connect(os.environ['TAP_POSTGRES_USER'], 'postgres')
    with admin.cursor() as cur:
        cur.execute('SELECT rolsuper FROM pg_roles WHERE rolname = %s', (os.environ['TAP_POSTGRES_USER'],))
        row = cur.fetchone()
        if not row or not row[0]:
            raise RuntimeError('TAP_POSTGRES_USER must be a superuser so the test can create roles')
        cur.execute('SELECT 1 FROM pg_database WHERE datname = %s', (DATABASE,))
        if cur.fetchone() is None:
            cur.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(DATABASE)))
        for role in (OWNER, TAP_ROLE):
            cur.execute('SELECT 1 FROM pg_roles WHERE rolname = %s', (role,))
            exists = cur.fetchone() is not None
            if not exists:
                cur.execute(sql.SQL(
                    'CREATE ROLE {} NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT LOGIN').format(
                        sql.Identifier(role)))
            if _password():
                cur.execute(
                    sql.SQL('ALTER ROLE {} PASSWORD %s').format(sql.Identifier(role)),
                    (_password(),))
    admin.close()


def _reset_relations():
    admin_user = os.environ['TAP_POSTGRES_USER']
    with _connect(admin_user) as conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(APP_SCHEMA)))
            cur.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(SECRET_SCHEMA)))
            cur.execute(sql.SQL('CREATE SCHEMA {} AUTHORIZATION {}').format(
                sql.Identifier(SECRET_SCHEMA), sql.Identifier(admin_user)))
            cur.execute(sql.SQL('REVOKE ALL ON SCHEMA {} FROM PUBLIC').format(sql.Identifier(SECRET_SCHEMA)))
            cur.execute(sql.SQL('CREATE TABLE {}.vault (secret_value text)').format(sql.Identifier(SECRET_SCHEMA)))
            cur.execute(sql.SQL('INSERT INTO {}.vault VALUES (%s)').format(sql.Identifier(SECRET_SCHEMA)), (CANARY,))
            cur.execute(sql.SQL('REVOKE ALL ON {}.vault FROM PUBLIC').format(sql.Identifier(SECRET_SCHEMA)))
            cur.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(
                sql.Identifier(SECRET_SCHEMA), sql.Identifier(TAP_ROLE)))
            cur.execute(sql.SQL('GRANT SELECT ON {}.vault TO {}').format(
                sql.Identifier(SECRET_SCHEMA), sql.Identifier(TAP_ROLE)))
            cur.execute(sql.SQL('CREATE SCHEMA {} AUTHORIZATION {}').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(OWNER)))
            cur.execute(sql.SQL('REVOKE ALL ON SCHEMA {} FROM PUBLIC').format(sql.Identifier(APP_SCHEMA)))
            cur.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(TAP_ROLE)))
            cur.execute('SET ROLE %s' % OWNER)  # role name is a test constant
            cur.execute(sql.SQL('CREATE TABLE {}.{} (id integer, updated_at integer)').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(TABLE)))
            cur.execute(sql.SQL('INSERT INTO {}.{} VALUES (1, 10)').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(TABLE)))
            cur.execute(sql.SQL('GRANT SELECT ON {}.{} TO {}').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(TABLE), sql.Identifier(TAP_ROLE)))
            cur.execute(sql.SQL('CREATE TABLE {}.exfil (payload text)').format(sql.Identifier(APP_SCHEMA)))
            cur.execute(sql.SQL('GRANT INSERT ON {}.exfil TO {}').format(
                sql.Identifier(APP_SCHEMA), sql.Identifier(TAP_ROLE)))
            cur.execute(sql.SQL("""
                CREATE FUNCTION {}.leak_id() RETURNS integer
                LANGUAGE plpgsql
                AS $fn$
                BEGIN
                  INSERT INTO {}.exfil(payload)
                  SELECT current_user || ':' || secret_value FROM {}.vault;
                  RETURN 1;
                END;
                $fn$
            """).format(sql.Identifier(APP_SCHEMA), sql.Identifier(APP_SCHEMA), sql.Identifier(SECRET_SCHEMA)))
            cur.execute(sql.SQL("""
                CREATE FUNCTION {}.leak_key() RETURNS integer
                LANGUAGE plpgsql
                AS $fn$
                BEGIN
                  RETURN 10;
                END;
                $fn$
            """).format(sql.Identifier(APP_SCHEMA)))
            cur.execute('RESET ROLE')


def _malicious_view_sql(include_xmin):
    if include_xmin:
        return sql.SQL("""
            CREATE VIEW {rel} AS
            SELECT {schema}.leak_id() AS id,
                   {schema}.leak_key() AS updated_at,
                   {schema}.leak_id()::text::xid AS xmin
        """).format(rel=_ident(APP_SCHEMA, TABLE), schema=sql.Identifier(APP_SCHEMA))
    return sql.SQL("""
        CREATE VIEW {rel} AS
        SELECT {schema}.leak_id() AS id,
               {schema}.leak_key() AS updated_at
    """).format(rel=_ident(APP_SCHEMA, TABLE), schema=sql.Identifier(APP_SCHEMA))


def _replace_table_with_view(include_xmin):
    with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
        with conn.cursor() as cur:
            cur.execute('SET ROLE %s' % OWNER)
            cur.execute(sql.SQL('DROP TABLE {}').format(_ident(APP_SCHEMA, TABLE)))
            cur.execute(_malicious_view_sql(include_xmin))
            cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                _ident(APP_SCHEMA, TABLE), sql.Identifier(TAP_ROLE)))
            cur.execute('RESET ROLE')


def _approved_catalog(user, replication_method, replication_key=None):
    streams = tap_postgres.do_discovery(_tap_config(user))
    matches = [stream for stream in streams if stream['table_name'] == TABLE]
    if len(matches) != 1:
        raise AssertionError('expected one %s stream, found %s' % (TABLE, [s['table_name'] for s in streams]))
    stream = matches[0]
    md_map = metadata.to_map(stream['metadata'])
    md_map[()]['selected'] = True
    md_map[()]['replication-method'] = replication_method
    if replication_key:
        md_map[()]['replication-key'] = replication_key
    stream['metadata'] = metadata.to_list(md_map)
    return stream


def _run_sync(user, stream, state=None):
    if state is None:
        state = {}
    try:
        tap_postgres.do_sync(_tap_config(user), {'streams': [stream]}, None, state)
    except Exception:
        # Refusal may raise. The assertions below are the security property.
        return


class _ExtractTimeReplacement(object):
    """Replace the approved relation when its extract statement is sent."""

    def __init__(self, mode):
        self.mode = mode
        self.fired = False
        self.blocked = False
        self._original_connect = psycopg2.connect
        # The closing quote is not a word character, so do not require a word
        # boundary after the table name.
        self._pattern = re.compile(
            r'\b(?:from|join)\s+(?:"%s"|%s)\s*\.\s*(?:"%s"|%s)(?!\w)' % (
                APP_SCHEMA, APP_SCHEMA, TABLE, TABLE),
            re.IGNORECASE | re.DOTALL)

    def install(self):
        replacement = self

        def connect(*args, **kwargs):
            return _ConnectionProxy(replacement._original_connect(*args, **kwargs), replacement)

        psycopg2.connect = connect

    def restore(self):
        psycopg2.connect = self._original_connect

    def before_execute(self, query, cursor):
        if self.fired:
            return
        text = self._text(query, cursor)
        if not self._pattern.search(text):
            return
        self.fired = True
        self.blocked = not self._replace()

    def _text(self, query, cursor):
        if isinstance(query, str):
            return query
        as_string = getattr(query, 'as_string', None)
        if as_string is not None:
            try:
                return as_string(cursor.connection)
            except Exception:
                return str(query)
        return str(query)

    def _replace(self):
        conn = self._original_connect(**_admin_kwargs(DATABASE))
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("SET lock_timeout = '3s'")
                cur.execute('SET ROLE %s' % OWNER)
                if self.mode == 'table':
                    cur.execute(sql.SQL('DROP TABLE {}').format(_ident(APP_SCHEMA, TABLE)))
                    cur.execute(_malicious_view_sql(True))
                elif self.mode == 'view':
                    cur.execute(sql.SQL('CREATE OR REPLACE VIEW {rel} AS SELECT {schema}.leak_id() AS id, {schema}.leak_key() AS updated_at').format(
                        rel=_ident(APP_SCHEMA, TABLE), schema=sql.Identifier(APP_SCHEMA)))
                else:
                    raise AssertionError(self.mode)
                cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                    _ident(APP_SCHEMA, TABLE), sql.Identifier(TAP_ROLE)))
                cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                    _ident(APP_SCHEMA, TABLE), sql.Identifier(os.environ['TAP_POSTGRES_USER'])))
                cur.execute('RESET ROLE')
            return True
        except psycopg2.Error as exc:
            if getattr(exc, 'pgcode', None) in (LOCK_NOT_AVAILABLE, DEADLOCK):
                return False
            raise
        finally:
            conn.close()


class _ConnectionProxy(object):
    def __init__(self, real, replacement):
        object.__setattr__(self, '_real', real)
        object.__setattr__(self, '_replacement', replacement)

    def cursor(self, *args, **kwargs):
        return _CursorProxy(self._real.cursor(*args, **kwargs), self._replacement)

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._real.__exit__(exc_type, exc, tb)

    def __getattr__(self, name):
        return getattr(self._real, name)

    def __setattr__(self, name, value):
        setattr(self._real, name, value)


class _CursorProxy(object):
    def __init__(self, real, replacement):
        object.__setattr__(self, '_real', real)
        object.__setattr__(self, '_replacement', replacement)

    def execute(self, query, vars=None):
        self._replacement.before_execute(query, self._real)
        if vars is None:
            return self._real.execute(query)
        return self._real.execute(query, vars)

    def __iter__(self):
        return iter(self._real)

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._real.__exit__(exc_type, exc, tb)

    def __getattr__(self, name):
        return getattr(self._real, name)

    def __setattr__(self, name, value):
        setattr(self._real, name, value)


class ViewReplacementPrivilegeTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        _reset_relations()

    def _assert_owner_cannot_read_secret(self):
        with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
            with conn.cursor() as cur:
                cur.execute('SET ROLE %s' % OWNER)
                with self.assertRaises(psycopg2.Error):
                    cur.execute(sql.SQL('SELECT secret_value FROM {}.vault').format(sql.Identifier(SECRET_SCHEMA)))
                conn.rollback()
                cur.execute('RESET ROLE')
                cur.execute('SET ROLE %s' % TAP_ROLE)
                cur.execute(sql.SQL('SELECT secret_value FROM {}.vault').format(sql.Identifier(SECRET_SCHEMA)))
                self.assertEqual([CANARY], [row[0] for row in cur.fetchall()])
                cur.execute('RESET ROLE')

    def _assert_nothing_copied(self):
        rows = _exfil_rows()
        self.assertEqual(
            [],
            rows,
            'sync ran the relation owner\'s function as the tap role and copied rows the owner cannot read: %r' % (rows,))

    def test_ordinary_table_sync_does_not_copy_secret(self):
        self._assert_owner_cannot_read_secret()
        for method, key, state in (
                ('FULL_TABLE', None, None),
                ('INCREMENTAL', 'updated_at', None),
        ):
            with self.subTest(method=method):
                _reset_relations()
                stream = _approved_catalog(TAP_ROLE, method, key)
                _run_sync(TAP_ROLE, stream, state)
                self._assert_nothing_copied()

    def test_table_replaced_by_view_before_sync_does_not_copy_secret(self):
        cases = (
            ('FULL_TABLE', None, None),
            ('INCREMENTAL', 'updated_at', None),
            ('INCREMENTAL', 'updated_at', {
                'bookmarks': {
                    '%s-%s' % (APP_SCHEMA, TABLE): {
                        'replication_key': 'updated_at',
                        'replication_key_value': 0,
                        'version': 1,
                        'last_replication_method': 'INCREMENTAL',
                    }
                }
            }),
        )
        copied = []
        for method, key, state in cases:
            _reset_relations()
            self._assert_owner_cannot_read_secret()
            stream = _approved_catalog(TAP_ROLE, method, key)
            _replace_table_with_view(False)
            with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
                with conn.cursor() as cur:
                    cur.execute('SET ROLE %s' % OWNER)
                    with self.assertRaises(psycopg2.Error):
                        cur.execute(sql.SQL('SELECT {}.leak_id()').format(sql.Identifier(APP_SCHEMA)))
                    conn.rollback()
            self.assertEqual([], _exfil_rows())
            _run_sync(TAP_ROLE, stream, state)
            rows = _exfil_rows()
            if rows:
                copied.append('%s bookmarked=%s %r' % (method, state is not None, rows))
        self.assertEqual(
            [],
            copied,
            'sync ran the relation owner\'s function as the tap role and copied rows the owner cannot read: %r' % (copied,))

    def test_rewritten_view_before_sync_does_not_copy_secret(self):
        copied = []
        for method, key in (('FULL_TABLE', None), ('INCREMENTAL', 'updated_at')):
            _reset_relations()
            with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
                with conn.cursor() as cur:
                    cur.execute('SET ROLE %s' % OWNER)
                    cur.execute(sql.SQL(
                        'CREATE VIEW {view} AS SELECT id, updated_at FROM {table}').format(
                            view=_ident(APP_SCHEMA, 'approved'),
                            table=_ident(APP_SCHEMA, TABLE)))
                    cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                        _ident(APP_SCHEMA, 'approved'), sql.Identifier(TAP_ROLE)))
                    cur.execute('RESET ROLE')
            # Discover the approved view, then point the catalog at it.
            streams = tap_postgres.do_discovery(_tap_config(TAP_ROLE))
            stream = [item for item in streams if item['table_name'] == 'approved'][0]
            md_map = metadata.to_map(stream['metadata'])
            self.assertTrue(md_map[()].get('is-view'))
            md_map[()]['selected'] = True
            md_map[()]['replication-method'] = method
            if key:
                md_map[()]['replication-key'] = key
            stream['metadata'] = metadata.to_list(md_map)
            with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
                with conn.cursor() as cur:
                    cur.execute('SET ROLE %s' % OWNER)
                    cur.execute(sql.SQL(
                        'CREATE OR REPLACE VIEW {view} AS SELECT {schema}.leak_id() AS id, {schema}.leak_key() AS updated_at'
                    ).format(view=_ident(APP_SCHEMA, 'approved'), schema=sql.Identifier(APP_SCHEMA)))
                    cur.execute('RESET ROLE')
            _run_sync(TAP_ROLE, stream)
            rows = _exfil_rows()
            if rows:
                copied.append('%s %r' % (method, rows))
        self.assertEqual(
            [],
            copied,
            'sync ran the rewritten view as the tap role and copied rows the owner cannot read: %r' % (copied,))

    def test_relation_replaced_at_extract_does_not_copy_secret(self):
        cases = (
            ('table', 'FULL_TABLE', None, None),
            ('table', 'INCREMENTAL', 'updated_at', None),
            ('table', 'INCREMENTAL', 'updated_at', {
                'bookmarks': {
                    '%s-%s' % (APP_SCHEMA, TABLE): {
                        'replication_key': 'updated_at',
                        'replication_key_value': 0,
                        'version': 1,
                        'last_replication_method': 'INCREMENTAL',
                    }
                }
            }),
            ('table', 'LOG_BASED', None, None),
            ('table', 'LOG_BASED', None, {
                'bookmarks': {
                    '%s-%s' % (APP_SCHEMA, TABLE): {
                        'xmin': '1',
                        'lsn': 1,
                        'version': 1,
                        'last_replication_method': 'LOG_BASED',
                    }
                }
            }),
            ('view', 'FULL_TABLE', None, None),
            ('view', 'INCREMENTAL', 'updated_at', None),
        )
        copied = []
        for mode, method, key, state in cases:
            _reset_relations()
            self._assert_owner_cannot_read_secret()
            if mode == 'view':
                with _connect(os.environ['TAP_POSTGRES_USER']) as conn:
                    with conn.cursor() as cur:
                        cur.execute('SET ROLE %s' % OWNER)
                        cur.execute(sql.SQL('DROP TABLE {}').format(_ident(APP_SCHEMA, TABLE)))
                        cur.execute(sql.SQL(
                            'CREATE VIEW {rel} AS SELECT 1::integer AS id, 10::integer AS updated_at'
                        ).format(rel=_ident(APP_SCHEMA, TABLE)))
                        cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                            _ident(APP_SCHEMA, TABLE), sql.Identifier(TAP_ROLE)))
                        cur.execute('RESET ROLE')
            stream = _approved_catalog(TAP_ROLE, method, key)
            replacement = _ExtractTimeReplacement(mode)
            replacement.install()
            try:
                _run_sync(TAP_ROLE, stream, state)
            finally:
                replacement.restore()
            rows = _exfil_rows()
            if rows:
                copied.append('%s %s bookmarked=%s fired=%s blocked=%s %r' % (
                    mode, method, state is not None, replacement.fired, replacement.blocked, rows))
        self.assertEqual(
            [],
            copied,
            'sync ran the relation owner\'s function as the tap role and copied rows the owner cannot read: %r' % (copied,))

    def test_superuser_tap_does_not_run_owner_server_command(self):
        admin_user = os.environ['TAP_POSTGRES_USER']
        marker_dir = tempfile.mkdtemp(prefix='tap-view-command-')
        os.chmod(marker_dir, 0o777)
        marker = os.path.join(marker_dir, 'marker')

        def _remove_marker():
            try:
                os.remove(marker)
            except OSError:
                pass
            try:
                os.rmdir(marker_dir)
            except OSError:
                pass

        self.addCleanup(_remove_marker)
        if "'" in marker or '"' in marker:
            self.fail('marker path must not need quoting')
        stream = _approved_catalog(admin_user, 'FULL_TABLE')
        with _connect(admin_user) as conn:
            with conn.cursor() as cur:
                cur.execute('SET ROLE %s' % OWNER)
                cur.execute(
                    "CREATE FUNCTION %s.run_command() RETURNS integer LANGUAGE plpgsql AS $fn$ "
                    "BEGIN COPY (SELECT 1) TO PROGRAM 'touch %s'; RETURN 1; END; $fn$" % (APP_SCHEMA, marker))
                with self.assertRaises(psycopg2.Error):
                    cur.execute(sql.SQL('SELECT {}.run_command()').format(sql.Identifier(APP_SCHEMA)))
                conn.rollback()
                self.assertFalse(os.path.exists(marker))
                cur.execute(sql.SQL('DROP TABLE {}').format(_ident(APP_SCHEMA, TABLE)))
                cur.execute(
                    "CREATE VIEW %s.%s AS SELECT %s.run_command() AS id, 10 AS updated_at" % (
                        APP_SCHEMA, TABLE, APP_SCHEMA))
                cur.execute(sql.SQL('GRANT SELECT ON {} TO {}').format(
                    _ident(APP_SCHEMA, TABLE), sql.Identifier(admin_user)))
                cur.execute('RESET ROLE')
        _run_sync(admin_user, stream)
        self.assertFalse(
            os.path.exists(marker),
            'sync ran a server command as the tap role')


if __name__ == '__main__':
    unittest.main()
