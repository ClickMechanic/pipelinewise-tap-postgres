import copy
import datetime
import json
import decimal
import math
import pytz
import psycopg2
import psycopg2.extras
import singer

from typing import List
from dateutil.parser import parse

LOGGER = singer.get_logger('tap_postgres')

CURSOR_ITER_SIZE = 20000


# pylint: disable=invalid-name,missing-function-docstring
def calculate_destination_stream_name(stream, md_map):
    return "{}-{}".format(md_map.get((), {}).get('schema-name'), stream['stream'])


# from the postgres docs:
# Quoted identifiers can contain any character, except the character with code zero.
# (To include a double #quote, write two double quotes.)
def canonicalize_identifier(identifier):
    return identifier.replace('"', '""')


def fully_qualified_column_name(schema, table, column):
    return '"{}"."{}"."{}"'.format(canonicalize_identifier(schema),
                                   canonicalize_identifier(table),
                                   canonicalize_identifier(column))


def fully_qualified_table_name(schema, table):
    return '"{}"."{}"'.format(canonicalize_identifier(schema), canonicalize_identifier(table))


class RelationChangedError(Exception):
    """The relation selected for replication is no longer the one the catalog approved"""


# Views run their functions as the role that selects from them, so a view's identity covers
# its own definition and owner plus every relation and non-catalog function it reaches.
VIEW_FINGERPRINT_SQL = """
WITH RECURSIVE rels(oid) AS (
    SELECT %s::regclass::oid
    UNION
    SELECT d.refobjid
      FROM rels
      JOIN pg_rewrite r ON r.ev_class = rels.oid
      JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
     WHERE d.refclassid = 'pg_class'::regclass
),
rule_deps AS (
    SELECT d.refclassid, d.refobjid
      FROM rels
      JOIN pg_rewrite r ON r.ev_class = rels.oid
      JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
),
procs(oid) AS (
    SELECT refobjid FROM rule_deps WHERE refclassid = 'pg_proc'::regclass
    UNION
    SELECT o.oprcode::oid
      FROM rule_deps JOIN pg_operator o ON o.oid = rule_deps.refobjid
     WHERE rule_deps.refclassid = 'pg_operator'::regclass
)
SELECT md5(
    COALESCE((SELECT string_agg(concat_ws('|', c.oid, c.relkind, c.relowner, c.reloptions::text,
                                          CASE WHEN c.relkind IN ('v', 'm') THEN pg_get_viewdef(c.oid) END),
                                E'\\n' ORDER BY c.oid)
                FROM rels JOIN pg_class c ON c.oid = rels.oid), '')
    || E'\\n--\\n' ||
    COALESCE((SELECT string_agg(concat_ws('|', p.oid, p.proowner, p.prosecdef, p.proconfig::text,
                                          md5(p.prosrc), p.probin),
                                E'\\n' ORDER BY p.oid)
                FROM procs JOIN pg_proc p ON p.oid = procs.oid
               WHERE p.pronamespace <> 'pg_catalog'::regnamespace), ''))
"""


def view_fingerprint(cur, schema_name, table_name):
    """Identity of a view or materialized view, stable for as long as its definition is unchanged"""
    fq_table_name = fully_qualified_table_name(schema_name, table_name)
    # pg_get_viewdef qualifies names according to search_path; pin it so the text is comparable
    cur.execute("SELECT current_setting('search_path')")
    search_path = cur.fetchone()[0]
    cur.execute("SELECT set_config('search_path', 'pg_catalog', true)")
    try:
        cur.execute(VIEW_FINGERPRINT_SQL, (fq_table_name,))
        fingerprint = cur.fetchone()[0]
    finally:
        cur.execute("SELECT set_config('search_path', %s, true)", (search_path,))
    return fingerprint


def lock_approved_relation(conn, schema_name, table_name, md_map):
    """
    Locks the relation in the current transaction of conn and checks it is still the relation
    the catalog approved. The lock keeps it from being dropped or redefined until the
    transaction ends, so the extract query that follows on conn reads that same relation.
    Raises RelationChangedError when it has changed.
    """
    fq_table_name = fully_qualified_table_name(schema_name, table_name)
    approved_view = bool(md_map.get((), {}).get('is-view'))

    with conn.cursor() as cur:
        cur.execute("""SELECT c.relkind
                         FROM pg_class c
                         JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = %s AND c.relname = %s""", (schema_name, table_name))
        row = cur.fetchone()
        if row is None:
            raise RelationChangedError('{} no longer exists'.format(fq_table_name))

        if row[0] == 'm':
            # LOCK TABLE rejects materialized views. TABLESAMPLE is rejected for views during
            # parse analysis, before any view expansion, and otherwise holds ACCESS SHARE.
            cur.execute('SELECT 1 FROM {} TABLESAMPLE SYSTEM (0) LIMIT 0'.format(fq_table_name))
        else:
            cur.execute('LOCK TABLE {} IN ACCESS SHARE MODE'.format(fq_table_name))

        cur.execute('SELECT relkind FROM pg_class WHERE oid = %s::regclass', (fq_table_name,))
        relkind = cur.fetchone()[0]

        if not approved_view:
            if relkind not in ('r', 'p'):
                raise RelationChangedError(
                    '{} was approved as a table but is now relation kind {!r}. '
                    'Refusing to read it; re-run discovery and review it.'.format(fq_table_name, relkind))
            return

        approved_fingerprint = md_map.get((), {}).get('view-fingerprint')
        if not approved_fingerprint:
            raise RelationChangedError(
                '{} is a view but the catalog does not record its approved definition. '
                'Re-run discovery and review it.'.format(fq_table_name))

        if view_fingerprint(cur, schema_name, table_name) != approved_fingerprint:
            raise RelationChangedError(
                'The definition of view {} changed after it was approved. '
                'Refusing to read it; re-run discovery and review it.'.format(fq_table_name))


def open_connection(conn_config, logical_replication=False):
    cfg = {
        'application_name': 'pipelinewise',
        'host': conn_config['host'],
        'dbname': conn_config['dbname'],
        'user': conn_config['user'],
        'password': conn_config['password'],
        'port': conn_config['port'],
        'connect_timeout': 30
    }

    if conn_config.get('sslmode'):
        cfg['sslmode'] = conn_config['sslmode']

    if logical_replication:
        cfg['connection_factory'] = psycopg2.extras.LogicalReplicationConnection

    conn = psycopg2.connect(**cfg)

    return conn

def prepare_columns_for_select_sql(c, md_map):
    column_name = ' "{}" '.format(canonicalize_identifier(c))

    if ('properties', c) in md_map:
        sql_datatype = md_map[('properties', c)]['sql-datatype']
        if sql_datatype.startswith('timestamp') and not sql_datatype.endswith('[]'):
            return f'CASE ' \
                   f'WHEN {column_name} < \'0001-01-01 00:00:00.000\' ' \
                   f'OR {column_name} > \'9999-12-31 23:59:59.999\' THEN \'9999-12-31 23:59:59.999\' ' \
                   f'ELSE {column_name} ' \
                   f'END AS {column_name}'
    return column_name

def prepare_columns_sql(c):
    column_name = """ "{}" """.format(canonicalize_identifier(c))
    return column_name


def filter_dbs_sql_clause(sql, filter_dbs):
    in_clause = " AND datname in (" + ",".join(["'{}'".format(b.strip(' ')) for b in filter_dbs.split(',')]) + ")"
    return sql + in_clause


def filter_schemas_sql_clause(sql, filer_schemas):
    in_clause = " AND n.nspname in (" + ",".join(["'{}'".format(b.strip(' ')) for b in filer_schemas.split(',')]) + ")"
    return sql + in_clause


# pylint: disable=too-many-branches,too-many-nested-blocks,too-many-statements
def selected_value_to_singer_value_impl(elem, sql_datatype):
    sql_datatype = sql_datatype.replace('[]', '')
    if elem is None:
        cleaned_elem = elem
    elif sql_datatype == 'money':
        cleaned_elem = elem
    elif sql_datatype in ['json', 'jsonb']:
        cleaned_elem = json.loads(elem)
    elif sql_datatype == 'time with time zone':
        # time with time zone values will be converted to UTC and time zone dropped
        # Replace hour=24 with hour=0
        elem = str(elem)
        if elem.startswith('24'):
            elem = elem.replace('24', '00', 1)
        # convert to UTC
        elem = datetime.datetime.strptime(elem, '%H:%M:%S%z')
        if elem.utcoffset() != datetime.timedelta(seconds=0):
            LOGGER.warning('time with time zone values are converted to UTC')
        elem = elem.astimezone(pytz.utc)
        # drop time zone
        elem = str(elem.strftime('%H:%M:%S'))
        cleaned_elem = parse(elem).isoformat().split('T')[1]
    elif sql_datatype == 'time without time zone':
        # Replace hour=24 with hour=0
        elem = str(elem)
        if elem.startswith('24'):
            elem = elem.replace('24', '00', 1)
        cleaned_elem = parse(elem).isoformat().split('T')[1]
    elif isinstance(elem, datetime.datetime):
        if sql_datatype == 'timestamp with time zone':
            cleaned_elem = elem.isoformat()
        else:  # timestamp WITH OUT time zone
            cleaned_elem = elem.isoformat() + '+00:00'
    elif isinstance(elem, datetime.date):
        cleaned_elem = elem.isoformat() + 'T00:00:00+00:00'
    elif sql_datatype == 'bit':
        cleaned_elem = elem == '1'
    elif sql_datatype == 'boolean':
        cleaned_elem = elem
    elif isinstance(elem, int):
        cleaned_elem = elem
    elif isinstance(elem, datetime.time):
        cleaned_elem = str(elem)
    elif isinstance(elem, str):
        cleaned_elem = elem
    elif isinstance(elem, decimal.Decimal):
        # NB> We cast NaN's to NULL as wal2json does not support them and now we are at least consistent(ly wrong)
        if elem.is_nan():
            cleaned_elem = None
        else:
            cleaned_elem = elem
    elif isinstance(elem, float):
        # NB> We cast NaN's, +Inf, -Inf to NULL as wal2json does not support them and
        # now we are at least consistent(ly wrong)
        if math.isnan(elem):
            cleaned_elem = None
        elif math.isinf(elem):
            cleaned_elem = None
        else:
            cleaned_elem = elem
    elif isinstance(elem, dict):
        if sql_datatype == 'hstore':
            cleaned_elem = elem
        else:
            raise Exception("do not know how to marshall a dict if its not an hstore or json: {}".format(sql_datatype))
    else:
        raise Exception(
            "do not know how to marshall value of class( {} ) and sql_datatype ( {} )".format(elem.__class__,
                                                                                              sql_datatype))

    return cleaned_elem


def selected_array_to_singer_value(elem, sql_datatype):
    if isinstance(elem, list):
        return list(map(lambda elem: selected_array_to_singer_value(elem, sql_datatype), elem))

    return selected_value_to_singer_value_impl(elem, sql_datatype)


def selected_value_to_singer_value(elem, sql_datatype):
    # are we dealing with an array?
    if sql_datatype.find('[]') > 0:
        return list(map(lambda elem: selected_array_to_singer_value(elem, sql_datatype), (elem or [])))

    return selected_value_to_singer_value_impl(elem, sql_datatype)


# pylint: disable=too-many-arguments
def selected_row_to_singer_message(stream, row, version, columns, time_extracted, md_map):
    row_to_persist = ()
    for idx, elem in enumerate(row):
        sql_datatype = md_map.get(('properties', columns[idx]))['sql-datatype']
        cleaned_elem = selected_value_to_singer_value(elem, sql_datatype)
        row_to_persist += (cleaned_elem,)

    rec = dict(zip(columns, row_to_persist))

    return singer.RecordMessage(
        stream=calculate_destination_stream_name(stream, md_map),
        record=rec,
        version=version,
        time_extracted=time_extracted)


def hstore_available(conn_info):
    with open_connection(conn_info) as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.DictCursor, name='stitch_cursor') as cur:
            cur.execute(""" SELECT installed_version FROM pg_available_extensions WHERE name = 'hstore' """)
            res = cur.fetchone()
            if res and res[0]:
                return True
            return False


def compute_tap_stream_id(schema_name, table_name):
    return schema_name + '-' + table_name


# NB> numeric/decimal columns in postgres without a specified scale && precision
# default to 'up to 131072 digits before the decimal point; up to 16383
# digits after the decimal point'. For practical reasons, we are capping this at 74/38
#  https://www.postgresql.org/docs/10/static/datatype-numeric.html#DATATYPE-NUMERIC-TABLE
MAX_SCALE = 38
MAX_PRECISION = 100


def numeric_precision(c):
    if c.numeric_precision is None:
        return MAX_PRECISION

    if c.numeric_precision > MAX_PRECISION:
        LOGGER.warning('capping decimal precision to 100.  THIS MAY CAUSE TRUNCATION')
        return MAX_PRECISION

    return c.numeric_precision


def numeric_scale(c):
    if c.numeric_scale is None:
        return MAX_SCALE
    if c.numeric_scale > MAX_SCALE:
        LOGGER.warning('capping decimal scale to 38.  THIS MAY CAUSE TRUNCATION')
        return MAX_SCALE

    return c.numeric_scale


def numeric_multiple_of(scale):
    return 10 ** (0 - scale)


def numeric_max(precision, scale):
    return 10 ** (precision - scale)


def numeric_min(precision, scale):
    return -10 ** (precision - scale)


def filter_tables_sql_clause(sql, tables: List[str]):
    in_clause = " AND pg_class.relname in (" + ",".join(["'{}'".format(b.strip(' ')) for b in tables]) + ")"
    return sql + in_clause

def get_database_name(connection):
    cur = connection.cursor()
    rows = cur.execute("SELECT name FROM v$database").fetchall()
    return rows[0][0]

def attempt_connection_to_db(conn_config, dbname):
    nascent_config = copy.deepcopy(conn_config)
    nascent_config['dbname'] = dbname
    LOGGER.info('(%s) Testing connectivity...', dbname)
    try:
        conn = open_connection(nascent_config)
        LOGGER.info('(%s) connectivity verified', dbname)
        conn.close()
        return True
    except Exception as err:
        LOGGER.warning('Unable to connect to %s. This maybe harmless if you '
                       'have not desire to replicate from this database: "%s"', dbname, err)
        return False
