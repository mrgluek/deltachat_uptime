import contextlib
import json
import os
import re
import sqlite3
import threading
import time
import secrets
import string
import weakref
from collections import Counter
from itertools import product
from pathlib import Path
from urllib.parse import urlparse
from monitor_names import journal_monitor_labels, short_journal_text

MAX_MONITORS_PER_CHAT = max(1, int(os.getenv("MAX_MONITORS_PER_CHAT", "300")))
MAX_MONITORS_TOTAL = max(1, int(os.getenv("MAX_MONITORS_TOTAL", "3000")))
# Amplification limits for non-admin senders (the admin is exempt; existing monitors are never removed)
MAX_MONITORS_PER_HOST = max(1, int(os.getenv("MAX_MONITORS_PER_HOST", "10")))      # per chat
MAX_MONITORS_PER_SENDER = max(1, int(os.getenv("MAX_MONITORS_PER_SENDER", "500")))  # across all chats
MAX_URL_LENGTH = 2048
MAX_NAME_LENGTH = 100
MAX_KEYWORD_LENGTH = 200


class MonitorLimitError(ValueError):
    pass


def validate_monitor_fields(url=None, name=None, keyword=None):
    for label, value, limit in (("URL", url, MAX_URL_LENGTH), ("Name", name, MAX_NAME_LENGTH),
                                ("Keyword", keyword, MAX_KEYWORD_LENGTH)):
        if value is not None and (not isinstance(value, str) or len(value) > limit):
            raise ValueError(f"{label} must be at most {limit} characters.")


DB_PATH = os.getenv("DB_PATH", "uptime.db")
_write_lock = threading.RLock()
_lock = _write_lock  # Backwards compatibility

_writer_conn = None
_writer_identity = None
_readers = weakref.WeakSet()
_retiring_readers = weakref.WeakSet()
_opening_readers = Counter()
_reader_lock = threading.Lock()
_thread_reader = threading.local()
_pool_identity = None
_pool_generation = 0
_replaced_paths = set()
_local_node_name_lock = threading.Lock()
_local_node_name_cache: tuple[str, str | None] | None = None
_local_node_name_generation = 0
_peer_last_seen_updates: dict[tuple[str, str], int] = {}

def _invalidate_local_node_name_cache():
    """Invalidate the cached name and any reads in progress."""
    global _local_node_name_cache, _local_node_name_generation
    with _local_node_name_lock:
        _local_node_name_cache = None
        _local_node_name_generation += 1

def close_db():
    """Close the persistent connections during tests and shutdown."""
    global _node_ignored_cache
    with _write_lock, _reader_lock:
        _retire_readers()
        _close_writer()
        _invalidate_local_node_name_cache()
        _peer_last_seen_updates.clear()
    _node_ignored_cache = None


def _close_writer():
    global _writer_conn, _writer_identity
    if _writer_conn is not None:
        try:
            _writer_conn.close()
        except Exception:
            pass
        _writer_conn = None
        _writer_identity = None


def _get_writer_conn() -> sqlite3.Connection:
    """Returns a shared, persistent connection for write operations guarded by _write_lock."""
    global _writer_conn, _writer_identity
    path = os.fspath(DB_PATH)
    while True:
        identity = _db_identity(path)
        if identity != _pool_identity:
            identity = _prepare_db_identity(path)
        if _writer_identity == identity:
            return _writer_conn
        _close_writer()

        conn = sqlite3.connect(path, timeout=15.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA wal_autocheckpoint = 1000;")
            opened_identity = _db_identity(path)
            if identity[1] is None:
                # Publish a newly created database before readers need to discover it.
                identity = _prepare_db_identity(path)
            if opened_identity == identity:
                _writer_conn, _writer_identity = conn, opened_identity
                return conn
        except BaseException:
            conn.close()
            raise
        conn.close()

@contextlib.contextmanager
def _writer_transaction():
    """Context manager for write transactions reusing _writer_conn under _write_lock."""
    with _write_lock:
        conn = _get_writer_conn()
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

def _open_reader(path, timeout, *, pooled=False, existing=False):
    if existing:
        # An open racing a removal must not recreate the old path.
        path = Path(path).absolute().as_uri() + "?mode=rw"
    # All registered readers can be closed by another thread after their lease is released.
    conn = sqlite3.connect(path, timeout=timeout, check_same_thread=False, uri=existing)
    try:
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        if pooled:
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA cache_size = -2000;")
    except BaseException:
        conn.close()
        raise
    return conn


class _ThreadReader:
    def __init__(self, identity, connection):
        self.identity = identity
        self.connection = connection
        self.retired = False
        self.lease = threading.Lock()

    def checkout(self):
        if not self.retired and self.lease.acquire(blocking=False):
            if not self.retired:
                return _ReaderCheckout(self)
            self.release()

    def release(self):
        self.lease.release()
        # Retirement and release can race. Both sides check after publishing
        # their state, so whichever goes last will close the retired reader.
        if self.retired:
            self.close_if_idle()

    def close_if_idle(self):
        if self.lease.acquire(blocking=False):
            try:
                self.close()
            except Exception:
                pass
            finally:
                self.lease.release()

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class _ReaderCheckout:
    __slots__ = ("_reader", "_cursors")

    def __init__(self, reader):
        self._reader = reader
        self._cursors = []

    @property
    def _connection(self):
        reader = self._reader
        if reader is None or reader.connection is None:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        return reader.connection

    def __getattr__(self, name):
        return getattr(self._connection, name)

    def __setattr__(self, name, value):
        if name in self.__slots__:
            object.__setattr__(self, name, value)
        else:
            setattr(self._connection, name, value)

    def _track(self, cursor):
        self._cursors.append(weakref.ref(cursor))
        return cursor

    def cursor(self, *args, **kwargs):
        return self._track(self._connection.cursor(*args, **kwargs))

    def execute(self, *args, **kwargs):
        return self._track(self._connection.execute(*args, **kwargs))

    def executemany(self, *args, **kwargs):
        return self._track(self._connection.executemany(*args, **kwargs))

    def executescript(self, *args, **kwargs):
        return self._track(self._connection.executescript(*args, **kwargs))

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, *exc):
        return self._connection.__exit__(*exc)

    def close(self):
        reader = self._reader
        if reader is None:
            return
        self._reader = None
        conn = reader.connection
        try:
            # An unfinished SELECT can hold a WAL snapshot even in autocommit mode.
            for ref in self._cursors:
                cursor = ref()
                if cursor is not None:
                    try:
                        cursor.close()
                    except sqlite3.Error:
                        reader.retired = True
        except BaseException:
            reader.retired = True
            raise
        finally:
            self._cursors.clear()
            try:
                try:
                    conn.rollback()
                except sqlite3.Error:
                    reader.retired = True
                finally:
                    conn.row_factory = None
            except BaseException:
                reader.retired = True
                raise
            finally:
                reader.release()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def _db_identity(path):
    try:
        stat = os.stat(path)
    except FileNotFoundError:
        return path, None, None
    return path, stat.st_dev, stat.st_ino


def _retire_readers():
    """Retire the pool under _reader_lock and let checked-out readers finish."""
    global _pool_generation
    _pool_generation += 1
    for reader in list(_readers):
        reader.retired = True
        reader.close_if_idle()
        if reader.connection is not None:
            _retiring_readers.add(reader)
    _readers.clear()


class _ReadersOpening(sqlite3.OperationalError):
    """Readers of the replaced database are still opening; they discard themselves when done."""


def _prepare_db_identity(path):
    """Switch the pool to the database file now at `path`, waiting briefly for readers still opening
    on the old file (they drop their connection once they notice the file changed)."""
    deadline = time.monotonic() + 5.0
    while True:
        try:
            return _prepare_db_identity_once(path)
        except _ReadersOpening:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def _prepare_db_identity_once(path):
    global _pool_identity
    with _write_lock, _reader_lock:
        identity = _db_identity(path)
        if identity == _pool_identity:
            return identity

        def replaced(previous):
            return previous is not None and previous[0] == path and previous[1] is not None and previous != identity

        _retire_readers()
        old_openers = any(replaced(opening) for opening in _opening_readers)
        old_readers = [reader for reader in _retiring_readers
                       if reader.connection is not None and replaced(reader.identity)]
        if replaced(_writer_identity):
            _close_writer()
            _replaced_paths.add(path)
        if replaced(_pool_identity) or old_openers or old_readers:
            _replaced_paths.add(path)
        if path in _replaced_paths:
            for reader in old_readers:
                reader.close_if_idle()
                if reader.connection is not None:
                    raise sqlite3.OperationalError("Replaced database still has active readers")
            if old_openers and identity[1] is not None:
                raise _ReadersOpening("Replaced database still has readers opening")
            # SQLite may leave a WAL behind when the old inode was unlinked.
            # Attaching it to the replacement can replay the old database's pages.
            try:
                wal_size = os.stat(f"{path}-wal").st_size
            except FileNotFoundError:
                wal_size = 0
            if wal_size:
                raise sqlite3.OperationalError("Replaced database has a nonempty WAL at the same path")
            _replaced_paths.discard(path)
        _pool_identity = identity
        return identity


def _connect(timeout: float = 10.0):
    while True:
        path = os.fspath(DB_PATH)
        identity = _db_identity(path)
        reader = getattr(_thread_reader, "reader", None)
        if reader is not None and reader.identity == identity:
            checkout = reader.checkout()
            if checkout is not None:
                return checkout

        if identity != _pool_identity:
            identity = _prepare_db_identity(path)
        pooled = identity[1] is not None and (reader is None or not reader.lease.locked())
        with _reader_lock:
            if identity != _pool_identity:
                continue
            generation = _pool_generation
            _opening_readers[identity] += 1
        try:
            existing = identity[1] is not None
            try:
                conn = _open_reader(path, timeout, pooled=pooled, existing=existing)
            except sqlite3.OperationalError:
                if _db_identity(path) != identity:
                    continue
                raise
            with _reader_lock:
                if generation == _pool_generation and _db_identity(path) == identity:
                    reader = _ThreadReader(identity, conn)
                    checkout = reader.checkout()
                    _readers.add(reader)
                    if pooled:
                        _thread_reader.reader = reader
                    else:
                        reader.retired = True
                    return checkout
            conn.close()
        finally:
            with _reader_lock:
                _opening_readers[identity] -= 1
                if not _opening_readers[identity]:
                    del _opening_readers[identity]


_OPEN_GAP = 1 << 62  # ended_at of a gap that has no planned end


def init_db():
    with _writer_transaction() as conn:
        _invalidate_local_node_name_cache()
        _peer_last_seen_updates.clear()
        # Enable WAL mode and concurrency PRAGMAs
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA cache_size=-4000;")
        cursor = conn.cursor()
        
        # Config table for admin_dc_email, admin_dc_fingerprint, etc.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        ''')
        
        # Chats table mapping dc_chat_id to random secure token
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS chats (
                dc_chat_id INTEGER PRIMARY KEY,
                token TEXT UNIQUE,
                created_at INTEGER DEFAULT (strftime('%s','now'))
            )
        ''')
        
        cursor.execute("PRAGMA table_info(chats)")
        if "abandoned_at" not in [row[1] for row in cursor.fetchall()]:
            # Set while the bot cannot write to the chat (removed from the group, chat deleted,
            # contact blocked): its monitors are paused, and deleted after a grace period
            cursor.execute("ALTER TABLE chats ADD COLUMN abandoned_at INTEGER")

        chat_columns = {row[1] for row in cursor.execute("PRAGMA table_info(chats)")}
        for column, kind in (("webxdc_msg_id", "INTEGER"), ("webxdc_state_hash", "TEXT"),
                             ("webxdc_last_sent_at", "INTEGER"), ("status_line_msg_id", "INTEGER"),
                             ("status_line_hash", "TEXT")):
            if column not in chat_columns:
                cursor.execute(f"ALTER TABLE chats ADD COLUMN {column} {kind}")

        # Resources table storing monitored targets per chat
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS resources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dc_chat_id INTEGER,
                name TEXT,
                url TEXT,
                type TEXT, -- 'ping', 'http', 'tcp'
                interval INTEGER DEFAULT 60, -- in seconds
                status TEXT DEFAULT 'unknown', -- 'up', 'down', 'unknown'
                last_checked INTEGER,
                last_changed INTEGER,
                consecutive_failures INTEGER DEFAULT 0,
                created_at INTEGER DEFAULT (strftime('%s','now')),
                ssl_expiry_date INTEGER,
                ssl_last_checked INTEGER,
                ssl_alert_state INTEGER DEFAULT 0,
                last_down_msg_id INTEGER,
                expected_keyword TEXT,
                maintenance_until INTEGER DEFAULT 0,
                last_latency_ms INTEGER,
                http_method TEXT,
                UNIQUE(dc_chat_id, url)
            )
        ''')
        
        # Ensure new columns exist in resources table
        cursor.execute("PRAGMA table_info(resources)")
        columns = [row[1] for row in cursor.fetchall()]
        if "ssl_expiry_date" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN ssl_expiry_date INTEGER")
        if "ssl_last_checked" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN ssl_last_checked INTEGER")
        if "ssl_alert_state" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN ssl_alert_state INTEGER DEFAULT 0")
        if "last_down_msg_id" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN last_down_msg_id INTEGER")
        if "stale_warning_level" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN stale_warning_level INTEGER DEFAULT 0")
        if "stale_warning_at" not in columns:
            # When the last stale notice went out: auto-cleanup waits a few days after the 14-day warning
            cursor.execute("ALTER TABLE resources ADD COLUMN stale_warning_at INTEGER")
        if "expected_keyword" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN expected_keyword TEXT")
        if "added_by" not in columns:
            # Address of the sender who added the monitor (per-sender limit); NULL for older rows
            cursor.execute("ALTER TABLE resources ADD COLUMN added_by TEXT")
        if "maintenance_until" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN maintenance_until INTEGER DEFAULT 0")
        if "last_latency_ms" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN last_latency_ms INTEGER")
        if "http_method" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN http_method TEXT")
        # Quorum alerting: up / degraded (unreachable from a minority of nodes) / down. `status`
        # stays up/down only, so uptime and incidents are unchanged by a degraded target.
        if "alert_state" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN alert_state TEXT DEFAULT 'up'")
        if "last_votes" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN last_votes TEXT")  # JSON: per-node results
        if "degraded_since" not in columns:
            cursor.execute("ALTER TABLE resources ADD COLUMN degraded_since INTEGER DEFAULT 0")

        cursor.execute("CREATE TABLE IF NOT EXISTS chat_events (id INTEGER PRIMARY KEY AUTOINCREMENT, dc_chat_id INTEGER NOT NULL, ts INTEGER NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_chat_events_chat ON chat_events(dc_chat_id, id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_chat_events_ts ON chat_events(ts)")
        # Track command and other local edits in the same locked transaction as the edit.
        # Ordinary probe writes (a status flip included) do not mark the chat dirty or produce journal entries.
        # An edit moves both revisions: the dirty one (something changed) and the urgent one (a big chat does not wait).
        for action, reference, condition, kind, text in (
            ("INSERT", "NEW", "1", "monitor_added", "'➕ Added monitor ' || COALESCE(NULLIF(trim(NEW.name), ''), NEW.url)"),
            ("DELETE", "OLD", "1", "monitor_removed", "'➖ Removed monitor ' || COALESCE(NULLIF(trim(OLD.name), ''), OLD.url)"),
            ("UPDATE", "NEW", "OLD.name IS NOT NEW.name", "monitor_renamed", "'✏️ Renamed monitor ' || COALESCE(NULLIF(trim(OLD.name), ''), OLD.url) || ' to ' || COALESCE(NULLIF(trim(NEW.name), ''), NEW.url)"),
            ("UPDATE", "NEW", "OLD.url IS NOT NEW.url OR OLD.type IS NOT NEW.type OR OLD.expected_keyword IS NOT NEW.expected_keyword", "monitor_changed", "'✏️ Changed monitor ' || COALESCE(NULLIF(trim(NEW.name), ''), NEW.url)"),
            ("UPDATE", "NEW", "OLD.maintenance_until IS NOT NEW.maintenance_until OR (OLD.status IS NOT NEW.status AND (OLD.status = 'paused' OR NEW.status = 'paused'))", "monitor_pause", "CASE WHEN NEW.maintenance_until > CAST(strftime('%s','now') AS INTEGER) OR NEW.status = 'paused' THEN '⏸️ Paused monitor ' ELSE '▶️ Resumed monitor ' END || COALESCE(NULLIF(trim(NEW.name), ''), NEW.url)"),
        ):
            cursor.execute(f"DROP TRIGGER IF EXISTS journal_{kind}")
            cursor.execute(f"""CREATE TRIGGER IF NOT EXISTS journal_{kind} AFTER {action} ON resources
                WHEN {condition} BEGIN
                INSERT INTO chat_events(dc_chat_id, ts, kind, text)
                VALUES ({reference}.dc_chat_id, strftime('%s','now'), '{kind}', replace(replace(replace({text}, char(10), ' '), char(13), ' '), char(9), ' '));
                INSERT OR REPLACE INTO config(key, value) VALUES ('webxdc_dirty:' || {reference}.dc_chat_id,
                    COALESCE((SELECT CAST(value AS INTEGER) FROM config WHERE key = 'webxdc_dirty:' || {reference}.dc_chat_id), 0) + 1);
                INSERT OR REPLACE INTO config(key, value) VALUES ('webxdc_urgent:' || {reference}.dc_chat_id,
                    COALESCE((SELECT CAST(value AS INTEGER) FROM config WHERE key = 'webxdc_urgent:' || {reference}.dc_chat_id), 0) + 1);
                END""")

        # Partial outages: periods a target was unreachable from a minority of nodes (not downtime)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS partial_outages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource_id INTEGER,
                started_at INTEGER,
                ended_at INTEGER,
                nodes_down TEXT,
                FOREIGN KEY(resource_id) REFERENCES resources(id) ON DELETE CASCADE
            )
        ''')
        cursor.execute("PRAGMA table_info(partial_outages)")
        if "notice_state" not in [row[1] for row in cursor.fetchall()]:
            # Existing outages have unknown delivery history: never repeat their start.
            cursor.execute("ALTER TABLE partial_outages ADD COLUMN notice_state INTEGER DEFAULT -1")
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_partial_outages_resource ON partial_outages(resource_id, ended_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_partial_outages_ended ON partial_outages(ended_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_partial_outages_notice_ended ON partial_outages(notice_state, ended_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_partial_outages_resource_started ON partial_outages(resource_id, started_at)')
        for field in ("start_attempts", "start_attempted_at", "end_attempts", "end_attempted_at"):
            if field not in [r[1] for r in cursor.execute("PRAGMA table_info(partial_outages)")]:
                cursor.execute(f"ALTER TABLE partial_outages ADD COLUMN {field} INTEGER DEFAULT 0")

        # Downtime events for uptime calculations
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS downtime_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource_id INTEGER,
                went_down_at INTEGER,
                went_up_at INTEGER,
                error_msg TEXT,
                incident_id INTEGER,
                FOREIGN KEY(resource_id) REFERENCES resources(id) ON DELETE CASCADE,
                FOREIGN KEY(incident_id) REFERENCES incidents(id)
            )
        ''')
        
        # Ensure columns exist in downtime_events
        cursor.execute("PRAGMA table_info(downtime_events)")
        columns_dt = [row[1] for row in cursor.fetchall()]
        if "error_msg" not in columns_dt:
            cursor.execute("ALTER TABLE downtime_events ADD COLUMN error_msg TEXT")
        if "incident_id" not in columns_dt:
            cursor.execute("ALTER TABLE downtime_events ADD COLUMN incident_id INTEGER")
            
        # Add indexes to downtime_events for fast lookups
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_resource ON downtime_events(resource_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_went_down ON downtime_events(went_down_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_went_up ON downtime_events(went_up_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_resource_range ON downtime_events(resource_id, went_down_at, went_up_at)')
        cursor.execute('''CREATE INDEX IF NOT EXISTS idx_downtime_resource_end
                          ON downtime_events(resource_id, COALESCE(went_up_at, 9223372036854775807),
                                             went_down_at, went_up_at)''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_incident ON downtime_events(incident_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_downtime_incident_started ON downtime_events(incident_id, went_down_at)')
        cursor.execute('''CREATE INDEX IF NOT EXISTS idx_downtime_unlinked_open
                          ON downtime_events(resource_id, went_down_at)
                          WHERE went_up_at IS NULL AND incident_id IS NULL''')

        # Incidents table for tracking grouped chat outages
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dc_chat_id INTEGER,
                status TEXT DEFAULT 'ongoing', -- 'ongoing', 'resolved'
                started_at INTEGER,
                resolved_at INTEGER,
                msg_id INTEGER,
                summary TEXT,
                FOREIGN KEY(dc_chat_id) REFERENCES chats(dc_chat_id)
            )
        ''')
        cursor.execute("PRAGMA table_info(incidents)")
        if "message_claimed" not in [row[1] for row in cursor.fetchall()]:
            cursor.execute("ALTER TABLE incidents ADD COLUMN message_claimed INTEGER DEFAULT 0")
            # Legacy NULL ids have no durable send history, unlike new pending incidents.
            cursor.execute("UPDATE incidents SET message_claimed = 1 WHERE msg_id IS NULL")
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_incidents_chat ON incidents(dc_chat_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_incidents_chat_status ON incidents(dc_chat_id, status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_incidents_resolved ON incidents(resolved_at)')
        for field in ("message_attempts", "message_attempted_at"):
            if field not in [r[1] for r in cursor.execute("PRAGMA table_info(incidents)")]:
                cursor.execute(f"ALTER TABLE incidents ADD COLUMN {field} INTEGER DEFAULT 0")

        # Resources indexes for high-frequency queries
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_resources_chat_status ON resources(dc_chat_id, status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_resources_url ON resources(url)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_resources_status ON resources(status)')
        
        # Transport statistics (multi-transport failover support)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS transport_stats (
                addr TEXT PRIMARY KEY,
                msgs_sent INTEGER DEFAULT 0,
                msgs_received INTEGER DEFAULT 0,
                last_sent_at INTEGER,
                last_received_at INTEGER
            )
        ''')

        # Distributed peers (multi-node bots via 1:1 Delta Chat DMs)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peers (
                email TEXT PRIMARY KEY,
                node_name TEXT,
                chat_id INTEGER,
                last_seen INTEGER,
                created_at INTEGER DEFAULT (strftime('%s','now')),
                is_offline INTEGER DEFAULT 0,
                went_offline_at INTEGER DEFAULT 0
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peers_chat ON peers(chat_id)')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peer_invites (
                token TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peers_last_seen ON peers(last_seen)')

        # Sources (bound Bouncer clients, 3.3.0): their own tables, never the peers or peer_invites ones
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sources (
                fingerprint TEXT PRIMARY KEY,
                email TEXT,
                name TEXT,
                chat_id INTEGER,
                created_at INTEGER,
                last_seen INTEGER,
                version TEXT,
                caps TEXT,
                enabled INTEGER DEFAULT 1
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS source_invites (
                token TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peer_traffic (
                day TEXT NOT NULL,
                kind TEXT NOT NULL,
                transport TEXT NOT NULL,
                dir TEXT NOT NULL,
                n INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                PRIMARY KEY (day, kind, transport, dir)
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS mail_kind (
                day TEXT NOT NULL,
                kind TEXT NOT NULL,
                n INTEGER NOT NULL,
                PRIMARY KEY (day, kind)
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS mail_kind_recent (
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                n INTEGER NOT NULL,
                PRIMARY KEY (ts, kind)
            ) WITHOUT ROWID
        ''')
        # Daily totals alone cannot answer a rolling 24-hour query.
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peer_traffic_recent (
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                transport TEXT NOT NULL,
                dir TEXT NOT NULL,
                n INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                PRIMARY KEY (ts, kind, transport, dir)
            ) WITHOUT ROWID
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peer_rtt (
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                transport TEXT NOT NULL,
                peer TEXT,
                ms INTEGER NOT NULL,
                ok INTEGER NOT NULL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peer_rtt_ts ON peer_rtt(ts)')

        # Ensure columns exist in peers for existing DBs
        cursor.execute("PRAGMA table_info(peers)")
        peer_cols = [c[1] for c in cursor.fetchall()]
        if "is_offline" not in peer_cols:
            cursor.execute("ALTER TABLE peers ADD COLUMN is_offline INTEGER DEFAULT 0")
        if "went_offline_at" not in peer_cols:
            cursor.execute("ALTER TABLE peers ADD COLUMN went_offline_at INTEGER DEFAULT 0")
        if "version" not in peer_cols:
            # Bot version the peer last announced (telemetry since 2.26.3, handshakes before)
            cursor.execute("ALTER TABLE peers ADD COLUMN version TEXT")
        # A peer is identified by its OpenPGP key: bots with several relays send from different
        # addresses, so the address is only kept for display. NULL until the first encrypted message.
        if "fingerprint" not in peer_cols:
            cursor.execute("ALTER TABLE peers ADD COLUMN fingerprint TEXT")
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peers_fingerprint ON peers(fingerprint)')
        for column, kind in (
            ("rt_cid", "TEXT"),
            ("rt_msg_id", "INTEGER"),
            ("rt_key_out", "BLOB"),
            ("rt_key_in", "BLOB"),
            ("rt_created_at", "INTEGER"),
            ("rt_mode", "TEXT NOT NULL DEFAULT 'auto' CHECK (rt_mode IN ('auto', 'on', 'off'))"),
            ("rt_capable", "INTEGER NOT NULL DEFAULT 0"),
            ("rt_caps_timestamp", "REAL"),
            ("rt_caps_msg_id", "INTEGER"),
            ("rt_offer_cid", "TEXT"),
            ("rt_offer_msg_id", "INTEGER"),
            ("rt_offer_key", "BLOB"),
            ("rt_offer_at", "INTEGER"),
            ("rt_received_offer_at", "INTEGER"),
            ("rt_lost", "INTEGER"),
            ("rt_reset_at", "INTEGER"),
            ("rt_disabled_cid", "TEXT"),
            ("rt_advert_at", "REAL"),
            ("rt_rejoin_at", "REAL"),
            ("rt_rejoin_step", "INTEGER"),
            ("caps_announce_attempt_at", "REAL"),
            ("caps_announce_value", "TEXT"),
            ("caps_change_attempts", "TEXT NOT NULL DEFAULT '[]'"),
        ):
            if column not in peer_cols:
                cursor.execute(f"ALTER TABLE peers ADD COLUMN {column} {kind}")
        if "rt_capable" not in peer_cols:
            # Existing authenticated carrier mail already proves support for rt1.
            cursor.execute("""
                UPDATE peers SET rt_capable = 1 WHERE fingerprint IS NOT NULL
                AND (rt_cid IS NOT NULL OR rt_offer_msg_id IS NOT NULL)
            """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS peer_rt_offer_attempts (
                fingerprint TEXT NOT NULL, attempted_at INTEGER NOT NULL,
                accepted INTEGER NOT NULL DEFAULT 0
            )
        """)
        cursor.execute("PRAGMA table_info(peer_rt_offer_attempts)")
        if "accepted" not in {column[1] for column in cursor.fetchall()}:
            cursor.execute("ALTER TABLE peer_rt_offer_attempts ADD COLUMN accepted INTEGER NOT NULL DEFAULT 0")
            cursor.execute("""
                UPDATE peer_rt_offer_attempts SET accepted = 1 WHERE EXISTS (
                    SELECT 1 FROM peers
                    WHERE peers.fingerprint = peer_rt_offer_attempts.fingerprint
                      AND peers.rt_offer_at = peer_rt_offer_attempts.attempted_at
                      AND peers.rt_created_at >= peers.rt_offer_at
                      AND peers.rt_msg_id IS NOT NULL AND peers.rt_offer_msg_id IS NULL
                )
            """)

        # Telemetry metrics reported from remote peer probes
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS peer_measurements (
                url TEXT,
                node_name TEXT,
                status TEXT, -- 'up', 'down', 'unknown'
                latency_ms INTEGER,
                error_msg TEXT,
                last_checked INTEGER,
                PRIMARY KEY (url, node_name)
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peer_measurements_url ON peer_measurements(url)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_peer_meas_checked ON peer_measurements(last_checked)')
        meas_columns = [r[1] for r in cursor.execute("PRAGMA table_info(peer_measurements)")]
        if "received_at" not in meas_columns:
            cursor.execute("ALTER TABLE peer_measurements ADD COLUMN received_at INTEGER")
            cursor.execute("UPDATE peer_measurements SET received_at = MIN(COALESCE(last_checked, ?), ?)",
                           (int(time.time()), int(time.time())))
        if "source_peer" not in meas_columns:
            cursor.execute("ALTER TABLE peer_measurements ADD COLUMN source_peer TEXT")
            cursor.execute("UPDATE peer_measurements SET source_peer = COALESCE("
                           "(SELECT COALESCE(fingerprint, email) FROM peers WHERE peers.node_name = peer_measurements.node_name), node_name)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_peer_meas_received ON peer_measurements(received_at)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_peer_meas_source ON peer_measurements(source_peer, received_at)")
        if not cursor.execute("SELECT 1 FROM config WHERE key = 'local_measurement_source_migrated'").fetchone():
            stored_name = cursor.execute("SELECT value FROM config WHERE key = 'node_name'").fetchone()
            local_node = (stored_name and stored_name[0]) or os.getenv("NODE_NAME", "Node-1")
            cursor.execute("""
                UPDATE peer_measurements SET source_peer = NULL
                WHERE source_peer = :node AND node_name = :node
                  AND NOT EXISTS (SELECT 1 FROM peers WHERE email = :node OR fingerprint = :node)
            """, {"node": local_node})
            cursor.execute("INSERT INTO config (key, value) VALUES ('local_measurement_source_migrated', '1')")

        # Remote probe targets mirrored from peer bots
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS probe_targets (
                url TEXT PRIMARY KEY,
                name TEXT,
                type TEXT DEFAULT 'http',
                expected_keyword TEXT,
                http_method TEXT,
                source_peer TEXT,
                last_seen INTEGER,
                last_checked INTEGER,
                last_status TEXT,
                last_latency_ms INTEGER,
                last_error TEXT
            )
        ''')

        cursor.execute("PRAGMA table_info(probe_targets)")
        pt_columns = [row[1] for row in cursor.fetchall()]
        if "http_method" not in pt_columns:
            cursor.execute("ALTER TABLE probe_targets ADD COLUMN http_method TEXT")
        if "down_since" not in pt_columns:
            # Start of the current local outage of a peer's target: drives the check slowdown
            cursor.execute("ALTER TABLE probe_targets ADD COLUMN down_since INTEGER")
        # Every peer that asked this node to probe a URL (probe_targets keeps the settings of the first one)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS probe_target_requesters (
                url TEXT NOT NULL,
                peer TEXT NOT NULL,
                last_seen INTEGER,
                PRIMARY KEY (url, peer)
            ) WITHOUT ROWID
        ''')
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_probe_requesters_peer ON probe_target_requesters(peer, last_seen)")
        # A 3.0.9 database has only the owner of each target: it becomes the first requester
        cursor.execute("""INSERT OR IGNORE INTO probe_target_requesters (url, peer, last_seen)
                          SELECT url, source_peer, last_seen FROM probe_targets WHERE source_peer IS NOT NULL""")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_probe_targets_source_seen ON probe_targets(source_peer, last_seen)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_probe_targets_seen ON probe_targets(last_seen)")
        # Before 2.25.2 a peer's smtp:// target was stored as "http" and checked as a web page, so
        # it was always DOWN here: fix the type and forget that result
        cursor.execute("""UPDATE probe_targets SET type = 'smtp', last_status = NULL, last_error = NULL,
                          down_since = NULL WHERE url LIKE 'smtp://%' AND type != 'smtp'""")

        # Ignored probe targets (excluded from remote scanning on this probe)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ignored_probe_targets (
                url TEXT PRIMARY KEY,
                reason TEXT,
                created_at INTEGER DEFAULT (strftime('%s','now'))
            )
        ''')

        # Node-ignored targets: exclude specific targets/patterns from specific peer nodes/patterns
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS node_ignored_targets (
                node_pattern TEXT NOT NULL,
                target_pattern TEXT NOT NULL,
                created_at INTEGER DEFAULT (strftime('%s','now')),
                PRIMARY KEY (node_pattern, target_pattern)
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_node_ignored_targets_node ON node_ignored_targets(node_pattern)')

        # Peer reports the main node ignores for a while (see bot.note_lone_reporter)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS held_reports (
                url TEXT NOT NULL,
                node TEXT NOT NULL,
                until_ts REAL NOT NULL,
                streak INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (url, node)
            )
        ''')

        # Usual ping round trip of this node per pinged address (degraded path detection)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ping_baselines (
                ip TEXT PRIMARY KEY,
                rtt_ms REAL NOT NULL,
                updated_at INTEGER
            )
        ''')

        # Periods without data (/graph): a row per bot stop or host network loss (resource_id NULL),
        # and per monitor for a pause, a chat the bot was removed from or a time it was not checked
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS history_gaps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource_id INTEGER,
                started_at INTEGER NOT NULL,
                ended_at INTEGER NOT NULL,
                kind TEXT NOT NULL
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_history_gaps_resource ON history_gaps(resource_id, ended_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_history_gaps_ended ON history_gaps(ended_at)')
        now = int(time.time())
        cursor.execute("INSERT OR IGNORE INTO config(key, value) VALUES ('history_gaps_since', ?)", (str(now),))
        _reconcile_history_gaps(cursor, now)

def _reconcile_history_gaps(cursor, now: int):
    """At every start: pauses and removed chats as they are now. An older version (before this table,
    or after a rollback) pauses, resumes and re-adds without recording it. Writes nothing otherwise."""
    cursor.execute("UPDATE history_gaps SET ended_at = ? WHERE kind = 'pause' AND ended_at > ? AND ended_at IS NOT "
                   "(SELECT maintenance_until FROM resources WHERE id = history_gaps.resource_id)", (now, now))
    cursor.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) "
                   "SELECT id, ?, maintenance_until, 'pause' FROM resources r WHERE maintenance_until > ? "
                   "AND NOT EXISTS (SELECT 1 FROM history_gaps g WHERE g.resource_id = r.id AND g.kind = 'pause' "
                   "AND g.ended_at = r.maintenance_until)", (now, now))
    removed = ("SELECT r.id FROM resources r JOIN chats c ON c.dc_chat_id = r.dc_chat_id "
               "WHERE c.abandoned_at IS NOT NULL")
    cursor.execute(f"UPDATE history_gaps SET ended_at = ? WHERE kind = 'chat' AND ended_at > ? "
                   f"AND resource_id NOT IN ({removed})", (now, now))
    cursor.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) "
                   "SELECT r.id, c.abandoned_at, ?, 'chat' FROM resources r JOIN chats c ON c.dc_chat_id = r.dc_chat_id "
                   "WHERE c.abandoned_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM history_gaps g "
                   "WHERE g.resource_id = r.id AND g.kind = 'chat' AND g.ended_at > ?)", (_OPEN_GAP, now))


# Config functions
# Bumped when a setting that decides who votes on a monitor changes; bot caches built from them check it
quorum_generation = 0
_QUORUM_SETTING_PREFIXES = ("alert_mode:", "peer_share_scope", "admin_chat_id")


def set_config(key: str, value: str):
    global quorum_generation
    with _write_lock:
        with _writer_transaction() as conn:
            conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (key, value))
        if key.startswith(_QUORUM_SETTING_PREFIXES):
            quorum_generation += 1
        if key == "node_name":
            _invalidate_local_node_name_cache()

def get_config(key: str) -> str:
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM config WHERE key = ?", (key,))
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def get_configs(keys) -> dict:
    """Read many config keys in batches. Missing keys are absent from the result."""
    keys = list(dict.fromkeys(keys))
    found = {}
    if not keys:
        return found
    conn = _connect()
    try:
        for i in range(0, len(keys), 500):  # stay below SQLite's bound-parameter limit
            chunk = keys[i:i + 500]
            marks = ",".join("?" * len(chunk))
            found.update(conn.execute(f"SELECT key, value FROM config WHERE key IN ({marks})", chunk))
    finally:
        conn.close()
    return found

def _clean_admin_fingerprint(fp):
    if fp:
        cleaned = fp.strip().replace(" ", "").replace(":", "").upper()
        if re.fullmatch(r"[0-9A-F]{32,64}", cleaned):
            return cleaned
    return None


def get_effective_admin(conn=None):
    """Stored owner with environment fallbacks, optionally within a writer transaction."""
    if conn is None:
        conn = _connect()
        try:
            return get_effective_admin(conn)
        finally:
            conn.close()
    values = dict(conn.execute(
        "SELECT key, value FROM config WHERE key IN ('admin_dc_email', 'admin_dc_fingerprint')"))
    email = (values.get("admin_dc_email") or "").strip() or os.getenv("ADMIN_DC_EMAIL", "").strip()
    fp = values.get("admin_dc_fingerprint") or os.getenv("ADMIN_DC_FINGERPRINT", "")
    return email.lower() or None, _clean_admin_fingerprint(fp)


def get_admin_email():
    return get_effective_admin()[0]


def set_admin_email(email: str):
    if email:
        email = email.strip().lower()
    set_config("admin_dc_email", email)


def get_admin_fingerprint():
    return get_effective_admin()[1]


def set_admin_fingerprint(fp: str):
    set_config("admin_dc_fingerprint", _clean_admin_fingerprint(fp) or "")


def bind_admin_fingerprint(email: str, fingerprint: str) -> bool:
    """Stores the admin's key when only the address is known; True only for the call that bound it."""
    fp = _clean_admin_fingerprint(fingerprint)
    if not fp:
        return False
    with _writer_transaction() as conn:
        conn.execute("BEGIN IMMEDIATE")
        stored_email, stored_fp = get_effective_admin(conn)
        if stored_fp or not stored_email or stored_email != (email or "").strip().lower():
            return False
        conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('admin_dc_fingerprint', ?)", (fp,))
        return True


def claim_admin(email: str, fingerprint: str = None) -> bool:
    """Claim an unconfigured owner once, including across database connections."""
    with _writer_transaction() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if any(get_effective_admin(conn)):
            return False
        conn.executemany("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (
            ("admin_dc_email", email.strip().lower()),
            ("admin_dc_fingerprint", _clean_admin_fingerprint(fingerprint) or ""),
        ))
        return True


def is_authorized_sender(sender_addr: str, fingerprint: str = None) -> bool:
    admin_email, admin_fp = get_effective_admin()

    if not admin_email and not admin_fp:
        return False

    sender_addr_clean = (sender_addr or "").strip().lower()

    if admin_email and sender_addr_clean == admin_email:
        if admin_fp:
            if fingerprint:
                fp_clean = fingerprint.strip().replace(" ", "").replace(":", "").upper()
                return admin_fp == fp_clean
            return False
        return True

    return False

# Chat token functions (12-character base62 secure tokens)
def generate_chat_token() -> str:
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(12))

def get_or_create_chat_token(dc_chat_id: int) -> str:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token FROM chats WHERE dc_chat_id = ?", (dc_chat_id,))
        row = cursor.fetchone()
        if row:
            return row[0]
        # Generate a unique token
        while True:
            token = generate_chat_token()
            try:
                cursor.execute("INSERT INTO chats (dc_chat_id, token) VALUES (?, ?)", (dc_chat_id, token))
                return token
            except sqlite3.IntegrityError:
                # Token collision, retry
                continue

def get_chat_id_by_token(token: str) -> int:
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT dc_chat_id FROM chats WHERE token = ?", (token,))
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        conn.close()

def target_host(url: str) -> str:
    """Lower-case host of a canonical target (http(s)://, smtp://, imaps://, host:port, [v6]:port or a bare host/IP)."""
    url = (url or "").strip().lower()
    if "://" in url:
        return (urlparse(url).hostname or "").rstrip(".")
    if url.startswith("["):
        return url[1:].partition("]")[0]
    if url.count(":") == 1:
        return url.rpartition(":")[0].rstrip(".")
    return url.rstrip(".")


def is_local_only_url(url) -> bool:
    """Whether a target (or a value received as one) is one this node tells nobody about: a tls:// target.
    Neither its address, its server name nor its monitor name goes to peers, sources, other bots or the public
    status page, and nothing received from them can create one. Judged by the URL, so a wrong or missing type
    in a row or a message changes nothing."""
    return str(url or "").strip().lower().startswith("tls://")


# An HTTP(S) URL with an empty path and the same URL with "/" are one target. Nothing else is merged.
_HTTP_ROOT_RE = re.compile(r'^(https?://[^/?#]+)/?([?#].*)?\Z', re.IGNORECASE | re.DOTALL)

def root_url_forms(url: str) -> tuple[str, str]:
    """The two spellings of a root HTTP(S) URL, without and with "/"; any other target twice as it is."""
    m = _HTTP_ROOT_RE.match(url)
    if not m:
        return url, url
    host, rest = m.group(1), m.group(2) or ""
    return host + rest, host + "/" + rest

def add_resource(dc_chat_id: int, url: str, name: str, check_type: str, interval: int = 60, expected_keyword: str = None, http_method: str = None, *, added_by: str = None, limits: bool = False) -> int:
    """Adds a monitor. A chat holds at most MAX_MONITORS_PER_CHAT. With `limits` (set for every sender but
    the admin), a chat also holds at most MAX_MONITORS_PER_HOST monitors of one host, one sender (`added_by`)
    at most MAX_MONITORS_PER_SENDER monitors in all chats, and the node at most MAX_MONITORS_TOTAL."""
    validate_monitor_fields(url, name, expected_keyword)
    added_by = (added_by or "").strip().lower() or None
    with _writer_transaction() as conn:
        # Serialize count + insertion across connections as well as threads. Existing rows are untouched.
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.cursor()
        if cursor.execute("SELECT 1 FROM resources WHERE dc_chat_id = ? AND url IN (?, ?)",
                          (dc_chat_id, *root_url_forms(url))).fetchone():
            return None
        count = cursor.execute("SELECT COUNT(*) FROM resources WHERE dc_chat_id = ?", (dc_chat_id,)).fetchone()[0]
        if count >= MAX_MONITORS_PER_CHAT:
            raise MonitorLimitError(f"Monitor limit reached: {MAX_MONITORS_PER_CHAT} monitors per chat.")
        # The admin (limits=False) is exempt from the total too, so others cannot fill it up against them
        if limits and cursor.execute("SELECT COUNT(*) FROM resources").fetchone()[0] >= MAX_MONITORS_TOTAL:
            raise MonitorLimitError(f"Monitor limit reached: {MAX_MONITORS_TOTAL} monitors in total.")
        if limits:
            host = target_host(url)
            if host and sum(1 for (u,) in cursor.execute("SELECT url FROM resources WHERE dc_chat_id = ?", (dc_chat_id,))
                            if target_host(u) == host) >= MAX_MONITORS_PER_HOST:
                raise MonitorLimitError(f"Monitor limit reached: {MAX_MONITORS_PER_HOST} monitors of one host per chat.")
            if added_by and cursor.execute("SELECT COUNT(*) FROM resources WHERE added_by = ?", (added_by,)).fetchone()[0] >= MAX_MONITORS_PER_SENDER:
                raise MonitorLimitError(f"Monitor limit reached: {MAX_MONITORS_PER_SENDER} monitors per sender.")
        try:
            if not http_method and check_type == "http":
                # Inherit learned http_method if this URL was already known in resources or probe_targets
                cursor.execute("SELECT http_method FROM resources WHERE url = ? AND http_method IS NOT NULL LIMIT 1", (url,))
                row = cursor.fetchone()
                if row and row[0]:
                    http_method = row[0]
                else:
                    cursor.execute("SELECT http_method FROM probe_targets WHERE url = ? AND http_method IS NOT NULL LIMIT 1", (url,))
                    row_pt = cursor.fetchone()
                    if row_pt and row_pt[0]:
                        http_method = row_pt[0]

            cursor.execute('''
                INSERT INTO resources (dc_chat_id, url, name, type, interval, status, last_changed, expected_keyword, http_method, added_by) 
                VALUES (?, ?, ?, ?, ?, 'unknown', ?, ?, ?, ?)
            ''', (dc_chat_id, url, name, check_type, interval, int(time.time()), expected_keyword, http_method, added_by))
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            conn.rollback()
            return None

def set_resource_http_method(resource_id: int, http_method: str | None) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET http_method = ? WHERE id = ?", (http_method, resource_id))
        return cursor.rowcount > 0

def set_url_http_method(url: str, http_method: str | None) -> int:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET http_method = ? WHERE url = ?", (http_method, url))
        count = cursor.rowcount
        cursor.execute("UPDATE probe_targets SET http_method = ? WHERE url = ?", (http_method, url))
        count += cursor.rowcount
        return count

def set_resource_keyword(dc_chat_id: int, resource_id: int, keyword: str | None) -> bool:
    validate_monitor_fields(keyword=keyword)
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET expected_keyword = ? WHERE dc_chat_id = ? AND id = ?", (keyword, dc_chat_id, resource_id))
        return cursor.rowcount > 0

def set_resource_maintenance(dc_chat_id: int, resource_id: int, until_ts: int) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET maintenance_until = ? WHERE dc_chat_id = ? AND id = ?", (until_ts, dc_chat_id, resource_id))
        if cursor.rowcount <= 0:
            return False
        # The pause in the history (/graph): a new one or a resume ends the one before
        now = int(time.time())
        cursor.execute("UPDATE history_gaps SET ended_at = ? WHERE resource_id = ? AND kind = 'pause' AND ended_at > ?",
                       (now, resource_id, now))
        if until_ts > now:
            cursor.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) VALUES (?, ?, ?, 'pause')",
                           (resource_id, now, until_ts))
        return True

def update_resource_latency(resource_id: int, latency_ms: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET last_latency_ms = ? WHERE id = ?", (latency_ms, resource_id))

def get_monitored_chats() -> dict[int, int | None]:
    """chat id -> abandoned_at (None while active) for every chat that has monitors."""
    conn = _connect()
    try:
        rows = conn.execute('''
            SELECT DISTINCT r.dc_chat_id, c.abandoned_at FROM resources r
            LEFT JOIN chats c ON c.dc_chat_id = r.dc_chat_id
        ''').fetchall()
        return {row[0]: row[1] for row in rows}
    finally:
        conn.close()


def set_chat_abandoned(dc_chat_id: int, abandoned_at: int | None):
    """Pause (abandoned_at = time) or resume (None) the monitors of a chat."""
    get_or_create_chat_token(dc_chat_id)  # the chats row may not exist yet
    with _writer_transaction() as conn:
        conn.execute("UPDATE chats SET abandoned_at = ? WHERE dc_chat_id = ?", (abandoned_at, dc_chat_id))
        now = int(time.time())
        conn.execute("UPDATE history_gaps SET ended_at = ? WHERE kind = 'chat' AND ended_at > ? "
                     "AND resource_id IN (SELECT id FROM resources WHERE dc_chat_id = ?)", (now, now, dc_chat_id))
        if abandoned_at is not None:
            conn.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) "
                         "SELECT id, ?, ?, 'chat' FROM resources WHERE dc_chat_id = ?",
                         (abandoned_at, _OPEN_GAP, dc_chat_id))


def record_gap(started_at: int, ended_at: int, kind: str):
    """A period without data for every monitor of this node (kind: bot_stop, net)."""
    with _writer_transaction() as conn:
        conn.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) VALUES (NULL, ?, ?, ?)",
                     (int(started_at), int(ended_at), kind))


def record_startup_gap(now: int | None = None, min_seconds: int = 300) -> int | None:
    """At start, before the first check: the time since the last stored check, when it is long enough
    to mean the bot was not running. Returns where that gap began, or None."""
    now = int(now or time.time())
    with _writer_transaction() as conn:
        last = conn.execute("SELECT MAX(last_checked) FROM resources").fetchone()[0]
        if not last or now - last <= min_seconds:
            return None
        # Restarts without a check in between extend one row instead of adding one each
        if not conn.execute("UPDATE history_gaps SET ended_at = ? WHERE resource_id IS NULL AND kind = 'bot_stop' "
                            "AND started_at = ?", (now, last)).rowcount:
            conn.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) "
                         "VALUES (NULL, ?, ?, 'bot_stop')", (last, now))
        return last


def get_graph_history(resource_id: int, dc_chat_id: int, since: int) -> dict | None:
    """Everything /graph shows of one monitor of this chat: one connection and 4 SELECTs, however
    many events there are. None when the chat has no such monitor."""
    conn = _connect()
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT name, url, type, status, interval, created_at, last_checked, last_changed, "
            "(SELECT value FROM config WHERE key = 'history_gaps_since'), "
            "(SELECT value FROM config WHERE key = ?), "
            "EXISTS (SELECT 1 FROM peers WHERE is_offline = 0) "
            "FROM resources WHERE id = ? AND dc_chat_id = ?",
            (f"alert_mode:{dc_chat_id}", resource_id, dc_chat_id)).fetchone()
        if row is None:
            return None
        monitor = dict(zip(("name", "url", "type", "status", "interval", "created_at", "last_checked", "last_changed",
                            "gaps_since", "alert_mode", "has_live_peers"), row))
        downs = cursor.execute(
            "SELECT went_down_at, went_up_at FROM downtime_events INDEXED BY idx_downtime_resource_end "
            "WHERE resource_id = ? AND COALESCE(went_up_at, 9223372036854775807) > ?",
            (resource_id, since)).fetchall()
        partials = cursor.execute(
            "SELECT started_at, ended_at FROM partial_outages WHERE resource_id = ?1 AND ended_at > ?2 "
            "UNION ALL SELECT started_at, ended_at FROM partial_outages WHERE resource_id = ?1 AND ended_at IS NULL",
            (resource_id, since)).fetchall()
        gaps = cursor.execute(
            "SELECT started_at, ended_at, kind FROM history_gaps WHERE resource_id = ?1 AND ended_at > ?2 "
            "UNION ALL SELECT started_at, ended_at, kind FROM history_gaps WHERE resource_id IS NULL AND ended_at > ?2",
            (resource_id, since)).fetchall()
    finally:
        conn.close()
    return {"monitor": monitor, "downs": [tuple(r) for r in downs], "partials": [tuple(r) for r in partials],
            "gaps": [tuple(r) for r in gaps]}


def delete_chat_data(dc_chat_id: int) -> int:
    """Removes a chat's monitors with their history, incidents and the chat itself. Returns how
    many monitors were deleted."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        ids = [row[0] for row in cursor.execute("SELECT id FROM resources WHERE dc_chat_id = ?", (dc_chat_id,))]
        for rid in ids:
            invalidate_uptime_cache(rid)
            cursor.execute("DELETE FROM downtime_events WHERE resource_id = ?", (rid,))
            cursor.execute("DELETE FROM partial_outages WHERE resource_id = ?", (rid,))
            cursor.execute("DELETE FROM history_gaps WHERE resource_id = ?", (rid,))
        cursor.execute("DELETE FROM resources WHERE dc_chat_id = ?", (dc_chat_id,))
        cursor.execute("DELETE FROM incidents WHERE dc_chat_id = ?", (dc_chat_id,))
        cursor.execute("DELETE FROM chats WHERE dc_chat_id = ?", (dc_chat_id,))
        cursor.execute("DELETE FROM config WHERE key = ?", (f"alert_mode:{dc_chat_id}",))
        for kind in ("partial", "full", "app", "app_notices_after", "live"):
            cursor.execute("DELETE FROM config WHERE key = ?", (f"report_{kind}:{dc_chat_id}",))
        for key in ("webxdc_app_version", "webxdc_reposted_at", "webxdc_updates", "webxdc_chat_name", "webxdc_pin_pending", "webxdc_posted_at", "webxdc_update_count", "webxdc_last_info_event_id", "webxdc_dirty", "webxdc_clean", "webxdc_urgent", "webxdc_urgent_seen", "webxdc_line_edits", "webxdc_attempt_revision", "webxdc_unpin", "webxdc_line_reposted_at", "webxdc_line_post_attempt", "webxdc_line_posted_at", "webxdc_full_state_hash", "webxdc_cap_warning_at"):
            cursor.execute("DELETE FROM config WHERE key = ?", (f"{key}:{dc_chat_id}",))
        cursor.execute("DELETE FROM chat_events WHERE dc_chat_id = ?", (dc_chat_id,))
        cursor.execute("DELETE FROM config WHERE key LIKE ?", (f"journal:%:{dc_chat_id}:%",))
        cursor.execute(_CLEAR_PEER_RT + ", rt_disabled_cid = NULL WHERE chat_id = ?", (dc_chat_id,))
        return len(ids)


def delete_resource(dc_chat_id: int, resource_id: int) -> bool:
    """Removes a monitor. Its downtime events stay as history, except those of a local-only one: without
    the monitor's row nothing would say that they are not public."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        row = cursor.execute("SELECT url FROM resources WHERE dc_chat_id = ? AND id = ?",
                             (dc_chat_id, resource_id)).fetchone()
        cursor.execute("DELETE FROM resources WHERE dc_chat_id = ? AND id = ?", (dc_chat_id, resource_id))
        deleted = cursor.rowcount > 0
        if deleted:
            invalidate_uptime_cache(resource_id)
            cursor.execute("DELETE FROM partial_outages WHERE resource_id = ?", (resource_id,))
            cursor.execute("DELETE FROM history_gaps WHERE resource_id = ?", (resource_id,))
            if is_local_only_url(row[0]):
                cursor.execute("DELETE FROM downtime_events WHERE resource_id = ?", (resource_id,))
        return deleted

def get_resources(dc_chat_id: int, *, for_incident: bool = False) -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        columns = "id, name, url, type, last_changed, last_votes, alert_state" if for_incident else "*"
        cursor.execute(f"SELECT {columns} FROM resources WHERE dc_chat_id = ? ORDER BY id ASC", (dc_chat_id,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_resource_by_id(resource_id: int) -> dict | None:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM resources WHERE id = ?", (resource_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_all_resources() -> list[dict]:
    """Monitors of all chats the bot can still write to (abandoned chats are paused)."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT r.* FROM resources r LEFT JOIN chats c ON c.dc_chat_id = r.dc_chat_id
            WHERE c.abandoned_at IS NULL ORDER BY r.id ASC
        ''')
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def batch_update_resource_status(updates: list[dict]):
    """
    Batch updates multiple resources' check statuses in a single transaction.
    Each item in updates is a dict with:
      {'id': int, 'status': str, 'consecutive_failures': int, 'error_msg': str, 'latency_ms': int | None}
    """
    if not updates:
        return
    with _writer_transaction() as conn:
        _apply_status_updates(conn.cursor(), updates, int(time.time()))


def record_check_results(updates: list[dict], measurement: tuple | None = None):
    """Everything one check writes, in one transaction: the status of each monitor of the target
    (as batch_update_resource_status) and, if given, the local peer measurement
    (url, previous_node_name, status, latency_ms, error_msg). Resolve the current name under the writer lock."""
    now = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        if updates:
            _apply_status_updates(cursor, updates, now)
        if measurement:
            url, _, status, latency_ms, error_msg = measurement
            _upsert_peer_measurement(cursor, url, get_local_node_name(), status, latency_ms, error_msg, now,
                                     source_peer=None)


def _apply_status_updates(cursor, updates: list[dict], now: int):
    """batch_update_resource_status inside an open transaction."""
    for item in updates:
        resource_id = item["id"]
        status = item["status"]
        consecutive_failures = item.get("consecutive_failures", 0)
        error_msg = item.get("error_msg")
        latency_ms = item.get("latency_ms")

        cursor.execute("SELECT status, last_changed, last_checked, created_at FROM resources WHERE id = ?",
                       (resource_id,))
        row = cursor.fetchone()
        if not row:
            continue

        # Nothing is written while checks are skipped or the host sleeps: the first result afterwards
        # records that time, in the transaction that stores it (/graph draws it as no data)
        before, limit = row[2] or row[3], item.get("unchecked_after")
        if limit and before and now - before > limit:
            cursor.execute("INSERT INTO history_gaps(resource_id, started_at, ended_at, kind) "
                           "VALUES (?, ?, ?, 'unchecked')", (resource_id, before, now))

        old_status = row[0]
        if old_status != status:
            invalidate_uptime_cache(resource_id)
            cursor.execute('''
                UPDATE resources 
                SET status = ?, last_checked = ?, last_changed = ?, consecutive_failures = ?,
                    last_latency_ms = COALESCE(?, last_latency_ms)
                WHERE id = ?
            ''', (status, now, now, consecutive_failures, latency_ms, resource_id))

            if status == "down":
                cursor.execute("SELECT dc_chat_id FROM resources WHERE id = ?", (resource_id,))
                chat_row = cursor.fetchone()
                inc_id = None
                if chat_row:
                    chat_id = chat_row[0]
                    cursor.execute('''
                        SELECT i.id, i.status,
                               MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at,
                               COALESCE(i.resolved_at, MAX(COALESCE(de.went_up_at, de.went_down_at, i.started_at))) as last_event_at
                        FROM incidents i
                        LEFT JOIN downtime_events de ON de.incident_id = i.id
                        WHERE i.dc_chat_id = ?1
                          AND (i.resolved_at IS NULL OR (?2 - i.resolved_at <= 3600 AND ?3 >= i.resolved_at))
                        GROUP BY i.id
                        HAVING (?2 - last_event_at) <= 3600 AND (?3 >= last_event_at)
                        ORDER BY (CASE WHEN i.status = 'ongoing' THEN 0 ELSE 1 END), i.id DESC LIMIT 1
                    ''', (chat_id, now, now))
                    inc_row = cursor.fetchone()
                    if inc_row:
                        inc_id = inc_row[0]
                        inc_status = inc_row[1]
                        if inc_status == 'resolved':
                            cursor.execute("UPDATE incidents SET status = 'ongoing', resolved_at = NULL, summary = NULL WHERE id = ?", (inc_id,))
                    else:
                        cursor.execute("INSERT INTO incidents (dc_chat_id, status, started_at) VALUES (?, 'ongoing', ?)", (chat_id, now))
                        inc_id = cursor.lastrowid

                cursor.execute('''
                    INSERT INTO downtime_events (resource_id, went_down_at, went_up_at, error_msg, incident_id)
                    VALUES (?, ?, NULL, ?, ?)
                ''', (resource_id, now, error_msg, inc_id))
            elif status == "up" and old_status == "down":
                cursor.execute('''
                    UPDATE downtime_events 
                    SET went_up_at = ? 
                    WHERE resource_id = ? AND went_up_at IS NULL
                ''', (now, resource_id))
        else:
            cursor.execute('''
                UPDATE resources 
                SET last_checked = ?, consecutive_failures = ?,
                    last_latency_ms = COALESCE(?, last_latency_ms)
                WHERE id = ?
            ''', (now, consecutive_failures, latency_ms, resource_id))
            if status == "up":
                # Stale notices start over only after a full day up: a target that comes up for a
                # few minutes now and then would otherwise get the 7-day notice again after each flap.
                cursor.execute('''
                    UPDATE resources SET stale_warning_level = 0, stale_warning_at = NULL
                    WHERE id = ? AND stale_warning_level > 0 AND ? - last_changed >= ?
                ''', (resource_id, now, STALE_RESET_UP_SECONDS))


def update_resource_status(resource_id: int, status: str, consecutive_failures: int, error_msg: str = None, latency_ms: int = None):
    """Updates the status, last_checked, and optionally last_latency_ms in a single transaction."""
    batch_update_resource_status([{
        "id": resource_id,
        "status": status,
        "consecutive_failures": consecutive_failures,
        "error_msg": error_msg,
        "latency_ms": latency_ms,
    }])

STALE_RESET_UP_SECONDS = 86400


def update_stale_warning_level(resource_id: int, level: int):
    """Update the highest stale downtime warning level sent for this resource (0, 7, 14)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE resources SET stale_warning_level = ?, stale_warning_at = ? WHERE id = ?",
                       (level, int(time.time()), resource_id))

def update_resource_ssl(resource_id: int, ssl_expiry_date: int | None, ssl_last_checked: int, ssl_alert_state: int = 0):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE resources 
            SET ssl_expiry_date = ?, ssl_last_checked = ?, ssl_alert_state = ? 
            WHERE id = ?
        ''', (ssl_expiry_date, ssl_last_checked, ssl_alert_state, resource_id))

def update_ssl_alert_state(resource_id: int, ssl_alert_state: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE resources 
            SET ssl_alert_state = ? 
            WHERE id = ?
        ''', (ssl_alert_state, resource_id))

def update_resource_down_msg_id(resource_id: int, msg_id: int | None):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE resources 
            SET last_down_msg_id = ? 
            WHERE id = ?
        ''', (msg_id, resource_id))

# Incident management functions
def create_incident(dc_chat_id: int, started_at: int = None) -> int:
    if started_at is None:
        started_at = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO incidents (dc_chat_id, status, started_at)
            VALUES (?, 'ongoing', ?)
        ''', (dc_chat_id, started_at))
        return cursor.lastrowid

def get_active_incident(dc_chat_id: int) -> dict | None:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM incidents 
            WHERE dc_chat_id = ? AND status = 'ongoing' 
            ORDER BY id DESC LIMIT 1
        ''', (dc_chat_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_active_incidents_for_chat(dc_chat_id: int) -> list[dict]:
    """Returns all currently ongoing incidents for a specific chat."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM incidents 
            WHERE dc_chat_id = ? AND status = 'ongoing' 
            ORDER BY id ASC
        ''', (dc_chat_id,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_incident_sync_candidates(dc_chat_id: int) -> tuple[list[dict], bool]:
    """Read ongoing incidents and check for legacy unlinked events in one query."""
    with contextlib.closing(_connect()) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute('''
            SELECT i.*, pending.has_unlinked
            FROM (SELECT CASE WHEN EXISTS(
                SELECT 1 FROM downtime_events INDEXED BY idx_downtime_unlinked_open
                WHERE went_up_at IS NULL AND incident_id IS NULL
            ) THEN EXISTS(
                SELECT 1 FROM resources r
                CROSS JOIN downtime_events de INDEXED BY idx_downtime_unlinked_open ON de.resource_id = r.id
                WHERE r.dc_chat_id = ?1 AND de.went_up_at IS NULL AND de.incident_id IS NULL
            ) ELSE 0 END AS has_unlinked) pending
            LEFT JOIN incidents i ON i.dc_chat_id = ?1 AND i.status = 'ongoing'
            ORDER BY i.id
        ''', (dc_chat_id,)).fetchall()
        active = []
        for row in rows:
            if row["id"] is not None:
                incident = dict(row)
                del incident["has_unlinked"]
                active.append(incident)
        return active, bool(rows[0]["has_unlinked"])


def get_active_incident_for_outage(dc_chat_id: int, outage_time: int, max_gap_seconds: int = 3600, allow_reopen: bool = True) -> dict | None:
    """Finds an ongoing or recently resolved incident in dc_chat_id within max_gap_seconds of outage_time."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        if allow_reopen:
            cursor.execute('''
                SELECT i.*, 
                       MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at,
                       COALESCE(i.resolved_at, MAX(COALESCE(de.went_up_at, de.went_down_at, i.started_at))) as last_event_at
                FROM incidents i
                LEFT JOIN downtime_events de ON de.incident_id = i.id
                WHERE i.dc_chat_id = ?1
                  AND (i.resolved_at IS NULL OR (?2 - i.resolved_at <= ?3 AND ?4 >= i.resolved_at))
                GROUP BY i.id
                HAVING (?2 - last_event_at) <= ?3 AND (?4 >= last_event_at)
                ORDER BY (CASE WHEN i.status = 'ongoing' THEN 0 ELSE 1 END), i.id DESC LIMIT 1
            ''', (dc_chat_id, outage_time, max_gap_seconds, outage_time))
        else:
            cursor.execute('''
                SELECT i.*, 
                       MAX(COALESCE(de.went_down_at, i.started_at)) as last_down_at
                FROM incidents i
                LEFT JOIN downtime_events de ON de.incident_id = i.id
                WHERE i.dc_chat_id = ? AND i.status = 'ongoing'
                GROUP BY i.id
                HAVING (? - last_down_at) <= ? AND (? >= last_down_at)
                ORDER BY i.id DESC LIMIT 1
            ''', (dc_chat_id, outage_time, max_gap_seconds, outage_time))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def reopen_incident(incident_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE incidents 
            SET status = 'ongoing', resolved_at = NULL, summary = NULL 
            WHERE id = ?
        ''', (incident_id,))

def get_all_active_incidents() -> list[dict]:
    """Ongoing incidents, except in abandoned chats (nobody can be told about them there)."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT i.* FROM incidents i LEFT JOIN chats c ON c.dc_chat_id = i.dc_chat_id
            WHERE i.status = 'ongoing' AND c.abandoned_at IS NULL ORDER BY i.id ASC
        ''')
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_incident_by_msg_id(dc_chat_id: int, msg_id: int) -> dict | None:
    """Finds incident record matching chat and message ID."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM incidents 
            WHERE dc_chat_id = ? AND msg_id = ?
            ORDER BY id DESC LIMIT 1
        ''', (dc_chat_id, msg_id))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def _mentions(text: str, needle: str, *, after_scheme: bool = False) -> bool:
    """needle stands in text as a whole target or name, not as a part of a longer one: "https://a.org" is not
    mentioned by "https://a.org/page", "a.org" not by "data.org". `after_scheme`: "://" may precede it."""
    if needle not in text:
        return False  # most monitors of a chat: no pattern to build
    before = r"(?<![\w.\-@/=&%#])"
    if after_scheme:
        before = rf"(?:{before}|(?<=://))"
    after = r"(?![\w\-]|[./:?#=&%@]+[\w\-])"
    return re.search(before + re.escape(needle) + after, text) is not None


def get_resources_matching_text(dc_chat_id: int, text: str) -> list[dict]:
    """Finds all resources in dc_chat_id whose url or name is mentioned in text."""
    if not text:
        return []
    resources = get_resources(dc_chat_id)
    matched = []
    text_lower = text.lower()
    for r in resources:
        url = r.get("url", "").strip().lower()
        name = r.get("name", "").strip().lower()
        if url:
            url_no_scheme = re.sub(r'^https?://', '', url).rstrip('/')
            if _mentions(text_lower, url.rstrip('/')) or (
                    url_no_scheme and _mentions(text_lower, url_no_scheme, after_scheme=url != url_no_scheme)):
                matched.append(r)
                continue
        if name and len(name) >= 3 and _mentions(text_lower, name):  # a name is often the URL itself
            matched.append(r)
    return matched

def get_resources_by_target(dc_chat_id: int, target: str) -> list[dict]:
    """Finds resources in dc_chat_id matching a given target string (URL, domain, or name), prioritized by match quality."""
    target_clean = target.strip().lower()
    if not target_clean:
        return []
    target_clean_slash = target_clean.rstrip('/')
    target_no_scheme = re.sub(r'^https?://', '', target_clean).rstrip('/')
    target_forms = root_url_forms(target_clean)
    resources = get_resources(dc_chat_id)
    
    exact_url_matches = []
    exact_name_matches = []
    scheme_stripped_matches = []
    
    for r in resources:
        r_url = r.get("url", "").strip().lower()
        r_url_slash = r_url.rstrip('/')
        r_url_no_scheme = re.sub(r'^https?://', '', r_url).rstrip('/')
        r_name = r.get("name", "").strip().lower()
        
        if r_url in target_forms or r_url_slash == target_clean_slash:
            exact_url_matches.append(r)
        elif r_name == target_clean:
            exact_name_matches.append(r)
        elif r_url_no_scheme == target_no_scheme:
            scheme_stripped_matches.append(r)
            
    return exact_url_matches + exact_name_matches + scheme_stripped_matches

def update_incident_msg_id(incident_id: int, msg_id: int | None):
    if msg_id is not None and not isinstance(msg_id, int):
        return
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE incidents 
            SET msg_id = ? 
            WHERE id = ?
        ''', (msg_id, incident_id))

def resolve_incident(incident_id: int, resolved_at: int = None, summary: str = "") -> bool:
    if resolved_at is None:
        resolved_at = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE incidents 
            SET status = 'resolved', resolved_at = ?, summary = ? 
            WHERE id = ? AND status = 'ongoing'
              AND NOT EXISTS (SELECT 1 FROM downtime_events WHERE incident_id = incidents.id AND went_up_at IS NULL)
        ''', (resolved_at, summary, incident_id))
        return cursor.rowcount == 1

def get_recent_incidents(dc_chat_id: int, limit: int = 10, *, public_only: bool = False) -> list[dict]:
    """The chat's newest incidents. public_only: those with a downtime event of a monitor that is not
    local-only (or removed), chosen before the limit."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM incidents i
            WHERE dc_chat_id = ? AND (NOT ? OR EXISTS (
                SELECT 1 FROM downtime_events de LEFT JOIN resources r ON r.id = de.resource_id
                WHERE de.incident_id = i.id AND (r.url IS NULL OR r.url NOT LIKE 'tls://%')))
            ORDER BY id DESC LIMIT ?
        ''', (dc_chat_id, public_only, limit))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_incident_by_id(dc_chat_id: int, incident_id: int) -> dict | None:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM incidents 
            WHERE dc_chat_id = ? AND id = ?
        ''', (dc_chat_id, incident_id))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_unlinked_open_downtime_events(dc_chat_id: int) -> list[dict]:
    """Returns open downtime events in this chat that are not yet linked to any incident."""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT de.*, r.name, r.url, r.type, r.status as resource_status
            FROM resources r
            CROSS JOIN downtime_events de INDEXED BY idx_downtime_unlinked_open ON de.resource_id = r.id
            WHERE r.dc_chat_id = ? AND de.went_up_at IS NULL AND de.incident_id IS NULL
            ORDER BY de.went_down_at, de.id
        ''', (dc_chat_id,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def link_downtime_event_to_incident(downtime_event_id: int, incident_id: int):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE downtime_events SET incident_id = ? WHERE id = ?", (incident_id, downtime_event_id))

def get_incident_downtime_events(incident_id: int) -> list[dict]:
    """Returns all downtime events associated with an incident."""
    with contextlib.closing(_connect()) as conn:
        conn.row_factory = sqlite3.Row
        return _read_incident_downtime_events(conn, (incident_id,))


def _read_incident_downtime_events(conn, incident_ids):
    marks = ",".join("?" for _ in incident_ids)
    rows = conn.execute(f'''
        SELECT de.*, r.name, r.url, r.type, r.status as resource_status, r.last_changed, r.consecutive_failures, r.interval
        FROM downtime_events de
        LEFT JOIN resources r ON r.id = de.resource_id
        WHERE de.incident_id IN ({marks})
        ORDER BY de.incident_id, de.went_down_at, de.id
    ''', incident_ids).fetchall()
    return [dict(row) for row in rows]


def get_incident_downtime_events_batch(incident_ids) -> dict[int, list[dict]]:
    """Read linked events in chronological order within each requested incident."""
    events = {incident_id: [] for incident_id in incident_ids}
    if not events:
        return events
    ids = list(events)
    with contextlib.closing(_connect()) as conn:
        conn.row_factory = sqlite3.Row
        for offset in range(0, len(ids), 500):
            for event in _read_incident_downtime_events(conn, ids[offset:offset + 500]):
                events[event["incident_id"]].append(event)
    return events

def close_resource_downtime_events(resource_id: int, now: int = None):
    if now is None:
        now = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE downtime_events SET went_up_at = ? WHERE resource_id = ? AND went_up_at IS NULL", (now, resource_id))

def get_resource_downtime_events(resource_id: int, limit: int = 10) -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            SELECT * FROM downtime_events 
            WHERE resource_id = ? 
            ORDER BY went_down_at DESC LIMIT ?
        ''', (resource_id, limit))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_incident_affected_resource_ids(incident_id: int, fallback_chat_id: int = None, fallback_started_at: int = None) -> set[int]:
    """Return set of resource IDs that experienced downtime in this incident."""
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT DISTINCT resource_id FROM downtime_events
            WHERE incident_id = ? AND resource_id IS NOT NULL
        ''', (incident_id,))
        rows = cursor.fetchall()
        res_ids = {r[0] for r in rows if r[0] is not None}
        
        # Fallback query if legacy incident before incident_id linking
        if not res_ids and fallback_chat_id is not None and fallback_started_at is not None:
            cursor.execute('''
                SELECT DISTINCT de.resource_id 
                FROM downtime_events de
                JOIN resources r ON r.id = de.resource_id
                WHERE r.dc_chat_id = ? 
                  AND (de.went_down_at >= ? OR de.went_up_at IS NULL OR de.went_up_at >= ?)
            ''', (fallback_chat_id, fallback_started_at - 60, fallback_started_at))
            rows = cursor.fetchall()
            res_ids = {r[0] for r in rows if r[0] is not None}
            
        return res_ids
    finally:
        conn.close()

# Uptime calculation functions & TTL cache
_uptime_cache: dict[int, tuple[float, float]] = {}  # resource_id -> (timestamp, uptime_pct)
_uptime_cache_lock = threading.Lock()
UPTIME_CACHE_TTL = 60.0  # seconds


def invalidate_uptime_cache(resource_id: int = None):
    """Invalidate uptime cache for a specific resource or all resources."""
    with _uptime_cache_lock:
        if resource_id is None:
            _uptime_cache.clear()
        else:
            _uptime_cache.pop(resource_id, None)


def get_resources_uptime_30d(resource_ids: list[int], *, created_at: dict[int, int] | None = None) -> dict[int, float]:
    """Batch calculates the 30-day uptime percentages for multiple resources in a single query with TTL caching."""
    if not resource_ids:
        return {}

    now_ts = time.time()
    now = int(now_ts)
    start_time = now - 30 * 24 * 3600

    res_dict: dict[int, float] = {}
    missing_ids = []

    with _uptime_cache_lock:
        for rid in resource_ids:
            cached = _uptime_cache.get(rid)
            if cached and (now_ts - cached[0] < UPTIME_CACHE_TTL):
                res_dict[rid] = cached[1]
            else:
                missing_ids.append(rid)

    if not missing_ids:
        return res_dict

    conn = _connect()
    try:
        cursor = conn.cursor()
        placeholders = ",".join("?" for _ in missing_ids)
        if created_at is None:
            cursor.execute(f"SELECT id, created_at FROM resources WHERE id IN ({placeholders})", missing_ids)
            created_at = dict(cursor.fetchall())

        # Treat open outages as ending at the largest timestamp to seek straight
        # to the overlapping outages, even when the history is older than 30 days.
        cursor.execute(f'''
            SELECT resource_id, went_down_at, went_up_at
            FROM downtime_events INDEXED BY idx_downtime_resource_end
            WHERE resource_id IN ({placeholders}) AND went_down_at < ?
              AND COALESCE(went_up_at, 9223372036854775807) > ?
        ''', (*missing_ids, now, start_time))
        events = cursor.fetchall()
    finally:
        conn.close()

    events_by_res: dict[int, list[tuple[int, int]]] = {rid: [] for rid in missing_ids}
    for r_id, went_down, went_up in events:
        events_by_res[r_id].append((went_down, went_up))

    new_cache = {}
    for rid in missing_ids:
        created = created_at.get(rid)
        if created is None:
            pct = 100.0
        else:
            tracking_start = max(created, start_time)
            total_time = now - tracking_start
            if total_time <= 0:
                pct = 100.0
            else:
                total_downtime = 0
                for went_down, went_up in events_by_res.get(rid, []):
                    effective_start = max(went_down, tracking_start)
                    effective_end = min(went_up if went_up else now, now)
                    duration = effective_end - effective_start
                    if duration > 0:
                        total_downtime += duration
                pct = max(0.0, min(100.0, ((total_time - total_downtime) / total_time) * 100.0))
        res_dict[rid] = pct
        new_cache[rid] = (now_ts, pct)

    with _uptime_cache_lock:
        _uptime_cache.update(new_cache)

    return res_dict


def get_resource_uptime_window(resource_id: int, window_seconds: int, now: int = None) -> float | None:
    """Uptime percentage over the last window_seconds, or None if the resource is younger than
    that (not cached: used for the rare stale checks, any window)."""
    now = int(now or time.time())
    start_time = now - window_seconds
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT created_at FROM resources WHERE id = ?", (resource_id,))
        row = cursor.fetchone()
        if not row or row[0] is None or row[0] > start_time:
            return None
        cursor.execute('''
            SELECT went_down_at, went_up_at FROM downtime_events
            WHERE resource_id = ? AND went_down_at < ? AND (went_up_at IS NULL OR went_up_at > ?)
        ''', (resource_id, now, start_time))
        events = cursor.fetchall()
    finally:
        conn.close()
    downtime = 0
    for went_down, went_up in events:
        downtime += max(0, min(went_up or now, now) - max(went_down, start_time))
    return max(0.0, min(100.0, (window_seconds - downtime) / window_seconds * 100.0))


def get_resource_uptime_30d(resource_id: int) -> float:
    """Calculates the uptime percentage of a resource over the last 30 days (cached with TTL)."""
    now_ts = time.time()
    with _uptime_cache_lock:
        cached = _uptime_cache.get(resource_id)
        if cached and (now_ts - cached[0] < UPTIME_CACHE_TTL):
            return cached[1]

    results = get_resources_uptime_30d([resource_id])
    return results.get(resource_id, 100.0)


def get_chat_uptime_30d(dc_chat_id: int) -> float:
    """Calculates average uptime percentage for all resources in a chat using batch query."""
    resources = get_resources(dc_chat_id)
    if not resources:
        return 100.0

    r_ids = [r["id"] for r in resources]
    uptimes_map = get_resources_uptime_30d(r_ids)
    uptimes = [uptimes_map.get(rid, 100.0) for rid in r_ids]
    return sum(uptimes) / len(uptimes)

# Transport statistics tracking (buffered in memory)
_transport_stats_buffer: dict[str, dict[str, int]] = {}
_transport_stats_lock = threading.Lock()
_last_transport_flush = time.time()
TRANSPORT_FLUSH_INTERVAL = 30.0  # seconds

def increment_transport_sent(addr: str):
    """Increment the sent counter for a transport address (buffered in memory)."""
    if not addr or not isinstance(addr, str) or "@" not in addr:
        return
    now = int(time.time())
    should_flush = False
    with _transport_stats_lock:
        if addr not in _transport_stats_buffer:
            _transport_stats_buffer[addr] = {"sent": 0, "recv": 0, "last_sent": 0, "last_recv": 0}
        _transport_stats_buffer[addr]["sent"] += 1
        _transport_stats_buffer[addr]["last_sent"] = now
        global _last_transport_flush
        if now - _last_transport_flush >= TRANSPORT_FLUSH_INTERVAL:
            should_flush = True
    if should_flush:
        flush_transport_stats()

def increment_transport_received(addr: str):
    """Increment the received counter for a transport address (buffered in memory)."""
    if not addr or not isinstance(addr, str) or "@" not in addr:
        return
    now = int(time.time())
    should_flush = False
    with _transport_stats_lock:
        if addr not in _transport_stats_buffer:
            _transport_stats_buffer[addr] = {"sent": 0, "recv": 0, "last_sent": 0, "last_recv": 0}
        _transport_stats_buffer[addr]["recv"] += 1
        _transport_stats_buffer[addr]["last_recv"] = now
        global _last_transport_flush
        if now - _last_transport_flush >= TRANSPORT_FLUSH_INTERVAL:
            should_flush = True
    if should_flush:
        flush_transport_stats()

def flush_transport_stats():
    """Flush buffered transport stats to the database in a single transaction."""
    global _last_transport_flush
    with _transport_stats_lock:
        if not _transport_stats_buffer:
            _last_transport_flush = time.time()
            return
        pending = dict(_transport_stats_buffer)
        _transport_stats_buffer.clear()
        _last_transport_flush = time.time()

    with _writer_transaction() as conn:
        cursor = conn.cursor()
        for addr, counts in pending.items():
            if not isinstance(addr, str) or "@" not in addr:
                continue
            sent = int(counts.get("sent", 0))
            recv = int(counts.get("recv", 0))
            last_s = counts.get("last_sent") or None
            last_r = counts.get("last_recv") or None
            cursor.execute('''
                INSERT INTO transport_stats (addr, msgs_sent, msgs_received, last_sent_at, last_received_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(addr) DO UPDATE SET
                    msgs_sent = msgs_sent + excluded.msgs_sent,
                    msgs_received = msgs_received + excluded.msgs_received,
                    last_sent_at = COALESCE(excluded.last_sent_at, transport_stats.last_sent_at),
                    last_received_at = COALESCE(excluded.last_received_at, transport_stats.last_received_at)
            ''', (addr, sent, recv, last_s, last_r))

def get_all_transport_stats() -> list[dict]:
    flush_transport_stats()
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM transport_stats ORDER BY msgs_sent + msgs_received DESC")
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


_peer_metrics_lock = threading.Lock()
_peer_traffic_buffer: dict[tuple[int, str, str, str], tuple[int, int]] = {}
_peer_rtt_buffer: list[tuple] = []
_mail_kind_buffer: dict[tuple[int, str], int] = {}


def record_mail_kind(kind: str):
    key = (int(time.time()), kind)
    with _peer_metrics_lock:
        _mail_kind_buffer[key] = _mail_kind_buffer.get(key, 0) + 1


def record_peer_traffic(kind: str, transport: str, direction: str, byte_count: int):
    key = (int(time.time()), kind, transport, direction)
    with _peer_metrics_lock:
        n, size = _peer_traffic_buffer.get(key, (0, 0))
        _peer_traffic_buffer[key] = (n + 1, size + byte_count)


def record_peer_rtt(kind: str, transport: str, peer: str | None, ms: int, ok: bool):
    row = (int(time.time()), kind, transport, peer, ms, int(ok))
    with _peer_metrics_lock:
        _peer_rtt_buffer.append(row)


def flush_peer_metrics():
    """Write pending traffic and RTT samples together, preserving them on failure."""
    global _peer_traffic_buffer, _peer_rtt_buffer, _mail_kind_buffer
    with _peer_metrics_lock:
        traffic, _peer_traffic_buffer = _peer_traffic_buffer, {}
        rtt, _peer_rtt_buffer = _peer_rtt_buffer, []
        mail, _mail_kind_buffer = _mail_kind_buffer, {}
    if not traffic and not rtt and not mail:
        return

    traffic_rows = [(*key, *counts) for key, counts in traffic.items()]
    mail_rows = [(*key, n) for key, n in mail.items()]
    try:
        with _writer_transaction() as conn:
            if traffic_rows:
                conn.executemany('''
                    INSERT INTO peer_traffic_recent VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ts, kind, transport, dir) DO UPDATE SET
                        n = n + excluded.n, bytes = bytes + excluded.bytes
                ''', traffic_rows)
                conn.executemany('''
                    INSERT INTO peer_traffic VALUES (date(?, 'unixepoch'), ?, ?, ?, ?, ?)
                    ON CONFLICT(day, kind, transport, dir) DO UPDATE SET
                        n = n + excluded.n, bytes = bytes + excluded.bytes
                ''', traffic_rows)
            if rtt:
                conn.executemany('INSERT INTO peer_rtt VALUES (?, ?, ?, ?, ?, ?)', rtt)
            if mail_rows:
                conn.executemany('''
                    INSERT INTO mail_kind_recent VALUES (?, ?, ?)
                    ON CONFLICT(ts, kind) DO UPDATE SET n = n + excluded.n
                ''', mail_rows)
                conn.executemany('''
                    INSERT INTO mail_kind VALUES (date(?, 'unixepoch'), ?, ?)
                    ON CONFLICT(day, kind) DO UPDATE SET n = n + excluded.n
                ''', mail_rows)
    except Exception:
        with _peer_metrics_lock:
            for key, (n, size) in traffic.items():
                current_n, current_size = _peer_traffic_buffer.get(key, (0, 0))
                _peer_traffic_buffer[key] = (current_n + n, current_size + size)
            _peer_rtt_buffer.extend(rtt)
            for key, n in mail.items():
                _mail_kind_buffer[key] = _mail_kind_buffer.get(key, 0) + n
        raise


def get_mail_kinds_24h(now: float) -> list[tuple[str, int]]:
    now = int(now)
    with contextlib.closing(_connect()) as conn:
        return conn.execute('''
            SELECT kind, SUM(n) AS total FROM mail_kind_recent
            WHERE ts > ? AND ts <= ?
            GROUP BY kind ORDER BY total DESC, kind
        ''', (now - 86400, now)).fetchall()


def get_peer_metrics_24h(now: float) -> tuple[list, list]:
    cutoff = int(now) - 86400
    with contextlib.closing(_connect()) as conn:
        conn.execute('BEGIN')  # Both lines use the same snapshot during a concurrent flush.
        traffic = conn.execute('''
            SELECT kind, dir, SUM(n) FROM peer_traffic_recent
            WHERE ts > ? AND ts <= ?
              AND (transport = 'mail' OR kind IN ('rt_fallback', 'rt_invalid', 'peer_metrics_rt'))
            GROUP BY kind, dir ORDER BY kind, dir
        ''', (cutoff, int(now))).fetchall()
        rtt = conn.execute('''
            SELECT kind, transport, ms, ok FROM peer_rtt
            WHERE ts > ? AND ts <= ?
        ''', (cutoff, int(now))).fetchall()
    return traffic, rtt


# Below SQLite's historical limit of 999 parameters, including the journal cutoff.
_CLEANUP_BATCH_SIZE = 900


def get_last_cleanup_at() -> int | None:
    try:
        return int(get_config("last_cleanup_at") or "")
    except ValueError:
        return None


def _delete_old_rows(table, where, args, *, index=None, key="rowid"):
    source = table if index is None else f"{table} INDEXED BY {index}"
    total = 0
    while True:
        with _writer_transaction() as conn:
            deleted = conn.execute(
                f"DELETE FROM {table} WHERE ({key}) IN ("
                f"SELECT {key} FROM {source} WHERE {where} LIMIT ?)",
                (*args, _CLEANUP_BATCH_SIZE),
            ).rowcount
        total += deleted
        if deleted < _CLEANUP_BATCH_SIZE:
            return total
        time.sleep(0.001)


def _cleanup_journal_keys(cutoff):
    with contextlib.closing(_connect()) as reader:
        # The IDs of new outages are never reused, so new open outages cannot
        # acquire an expired start key while this pass is running.
        open_starts = {key for key, in reader.execute("""
            SELECT 'journal:incident_start:' || r.dc_chat_id || ':' || de.id
            FROM downtime_events de JOIN resources r ON r.id = de.resource_id
            WHERE de.went_up_at IS NULL
            UNION ALL
            SELECT 'journal:partial_start:' || r.dc_chat_id || ':' || po.id
            FROM partial_outages po JOIN resources r ON r.id = po.resource_id
            WHERE po.ended_at IS NULL
        """)}
        # The old LIKE matched mixed-case prefixes too. Each spelling has its
        # own narrow range in the existing binary config key index.
        for chars in product(*zip("journal", "JOURNAL")):
            prefix = "".join(chars)
            after = prefix + ":"
            while True:
                rows = reader.execute(
                    "SELECT key FROM config WHERE key >= ? AND key < ? "
                    "AND CAST(value AS INTEGER) < ? ORDER BY key LIMIT ?",
                    (after, prefix + ";", cutoff, _CLEANUP_BATCH_SIZE),
                ).fetchall()
                expired = [key for key, in rows if key not in open_starts]
                if expired:
                    marks = ",".join("?" * len(expired))
                    with _writer_transaction() as conn:
                        conn.execute(f"DELETE FROM config WHERE key IN ({marks}) AND CAST(value AS INTEGER) < ?",
                                     (*expired, cutoff))
                    time.sleep(0.001)
                if len(rows) < _CLEANUP_BATCH_SIZE:
                    break
                # Appending NUL advances just past this key, preserving any longer keys.
                after = rows[-1][0] + chr(0)


def cleanup_old_records(retention_days: int = 90) -> dict[str, int]:
    """Prune old events, resolved incidents, and stale peer measurements and metrics."""
    now = int(time.time())
    cutoff = now - (retention_days * 86400)
    meas_cutoff = now - (7 * 86400)
    journal_cutoff = now - 30 * 86400
    cleaned = {
        "downtime_events": _delete_old_rows("downtime_events", "went_up_at < ?", (cutoff,)),
        "incidents": _delete_old_rows("incidents", "status = 'resolved' AND resolved_at < ?", (cutoff,),
                                     index="idx_incidents_resolved"),
        "peer_measurements": _delete_old_rows("peer_measurements", "received_at < ?", (meas_cutoff,)),
        "probe_targets": _delete_old_rows("probe_targets", "last_seen < ?", (meas_cutoff,)),
        "peer_traffic": _delete_old_rows("peer_traffic", "day < date(?, 'unixepoch', '-29 days')", (now,)),
        "peer_traffic_recent": _delete_old_rows("peer_traffic_recent", "ts <= ?", (now - 86400,),
                                               key="ts, kind, transport, dir"),
        "mail_kind": _delete_old_rows("mail_kind", "day < date(?, 'unixepoch', '-29 days')", (now,)),
        "mail_kind_recent": _delete_old_rows("mail_kind_recent", "ts <= ?", (now - 86400,),
                                            key="ts, kind"),
        "peer_rtt": _delete_old_rows("peer_rtt", "ts < ?", (meas_cutoff,)),
        "partial_outages": _delete_old_rows("partial_outages", "ended_at < ?", (cutoff,)),
        "history_gaps": _delete_old_rows("history_gaps", "ended_at < ?", (cutoff,)),
        "chat_events": _delete_old_rows("chat_events", "ts < ?", (journal_cutoff,)),
        "ping_baselines": _delete_old_rows("ping_baselines", "updated_at < ?", (now - 30 * 86400,)),
    }
    _delete_old_rows("probe_target_requesters", "last_seen < ?", (meas_cutoff,), key="url, peer")  # with their targets
    _cleanup_journal_keys(journal_cutoff)
    with _writer_transaction() as conn:
        _clear_disabled_peer_rt(conn)
        conn.execute("INSERT OR REPLACE INTO config(key, value) VALUES ('last_cleanup_at', ?)",
                     (str(int(time.time())),))
    return cleaned


# Peer management functions
def get_local_node_name() -> str:
    global _local_node_name_cache
    while True:
        cached = _local_node_name_cache
        if cached is not None and cached[0] == DB_PATH:
            name = cached[1]
            break
        with _local_node_name_lock:
            db_path = DB_PATH
            generation = _local_node_name_generation
        name = get_config("node_name")
        with _local_node_name_lock:
            if generation == _local_node_name_generation and db_path == DB_PATH:
                _local_node_name_cache = (db_path, name)
                break
    return name or os.getenv("NODE_NAME", "Node-1")

def set_local_node_name(name: str):
    validate_monitor_fields(name=name)
    set_config("node_name", name.strip())

_FINGERPRINT_RE = re.compile(r'[0-9A-F]{40}|[0-9A-F]{64}')

def normalize_fingerprint(fp) -> str | None:
    """Returns an OpenPGP fingerprint as uppercase hex without separators (v4: 40, v6: 64 chars), or None."""
    if not isinstance(fp, str):
        return None
    cleaned = re.sub(r'[\s:]', '', fp).upper()
    return cleaned if _FINGERPRINT_RE.fullmatch(cleaned) else None

def add_or_update_peer(email: str, node_name: str = None, chat_id: int = None, last_seen: int = None, fingerprint: str = None):
    global quorum_generation
    quorum_generation += 1
    email = email.lower().strip()
    fingerprint = normalize_fingerprint(fingerprint)
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT node_name, chat_id, last_seen FROM peers WHERE email = ?", (email,))
        row = cursor.fetchone()
        if node_name is not None:
            node_name = str(node_name).strip()[:64]
            if not node_name or _peer_name_taken(cursor, email, node_name):
                node_name = None
        
        now = int(time.time())
        if row:
            curr_node, curr_chat, curr_seen = row
            new_node = node_name if node_name is not None else curr_node
            new_chat = chat_id if chat_id is not None else curr_chat
            new_seen = last_seen if last_seen is not None else (curr_seen or now)
            # A fingerprint is only filled in, never replaced: a different key means a different bot
            cursor.execute(
                "UPDATE peers SET node_name = ?, chat_id = ?, last_seen = ?, fingerprint = COALESCE(fingerprint, ?) WHERE email = ?",
                (new_node, new_chat, new_seen, fingerprint, email)
            )
            if fingerprint:
                stored_fp = cursor.execute("SELECT fingerprint FROM peers WHERE email = ?", (email,)).fetchone()[0]
                cursor.execute("UPDATE peer_measurements SET source_peer = ? WHERE source_peer = ?", (stored_fp, email))
                _prune_peer_measurements(cursor, stored_fp)
        else:
            n_name = node_name or "Remote-Node"
            while _peer_name_taken(cursor, email, n_name):
                n_name = "Remote-" + secrets.token_hex(8)
            c_id = chat_id
            s_time = last_seen or now
            cursor.execute(
                "INSERT INTO peers (email, node_name, chat_id, last_seen, fingerprint) VALUES (?, ?, ?, ?, ?)",
                (email, n_name, c_id, s_time, fingerprint)
            )

def find_peer(identifier: str) -> dict | None:
    """Looks a peer up by address, full fingerprint or a fingerprint prefix of at least 8 hex chars."""
    ident = (identifier or "").strip()
    if not ident:
        return None
    peer = get_peer(ident)
    if peer:
        return peer
    fp = re.sub(r'[\s:]', '', ident).upper()
    if len(fp) < 8 or not re.fullmatch(r'[0-9A-F]+', fp):
        return None
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM peers WHERE fingerprint LIKE ?", (fp + "%",)).fetchall()
        # An ambiguous prefix matches nothing rather than an arbitrary peer
        return dict(rows[0]) if len(rows) == 1 else None
    finally:
        conn.close()

def _drop_peer_probe_targets(cursor, email):
    """Stop scanning what only this peer asked for; targets another peer also asked for stay, owned by it."""
    cursor.execute("DELETE FROM probe_target_requesters WHERE peer = ?", (email,))
    cursor.execute("""UPDATE probe_targets SET source_peer = (SELECT MIN(peer) FROM probe_target_requesters r WHERE r.url = probe_targets.url)
                      WHERE source_peer = ? AND EXISTS (SELECT 1 FROM probe_target_requesters r WHERE r.url = probe_targets.url)""", (email,))
    cursor.execute("DELETE FROM probe_targets WHERE source_peer = ?", (email,))


def remove_peer(identifier: str) -> bool:
    global quorum_generation
    quorum_generation += 1
    peer = find_peer(identifier)
    if not peer:
        return False
    email = peer["email"]
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM peers WHERE email = ?", (email,))
        removed = cursor.rowcount > 0
        # Stop scanning targets that were mirrored from this peer
        _drop_peer_probe_targets(cursor, email)
        _peer_last_seen_updates.pop((DB_PATH, peer["fingerprint"]), None)
        return removed

def get_peer(email: str) -> dict | None:
    email = email.lower().strip()
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM peers WHERE email = ?", (email,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_peer_by_fingerprint(fingerprint: str) -> dict | None:
    fingerprint = normalize_fingerprint(fingerprint)
    if not fingerprint:
        return None
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM peers WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def bind_peer_identity(email: str, fingerprint: str = None, new_email: str = None, chat_id: int = None) -> dict | None:
    """Updates what is known about a peer row identified by `email` and returns the updated row.

    - `fingerprint` is stored if the row has none yet (a row bound to another key is left alone).
    - `new_email` (the address the peer currently sends from) replaces the stored address. Mirrored
      probe targets follow the peer. A stale row of the same bot under `new_email` (no key, or the
      same key) is dropped; a row under `new_email` that belongs to another key blocks the rename.
    - `chat_id` replaces the stored 1:1 chat.
    """
    email = email.lower().strip()
    fingerprint = normalize_fingerprint(fingerprint)
    new_email = (new_email or "").lower().strip() or None
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        # Row access by name on this cursor only: the shared writer connection must keep returning tuples
        cursor.row_factory = sqlite3.Row
        row = cursor.execute("SELECT * FROM peers WHERE email = ?", (email,)).fetchone()
        if not row:
            return None
        if fingerprint and not row["fingerprint"]:
            cursor.execute("UPDATE peers SET fingerprint = ? WHERE email = ?", (fingerprint, email))
            cursor.execute("UPDATE peer_measurements SET source_peer = ? WHERE source_peer = ?", (fingerprint, email))
            _prune_peer_measurements(cursor, fingerprint)
        if chat_id is not None and row["chat_id"] != chat_id:
            cursor.execute("UPDATE peers SET chat_id = ? WHERE email = ?", (chat_id, email))
        own_fp = row["fingerprint"] or fingerprint
        if new_email and new_email != email:
            other = cursor.execute("SELECT fingerprint FROM peers WHERE email = ?", (new_email,)).fetchone()
            if other and other["fingerprint"] and other["fingerprint"] != own_fp:
                new_email = None
            else:
                if other:
                    cursor.execute("DELETE FROM peers WHERE email = ?", (new_email,))
                    _drop_peer_probe_targets(cursor, new_email)
                cursor.execute("UPDATE peers SET email = ? WHERE email = ?", (new_email, email))
                cursor.execute("UPDATE probe_targets SET source_peer = ? WHERE source_peer = ?", (new_email, email))
                cursor.execute("UPDATE OR REPLACE probe_target_requesters SET peer = ? WHERE peer = ?", (new_email, email))
                if not own_fp:
                    cursor.execute("UPDATE peer_measurements SET source_peer = ? WHERE source_peer = ?", (new_email, email))
                    _prune_peer_measurements(cursor, new_email)
                email = new_email
        updated = cursor.execute("SELECT * FROM peers WHERE email = ?", (email,)).fetchone()
        return dict(updated) if updated else None

def get_peer_by_chat_id(chat_id: int) -> dict | None:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM peers WHERE chat_id = ?", (chat_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_all_peers() -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM peers ORDER BY node_name ASC")
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def peer_last_seen_update(fingerprint: str) -> int | None:
    """In-memory activity hint for realtime rejoin checks."""
    return _peer_last_seen_updates.get((DB_PATH, fingerprint))

def update_peer_last_seen(email: str | None, timestamp: int = None, *, min_interval: int = 0,
                          fingerprint: str | None = None, chat_id: int | None = None) -> tuple[bool, int, dict | None]:
    """
    Updates peer last_seen timestamp.
    If the peer was previously marked offline, recovers it and returns:
    (was_recovered, downtime_seconds, peer_dict).
    """
    now = timestamp if timestamp is not None else int(time.time())
    with _write_lock:
        with _writer_transaction() as conn:
            cursor = conn.cursor()
            where = "fingerprint = ? AND chat_id = ?" if fingerprint else "email = ?"
            key = (fingerprint, chat_id) if fingerprint else (email.lower().strip(),)
            cursor.execute(f"SELECT email, node_name, chat_id, last_seen, is_offline, went_offline_at, fingerprint "
                           f"FROM peers WHERE {where}", key)
            row = cursor.fetchone()
            if not row:
                return False, 0, None
            if min_interval and not row[4] and now - (row[3] or 0) < min_interval:
                return False, 0, None

            peer = {
                "email": row[0],
                "node_name": row[1],
                "chat_id": row[2],
                "last_seen": row[3],
                "is_offline": row[4],
                "went_offline_at": row[5],
            }
            was_offline = (peer.get("is_offline") == 1)
            went_offline_at = peer.get("went_offline_at") or 0
            downtime = max(1, now - went_offline_at) if was_offline and went_offline_at > 0 else 0

            cursor.execute("UPDATE peers SET last_seen = ?, is_offline = 0, went_offline_at = 0 WHERE email = ?",
                           (now, row[0]))
        if row[6]:
            hint_key = (DB_PATH, row[6])
            _peer_last_seen_updates[hint_key] = max(now, _peer_last_seen_updates.get(hint_key, now))
    return was_offline, downtime, peer

def audit_peers_offline(threshold_seconds: int = 360, now: int = None, thresholds: dict = None) -> list[dict]:
    """
    Finds active peers that have stopped responding (last_seen older than threshold)
    and marks them offline, returning list of newly offline peers.
    thresholds: email -> seconds based on the peer's advertised telemetry interval.
    """
    cur_time = now if now is not None else int(time.time())
    thresholds = thresholds or {}
    cutoff = cur_time - min([threshold_seconds] + list(thresholds.values()))
    newly_offline = []
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT email, node_name, chat_id, last_seen, is_offline, went_offline_at FROM peers 
            WHERE last_seen > 0 AND last_seen < ? AND (is_offline IS NULL OR is_offline = 0)
        ''', (cutoff,))
        rows = cursor.fetchall()
        for r in rows:
            if r[3] >= cur_time - thresholds.get(r[0], threshold_seconds):
                continue  # silent for less than its own threshold
            p = {
                "email": r[0],
                "node_name": r[1],
                "chat_id": r[2],
                "last_seen": r[3],
                "is_offline": 1,
                "went_offline_at": cur_time,
            }
            cursor.execute('''
                UPDATE peers 
                SET is_offline = 1, went_offline_at = ? 
                WHERE email = ?
            ''', (cur_time, p["email"]))
            newly_offline.append(p)
    return newly_offline

# One-time peering invite tokens (issued by /invitepeer, consumed by an incoming HELLO)
PEER_INVITE_TTL_SECONDS = 24 * 3600

def create_peer_invite_token(ttl_seconds: int = PEER_INVITE_TTL_SECONDS, now: int = None) -> str:
    cur_time = now if now is not None else int(time.time())
    token = secrets.token_urlsafe(18)
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM peer_invites WHERE expires_at < ?", (cur_time,))
        cursor.execute("INSERT INTO peer_invites (token, expires_at) VALUES (?, ?)", (token, cur_time + ttl_seconds))
    return token

def consume_peer_invite_token(token: str, now: int = None) -> bool:
    """Returns True and invalidates the token if it is known and not expired."""
    if not token or not isinstance(token, str):
        return False
    cur_time = now if now is not None else int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM peer_invites WHERE token = ? AND expires_at >= ?", (token.strip(), cur_time))
        return cursor.rowcount > 0

# Sources: bound Bouncer clients that may ask for relay verdicts (3.3.0). One-time invite tokens
# (issued by /invitesource, consumed by an incoming SRC_HELLO) live in their own table: a token of the
# peer table would let its holder become a peer (and the reverse).
SOURCE_INVITE_TTL_SECONDS = 3600
SOURCE_URL_CHUNK = 500  # stay below SQLite's bound-parameter limit

def create_source_invite(ttl_seconds: int = SOURCE_INVITE_TTL_SECONDS, now: int = None) -> str:
    cur_time = now if now is not None else int(time.time())
    token = secrets.token_urlsafe(18)
    with _writer_transaction() as conn:
        conn.execute("DELETE FROM source_invites WHERE expires_at < ?", (cur_time,))
        conn.execute("INSERT INTO source_invites (token, expires_at) VALUES (?, ?)", (token, cur_time + ttl_seconds))
    return token

def bind_source_with_token(token, fingerprint, email: str, name: str, chat_id: int, version: str = "",
                           caps: list | None = None, now: int = None) -> str:
    """Binds `fingerprint` as a source with a one-time invite token, in one transaction. Returns "ok",
    "bad_token", "is_peer" (the key already belongs to a peer), "exists" (already a source) or "bad_key".
    The token is spent only on "ok": a peer or a known source cannot burn it."""
    fingerprint = normalize_fingerprint(fingerprint)
    if not fingerprint:
        return "bad_key"
    if not token or not isinstance(token, str):
        return "bad_token"
    cur_time = now if now is not None else int(time.time())
    with _writer_transaction() as conn:
        if conn.execute("SELECT 1 FROM peers WHERE fingerprint = ?", (fingerprint,)).fetchone():
            return "is_peer"
        if conn.execute("SELECT 1 FROM sources WHERE fingerprint = ?", (fingerprint,)).fetchone():
            return "exists"
        spent = conn.execute("DELETE FROM source_invites WHERE token = ? AND expires_at >= ?",
                             (token.strip(), cur_time))
        if spent.rowcount < 1:
            return "bad_token"
        conn.execute(
            "INSERT INTO sources (fingerprint, email, name, chat_id, created_at, last_seen, version, caps, enabled) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)",
            (fingerprint, (email or "").lower().strip(), (name or "Source").strip()[:64], chat_id, cur_time, cur_time,
             (version or "")[:32], json.dumps(caps or [])))
    return "ok"

def get_source_by_fingerprint(fingerprint: str) -> dict | None:
    fingerprint = normalize_fingerprint(fingerprint)
    if not fingerprint:
        return None
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM sources WHERE fingerprint = ?", (fingerprint,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()

def get_all_sources() -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM sources ORDER BY created_at ASC")]
    finally:
        conn.close()

def touch_source(fingerprint: str, *, email: str = None, chat_id: int = None, version: str = None,
                 caps: list | None = None, now: int = None):
    """Records activity of a bound source and follows its address and chat (the key is the identity)."""
    fingerprint = normalize_fingerprint(fingerprint)
    if not fingerprint:
        return
    cur_time = now if now is not None else int(time.time())
    sets, args = ["last_seen = ?"], [cur_time]
    if email:
        sets.append("email = ?"); args.append(email.lower().strip())
    if chat_id:
        sets.append("chat_id = ?"); args.append(chat_id)
    if version is not None:
        sets.append("version = ?"); args.append(str(version)[:32])
    if caps is not None:
        sets.append("caps = ?"); args.append(json.dumps(caps))
    with _writer_transaction() as conn:
        conn.execute(f"UPDATE sources SET {', '.join(sets)} WHERE fingerprint = ?", (*args, fingerprint))

def find_source(identifier: str) -> dict | None:
    """A source by name, by a fingerprint suffix of at least 8 hex digits, or by address. Ambiguous -> None."""
    ident = (identifier or "").strip().lower()
    if not ident:
        return None
    hits = [s for s in get_all_sources()
            if ident in (s["fingerprint"].lower(), (s.get("name") or "").lower(), (s.get("email") or "").lower())
            or (len(ident) >= 8 and re.fullmatch(r"[0-9a-f]+", ident) and s["fingerprint"].lower().endswith(ident))]
    return hits[0] if len(hits) == 1 else None

def remove_source(fingerprint: str) -> bool:
    fingerprint = normalize_fingerprint(fingerprint)
    if not fingerprint:
        return False
    with _writer_transaction() as conn:
        return conn.execute("DELETE FROM sources WHERE fingerprint = ?", (fingerprint,)).rowcount > 0

def get_source_monitors(urls, config_keys=(), local_node=None) -> tuple[list[dict], dict]:
    """(monitors, settings): the monitors whose url is one of `urls` (compared case-insensitively: tcp
    targets are stored as typed) and the config values for `config_keys`, all from ONE connection, in
    chunks below the bound-parameter limit. Only the columns an answer needs.

    With `local_node` (this node's name) each monitor also carries `local_status` and `local_checked`: this
    node's own latest measurement of the target (peer_measurements, one primary-key probe per row inside the
    same statement, no further query). Both are NULL when there is none."""
    urls = list(dict.fromkeys(u.lower() for u in urls))
    rows = []
    conn = _connect()
    try:
        configs = dict(conn.execute(
            f"SELECT key, value FROM config WHERE key IN ({','.join('?' * len(config_keys))})", list(config_keys))
        ) if config_keys else {}
        conn.row_factory = sqlite3.Row
        columns = ("r.id, r.dc_chat_id, r.url, r.type, r.status, r.alert_state, r.last_checked, r.interval, "
                   "r.maintenance_until, r.last_latency_ms, r.last_changed, r.last_votes")
        join, lead = "", []
        if local_node is not None:
            columns += ", m.status AS local_status, m.last_checked AS local_checked"
            join, lead = " LEFT JOIN peer_measurements m ON m.url = r.url AND m.node_name = ?", [local_node]
        for i in range(0, len(urls), SOURCE_URL_CHUNK):
            chunk = urls[i:i + SOURCE_URL_CHUNK]
            marks = ",".join("?" * len(chunk))
            rows.extend(dict(r) for r in conn.execute(
                f"SELECT {columns} FROM resources r{join} WHERE lower(r.url) IN ({marks})", lead + chunk))
    finally:
        conn.close()
    return rows, configs

# Which local monitors are disclosed to peers: "admin" (chats the admin is in), "all" or "none"
PEER_SHARE_SCOPES = ("admin", "all", "none")

def peer_share_scope_from(stored) -> str:
    scope = (stored or os.getenv("PEER_SHARE_SCOPE", "admin")).strip().lower()
    return scope if scope in PEER_SHARE_SCOPES else "admin"

def get_peer_share_scope() -> str:
    return peer_share_scope_from(get_config("peer_share_scope"))

def set_peer_share_scope(scope: str):
    scope = (scope or "").strip().lower()
    if scope not in PEER_SHARE_SCOPES:
        raise ValueError(f"Unknown peer share scope: {scope}")
    set_config("peer_share_scope", scope)

PEER_RT_FLAGS = ("off", "canary", "on")
PEER_RT_MODES = ("auto", "on", "off")
_CLEAR_PEER_RT = """
    UPDATE peers SET rt_cid = NULL, rt_msg_id = NULL, rt_key_out = NULL,
                     rt_key_in = NULL, rt_created_at = NULL, rt_offer_cid = NULL,
                     rt_offer_msg_id = NULL, rt_offer_key = NULL, rt_offer_at = NULL,
                     rt_lost = NULL, rt_reset_at = NULL,
                     rt_advert_at = NULL, rt_rejoin_at = NULL, rt_rejoin_step = NULL
"""


def get_peer_rt_flag() -> str:
    flag = get_config("peer_rt")
    return flag if flag in PEER_RT_FLAGS else "off"


def set_peer_rt_capability(fingerprint: str, supported: bool, *, timestamp=None, msg_id=None):
    """Remember a bound peer's last advertised rt1 capability across restarts."""
    with _writer_transaction() as conn:
        conn.execute("""
            UPDATE peers SET rt_capable = ?, rt_caps_timestamp = COALESCE(?, rt_caps_timestamp),
                             rt_caps_msg_id = COALESCE(?, rt_caps_msg_id) WHERE fingerprint = ?
        """, (supported, timestamp, msg_id, fingerprint))
        if not supported:
            conn.execute(_CLEAR_PEER_RT + ", rt_disabled_cid = NULL WHERE fingerprint = ?", (fingerprint,))


def reserve_peer_caps_announcement(peer: dict, now: float, change_attempts: list[float] | None) -> bool:
    """Charge the attempt before calling the core, even if sending fails."""
    with _writer_transaction() as conn:
        return conn.execute("""
            UPDATE peers SET caps_announce_attempt_at = ?, caps_change_attempts = COALESCE(?, caps_change_attempts)
            WHERE email = ? AND chat_id = ? AND fingerprint IS ? AND caps_announce_attempt_at IS ?
        """, (now, json.dumps(change_attempts) if change_attempts is not None else None,
              peer["email"], peer["chat_id"], peer["fingerprint"], peer["caps_announce_attempt_at"])).rowcount > 0


def record_peer_caps_announcement(chat_id: int, identity: str, at: float, caps: str) -> bool:
    with _writer_transaction() as conn:
        return conn.execute("""
            UPDATE peers SET caps_announce_value = ?
            WHERE chat_id = ? AND COALESCE(fingerprint, email) = ? AND caps_announce_attempt_at = ?
        """, (caps, chat_id, identity, at)).rowcount > 0


def _clear_disabled_peer_rt(conn):
    # Keep the recipient's last CID for RT_RESET after re-enabling. Never keep its keys.
    conn.execute(_CLEAR_PEER_RT + """
        , rt_disabled_cid = CASE WHEN rt_received_offer_at IS NOT NULL THEN rt_cid END
        WHERE COALESCE(rt_cid, rt_offer_at) IS NOT NULL AND (rt_mode = 'off' OR NOT EXISTS (
              SELECT 1 FROM config WHERE key = 'peer_rt'
              AND (value = 'on' OR (value = 'canary' AND peers.rt_mode = 'on'))
          ))
    """)


def set_peer_rt_flag(flag: str):
    flag = flag.strip().lower()
    if flag not in PEER_RT_FLAGS:
        raise ValueError(f"Unknown peer channel flag: {flag}")
    with _writer_transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('peer_rt', ?)", (flag,))
        _clear_disabled_peer_rt(conn)


def set_peer_rt_mode(email: str, mode: str) -> bool:
    mode = mode.strip().lower()
    if mode not in PEER_RT_MODES:
        raise ValueError(f"Unknown peer channel mode: {mode}")
    with _writer_transaction() as conn:
        changed = conn.execute("UPDATE peers SET rt_mode = ? WHERE email = ?",
                               (mode, email.lower().strip())).rowcount > 0
        if changed:
            _clear_disabled_peer_rt(conn)
        return changed


def get_peer_rt(fingerprint: str) -> dict | None:
    peer = get_peer_by_fingerprint(fingerprint)
    fields = ("rt_cid", "rt_msg_id", "rt_key_out", "rt_key_in", "rt_created_at", "rt_mode")
    return {key: peer[key] for key in fields} if peer else None


def set_peer_rt(fingerprint: str, *, cid: str, msg_id: int, key_out: bytes,
                key_in: bytes, created_at: int, received_offer_at: int | None = None) -> bool:
    """Store the local carrier and both directional keys together."""
    fingerprint = normalize_fingerprint(fingerprint)
    with _writer_transaction() as conn:
        if received_offer_at is None:
            conn.execute("""
                UPDATE peer_rt_offer_attempts SET accepted = 1
                WHERE fingerprint = ? AND attempted_at = (
                    SELECT rt_offer_at FROM peers WHERE fingerprint = ?
                    AND rt_offer_cid = ? AND rt_offer_msg_id = ?
                )
            """, (fingerprint, fingerprint, cid, msg_id))
        return conn.execute("""
            UPDATE peers SET rt_cid = ?, rt_msg_id = ?, rt_key_out = ?, rt_key_in = ?, rt_created_at = ?,
                             rt_offer_cid = NULL, rt_offer_msg_id = NULL, rt_offer_key = NULL,
                             rt_received_offer_at = ?, rt_lost = NULL, rt_disabled_cid = NULL,
                             rt_advert_at = NULL, rt_rejoin_at = NULL, rt_rejoin_step = NULL
            WHERE email = (SELECT email FROM peers WHERE fingerprint = ? LIMIT 1)
        """, (cid, msg_id, key_out, key_in, created_at, received_offer_at, fingerprint)).rowcount > 0


def clear_peer_rt(fingerprint: str):
    with _writer_transaction() as conn:
        conn.execute(_CLEAR_PEER_RT + ", rt_disabled_cid = NULL WHERE fingerprint = ?", (normalize_fingerprint(fingerprint),))


def reserve_peer_rt_advert(fingerprint, msg_id, cid, now, cooldown, rejoin_at, rejoin_step):
    """Charge before calling the core, including failed or interrupted attempts."""
    with _writer_transaction() as conn:
        return conn.execute("""
            UPDATE peers SET rt_advert_at = ?, rt_rejoin_at = ?, rt_rejoin_step = ?
            WHERE fingerprint = ? AND rt_msg_id = ? AND rt_cid = ? AND COALESCE(rt_lost, 0) = 0
              AND (rt_advert_at IS NULL OR rt_advert_at <= ?)
        """, (now, rejoin_at, rejoin_step, fingerprint, msg_id, cid, now - cooldown)).rowcount > 0


def reset_peer_rt_rejoin(fingerprint, msg_id, cid):
    with _writer_transaction() as conn:
        conn.execute("""
            UPDATE peers SET rt_rejoin_at = NULL, rt_rejoin_step = NULL
            WHERE fingerprint = ? AND rt_msg_id = ? AND rt_cid = ?
        """, (fingerprint, msg_id, cid))


def reserve_peer_rt_offer(fingerprint: str, now: int, retry: int, hourly_limit: int, *, retry_now=False) -> bool:
    """Charge the attempt before calling the core, even if sending fails."""
    with _writer_transaction() as conn:
        conn.execute("DELETE FROM peer_rt_offer_attempts WHERE attempted_at <= ?", (now - 3600,))
        attempts = conn.execute("SELECT fingerprint, attempted_at, accepted FROM peer_rt_offer_attempts").fetchall()
        if len(attempts) >= hourly_limit or (not retry_now and any(
                fp == fingerprint and not accepted and now - at < retry for fp, at, accepted in attempts)):
            return False
        # The caller has checked the pending offer's lifetime. Retire it so a failed
        # replacement starts the short retry window and cannot inherit a stale ACCEPT.
        if not conn.execute("""
            UPDATE peers SET rt_offer_at = ?, rt_offer_cid = NULL,
                             rt_offer_msg_id = NULL, rt_offer_key = NULL WHERE fingerprint = ?
            AND (rt_offer_at IS NULL OR rt_offer_at <= ?)
        """, (now, fingerprint, now - retry)).rowcount:
            return False
        conn.execute("INSERT INTO peer_rt_offer_attempts (fingerprint, attempted_at) VALUES (?, ?)", (fingerprint, now))
        return True


def save_peer_rt_offer(fingerprint: str, cid: str, msg_id: int, key: bytes):
    with _writer_transaction() as conn:
        conn.execute("""
            UPDATE peers SET rt_offer_cid = ?, rt_offer_msg_id = ?, rt_offer_key = ?
            WHERE fingerprint = ?
        """, (cid, msg_id, key, fingerprint))


def mark_peer_rt_lost(msg_id: int, *, replace_confirmed: bool = False) -> bool:
    with _writer_transaction() as conn:
        # A trusted RESET can replace a confirmed carrier without waiting for the
        # retry floor. A newer attempt (including a failed send) keeps its cooldown.
        active = conn.execute("""
            UPDATE peers SET rt_lost = 1, rt_offer_at = CASE
                WHEN ? AND rt_offer_msg_id IS NULL AND rt_offer_at <= rt_created_at THEN NULL
                ELSE rt_offer_at END
            WHERE rt_msg_id = ?
        """, (replace_confirmed, msg_id)).rowcount
        pending = conn.execute("""
            UPDATE peers SET rt_offer_cid = NULL, rt_offer_msg_id = NULL, rt_offer_key = NULL
            WHERE rt_offer_msg_id = ?
        """, (msg_id,)).rowcount
        return active > 0 or pending > 0


def reserve_peer_rt_reset(fingerprint: str, now: int) -> bool:
    with _writer_transaction() as conn:
        return conn.execute("""
            UPDATE peers SET rt_reset_at = ? WHERE fingerprint = ?
            AND (rt_reset_at IS NULL OR rt_reset_at <= ?)
        """, (now, fingerprint, now - 3600)).rowcount > 0


def get_peer_rt_message_ids() -> set[int]:
    with contextlib.closing(_connect()) as conn:
        return {r[0] for r in conn.execute("""
            SELECT rt_msg_id FROM peers WHERE rt_msg_id IS NOT NULL
            UNION SELECT rt_offer_msg_id FROM peers WHERE rt_offer_msg_id IS NOT NULL
        """)}


# Peer measurements (remote probe telemetry)
def save_peer_measurement(url: str, node_name: str, status: str, latency_ms: int | None = None, error_msg: str = None,
                          last_checked: int = None, source_peer: str = None, *, local: bool = False):
    now = int(time.time())
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        if local:
            # A probe may have finished under the previous name while a rename was in progress.
            node_name = get_local_node_name()
        source = None if local else _measurement_source(cursor, node_name, source_peer)
        _upsert_peer_measurement(cursor, url, node_name, status, latency_ms, error_msg,
                                 _clamp_measurement_time(last_checked, now), now, source_peer=source)
        if source is not None:
            _prune_peer_measurements(cursor, source)


def _clamp_measurement_time(claimed, now):
    try:
        return min(now + 60, max(now - 7 * 86400, int(claimed))) if claimed is not None else now
    except (ValueError, TypeError, OverflowError):
        return now


def _measurement_source(cursor, node_name, source_peer=None):
    if source_peer:
        return source_peer
    row = cursor.execute("SELECT COALESCE(fingerprint, email) FROM peers WHERE node_name = ?", (node_name,)).fetchone()
    if row:
        return row[0]
    # Preserve callers that save a local result without supplying a source.
    return None if node_name == get_local_node_name() else node_name


def _prune_peer_measurements(cursor, source):
    if cursor.execute("SELECT 1 FROM peer_measurements WHERE source_peer = ? LIMIT 1 OFFSET 1000",
                      (source,)).fetchone() is None:
        return
    cursor.execute("DELETE FROM peer_measurements WHERE rowid IN ("
                   "SELECT rowid FROM peer_measurements WHERE source_peer = ? "
                   "ORDER BY received_at DESC, rowid DESC LIMIT -1 OFFSET 1000)", (source,))


def _upsert_peer_measurement(cursor, url, node_name, status, latency_ms, error_msg, now, received_at=None, *, source_peer):
    received_at = int(time.time()) if received_at is None else received_at
    cursor.execute('''
        INSERT INTO peer_measurements (url, node_name, status, latency_ms, error_msg, last_checked, received_at, source_peer)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(url, node_name) DO UPDATE SET
            status = excluded.status,
            latency_ms = excluded.latency_ms,
            error_msg = excluded.error_msg,
            last_checked = excluded.last_checked,
            received_at = excluded.received_at,
            source_peer = excluded.source_peer
        WHERE peer_measurements.source_peer IS NOT NULL OR excluded.source_peer IS NULL
    ''', (url, node_name, status, latency_ms, error_msg, now, received_at, source_peer))

def save_peer_measurements_batch(node_name: str, metrics_list: list[dict], source_peer: str = None):
    if not metrics_list:
        return
    clean_node = (node_name or "Remote-Node").strip()[:64]
    now = int(time.time())
    
    rows = []
    for item in metrics_list[:200]:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        try:
            validate_monitor_fields(url=url, name=item.get("name"), keyword=item.get("expected_keyword"))
        except ValueError:
            continue
        if not url:
            continue
        if is_node_target_ignored(clean_node, url):
            continue
        status = str(item.get("status") or "unknown").strip().lower()
        if status not in ("up", "down", "unknown", "paused"):
            status = "unknown"
        raw_lat = item.get("latency_ms")
        latency_ms = None
        if raw_lat is not None:
            try:
                lat_int = int(raw_lat)
                if 0 <= lat_int <= 600000:
                    latency_ms = lat_int
            except (ValueError, TypeError):
                latency_ms = None
        err = item.get("error_msg")
        error_msg = str(err)[:500] if err else None
        checked_ts = _clamp_measurement_time(item.get("last_checked"), now)
        rows.append((url, clean_node, status, latency_ms, error_msg, checked_ts))

    if not rows:
        return

    with _writer_transaction() as conn:
        cursor = conn.cursor()
        source = _measurement_source(cursor, clean_node, source_peer)
        for row in rows:
            _upsert_peer_measurement(cursor, *row, now, source_peer=source)
        if source is not None:
            _prune_peer_measurements(cursor, source)

def get_held_reports(newer_than: float) -> list[tuple]:
    """(url, node, until_ts, streak) of the holds that ended after newer_than; older rows are dropped."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM held_reports WHERE until_ts < ?", (newer_than,))
        cursor.execute("SELECT url, node, until_ts, streak FROM held_reports")
        return cursor.fetchall()

def set_held_report(url: str, node: str, until_ts: float, streak: int):
    with _writer_transaction() as conn:
        conn.cursor().execute(
            "INSERT OR REPLACE INTO held_reports (url, node, until_ts, streak) VALUES (?, ?, ?, ?)",
            (url, node, until_ts, streak))

def delete_held_report(url: str, node: str):
    with _writer_transaction() as conn:
        conn.cursor().execute("DELETE FROM held_reports WHERE url = ? AND node = ?", (url, node))

def set_peer_version(email: str, version: str):
    with _writer_transaction() as conn:
        conn.cursor().execute("UPDATE peers SET version = ? WHERE email = ?", (version, email))

def get_ping_baseline(ip: str) -> float | None:
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT rtt_ms FROM ping_baselines WHERE ip = ?", (ip,))
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        conn.close()

def set_ping_baseline(ip: str, rtt_ms: float):
    with _writer_transaction() as conn:
        conn.cursor().execute(
            "INSERT OR REPLACE INTO ping_baselines (ip, rtt_ms, updated_at) VALUES (?, ?, ?)",
            (ip, rtt_ms, int(time.time())))

def set_ping_baselines(baselines: dict) -> None:
    """Stores many ping baselines (ip -> ms) in one transaction."""
    now = int(time.time())
    with _writer_transaction() as conn:
        conn.executemany("INSERT OR REPLACE INTO ping_baselines (ip, rtt_ms, updated_at) VALUES (?, ?, ?)",
                         [(ip, rtt, now) for ip, rtt in baselines.items()])


def get_peer_measurements_for_url(url: str, *, remote_only: bool = False) -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        source_filter = " AND source_peer IS NOT NULL" if remote_only else ""
        cursor.execute(f"SELECT * FROM peer_measurements WHERE url = ?{source_filter} ORDER BY node_name ASC", (url,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_peer_measurements_for_urls(urls, *, remote_only: bool = False) -> dict:
    """{url: rows} for many urls from one connection (rows as in get_peer_measurements_for_url)."""
    urls = list(dict.fromkeys(urls))
    out = {}
    if not urls:
        return out
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        source_filter = " AND source_peer IS NOT NULL" if remote_only else ""
        for start in range(0, len(urls), 500):  # stay under SQLite's variable limit
            chunk = urls[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for row in conn.execute(f"SELECT * FROM peer_measurements WHERE url IN ({marks}){source_filter} "
                                    "ORDER BY node_name ASC", chunk):
                out.setdefault(row["url"], []).append(dict(row))
        return out
    finally:
        conn.close()


def get_all_peer_measurements() -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM peer_measurements ORDER BY url, node_name ASC")
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_remote_measurement_counts() -> dict[str, int]:
    conn = _connect()
    try:
        rows = conn.execute("""
            SELECT node_name, COUNT(*) FROM peer_measurements
            WHERE source_peer IS NOT NULL GROUP BY node_name
        """).fetchall()
        return dict(rows)
    finally:
        conn.close()

# Remote probe targets functions
MAX_PROBE_TARGETS_PER_PEER = 200
MAX_PROBE_TARGETS_TOTAL = max(1, int(os.getenv("MAX_PROBE_TARGETS_TOTAL", "2000")))  # active mirrored targets over all peers

def save_probe_targets_batch(targets: list[dict], source_peer: str = None, max_per_source: int = MAX_PROBE_TARGETS_PER_PEER):
    if not targets:
        return
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT url FROM ignored_probe_targets")
        ignore_patterns = [row[0] for row in cursor.fetchall()]

        now = int(time.time())
        # Cap how many active probe targets a single requester can make this node scan
        known_urls = set()
        if source_peer and max_per_source:
            cursor.execute(
                "SELECT url FROM probe_target_requesters WHERE peer = ? AND last_seen >= ?",
                (source_peer, now - 86400)
            )
            known_urls = set(row[0] for row in cursor.fetchall())
        new_slots = max(0, max_per_source - len(known_urls)) if (source_peer and max_per_source) else None
        # Whatever the sources, the active mirrored targets stay bounded in total; a URL some peer already
        # asked for costs no slot
        active_urls = {row[0] for row in cursor.execute("SELECT url FROM probe_targets WHERE last_seen >= ?", (now - 86400,))}
        total_slots = max(0, MAX_PROBE_TARGETS_TOTAL - len(active_urls))

        rows = []
        for item in targets[:200]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            try:
                validate_monitor_fields(url=url, name=item.get("name"), keyword=item.get("expected_keyword"))
            except ValueError:
                continue
            if not url or is_local_only_url(url) or target_matches_ignore(url, ignore_patterns):
                continue
            if url not in known_urls:
                if (url not in active_urls and total_slots <= 0) or (new_slots is not None and new_slots <= 0):
                    continue
                if url not in active_urls:
                    total_slots -= 1
                    active_urls.add(url)
                if new_slots is not None:
                    new_slots -= 1
                known_urls.add(url)
            name = str(item.get("name") or url[:MAX_NAME_LENGTH]).strip()
            chk_type = str(item.get("type") or "http").strip().lower()
            if chk_type not in ("http", "tcp", "ping", "smtp", "imaps"):
                chk_type = "http"
            raw_kw = item.get("expected_keyword")
            kw = str(raw_kw).strip()[:200] if raw_kw else None
            raw_method = item.get("http_method")
            method = str(raw_method).strip().upper()[:10] if raw_method else None
            rows.append((url, name, chk_type, kw, method, source_peer, now))

        if rows:
            # The check settings stay with the peer that owns the target while it still asks for it (its own
            # requester row seen in the last day); another requester only keeps the target alive (last_seen).
            # Staleness is read from the owner's requester row, which this send has not touched yet (the
            # requester rows are written after this statement), in the one batched statement.
            owns = ("(probe_targets.source_peer IS excluded.source_peer OR probe_targets.source_peer IS NULL "
                    "OR NOT EXISTS (SELECT 1 FROM probe_target_requesters r WHERE r.url = probe_targets.url "
                    "AND r.peer = probe_targets.source_peer AND r.last_seen >= excluded.last_seen - 86400))")
            cursor.executemany(f'''
                INSERT INTO probe_targets (url, name, type, expected_keyword, http_method, source_peer, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    name = CASE WHEN {owns} THEN excluded.name ELSE probe_targets.name END,
                    type = CASE WHEN {owns} THEN excluded.type ELSE probe_targets.type END,
                    expected_keyword = CASE WHEN {owns} THEN excluded.expected_keyword ELSE probe_targets.expected_keyword END,
                    http_method = CASE WHEN {owns} THEN COALESCE(excluded.http_method, probe_targets.http_method)
                                       ELSE probe_targets.http_method END,
                    source_peer = CASE WHEN {owns} THEN COALESCE(excluded.source_peer, probe_targets.source_peer)
                                       ELSE probe_targets.source_peer END,
                    last_seen = excluded.last_seen
            ''', rows)
            if source_peer:
                cursor.executemany(
                    "INSERT INTO probe_target_requesters (url, peer, last_seen) VALUES (?, ?, ?) "
                    "ON CONFLICT(url, peer) DO UPDATE SET last_seen = excluded.last_seen",
                    [(r[0], source_peer, now) for r in rows])


def get_probe_requesters(max_age_seconds: int = 86400) -> dict:
    """{url: [peers that asked for it in the last day]} from one query, for the telemetry pass."""
    conn = _connect()
    try:
        out = {}
        for url, peer in conn.execute("SELECT url, peer FROM probe_target_requesters WHERE last_seen >= ?",
                                      (int(time.time()) - max_age_seconds,)):
            out.setdefault(url, []).append(peer)
        return out
    finally:
        conn.close()


def get_active_probe_targets(max_age_seconds: int = 86400) -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        min_seen = int(time.time()) - max_age_seconds
        cursor.execute("SELECT * FROM probe_targets WHERE last_seen >= ? ORDER BY url ASC", (min_seen,))
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def update_probe_target_result(url: str, status: str, latency_ms: int = None, error_msg: str = None):
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        now = int(time.time())
        cursor.execute('''
            UPDATE probe_targets
            SET last_checked = ?, last_status = ?, last_latency_ms = ?, last_error = ?,
                down_since = CASE WHEN ? = 'down' THEN COALESCE(down_since, ?) ELSE NULL END
            WHERE url = ?
        ''', (now, status, latency_ms, error_msg, status, now, url))

# Ignored probe targets (excluded from remote scanning on this probe node).
# An entry is a target as written (`https://site/`, `host:25`), a host (`site.example`: every
# target on it) or a pattern with `*` (`*:25`, `*.testrun.org`). Each is compared with the
# target's address, its host and its host:port (http/https with their default port).
_TCP_TARGET_RE = re.compile(r'^\[([^\]]+)\]:(\d+)$|^([^:\[\]/]+):(\d+)$')

def _target_match_keys(url: str) -> set:
    u = (url or "").strip().lower()
    keys = {u, u.rstrip("/")}
    host, port = None, None
    if "://" in u:
        try:
            parsed = urlparse(u)
            host = parsed.hostname
            port = parsed.port or {"https": 443, "http": 80, "smtp": 25, "imaps": 993}.get(parsed.scheme)
        except ValueError:
            pass
    else:
        m = _TCP_TARGET_RE.match(u)
        if m:
            host, port = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        else:
            host = u  # ping target (host name or IP)
    if host:
        keys.add(host)
        if port:
            keys.add(f"{host}:{port}")
    keys.discard("")
    return keys

def _ignore_pattern_regex(pattern: str):
    # Only "*" is special (any characters); everything else, IPv6 brackets included, is literal
    return re.compile("^" + ".*".join(re.escape(part) for part in pattern.split("*")) + "$")

def target_matches_ignore(url: str, patterns) -> bool:
    keys = _target_match_keys(url)
    for pattern in patterns or []:
        p = (pattern or "").strip().lower()
        if not p:
            continue
        if "*" in p:
            rx = _ignore_pattern_regex(p)
            if any(rx.match(k) for k in keys):
                return True
        elif p in keys or p.rstrip("/") in keys:
            return True
    return False

def add_ignored_probe_target(url: str, reason: str = "") -> int:
    """Adds an ignore entry; returns how many mirrored probe targets it matched (and removed)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT OR REPLACE INTO ignored_probe_targets (url, reason) VALUES (?, ?)", (url, reason))
        # Immediately remove matching active probe targets and this node's results for them
        cursor.execute("SELECT url FROM probe_targets")
        matched = [row[0] for row in cursor.fetchall() if target_matches_ignore(row[0], [url])]
        local_node = get_local_node_name()
        cursor.execute("SELECT DISTINCT url FROM peer_measurements WHERE node_name = ?", (local_node,))
        measured = [row[0] for row in cursor.fetchall() if target_matches_ignore(row[0], [url])]
        for target in matched:
            cursor.execute("DELETE FROM probe_targets WHERE url = ?", (target,))
            cursor.execute("DELETE FROM probe_target_requesters WHERE url = ?", (target,))
        for target in measured:
            cursor.execute("DELETE FROM peer_measurements WHERE url = ? AND node_name = ?", (target, local_node))
        return len(matched)

def remove_ignored_probe_target(url: str) -> bool:
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM ignored_probe_targets WHERE url = ?", (url,))
        return cursor.rowcount > 0

def is_probe_target_ignored(url: str) -> bool:
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT url FROM ignored_probe_targets")
        return target_matches_ignore(url, [row[0] for row in cursor.fetchall()])
    finally:
        conn.close()

def ignored_probe_urls(urls) -> set:
    """Those of `urls` that /probeignore covers, from one read (see is_probe_target_ignored)."""
    conn = _connect()
    try:
        patterns = [row[0] for row in conn.execute("SELECT url FROM ignored_probe_targets")]
    finally:
        conn.close()
    return {u for u in urls if target_matches_ignore(u, patterns)} if patterns else set()


def get_all_ignored_probe_targets() -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM ignored_probe_targets ORDER BY url ASC")
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def node_matches_pattern(node_name: str, pattern: str) -> bool:
    """Matches node_name against a pattern with optional '*' wildcards, case-insensitively."""
    node = (node_name or "").strip().lower()
    p = (pattern or "").strip().lower()
    if not node or not p:
        return False
    if p == "*":
        return True
    if "*" in p:
        rx = _ignore_pattern_regex(p)
        return bool(rx.match(node))
    return node == p

_node_ignored_cache = None

def get_all_node_ignored_targets() -> list[dict]:
    global _node_ignored_cache
    if _node_ignored_cache is not None:
        return _node_ignored_cache
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT node_pattern, target_pattern, created_at FROM node_ignored_targets ORDER BY node_pattern ASC, target_pattern ASC")
        rows = [dict(r) for r in cursor.fetchall()]
        _node_ignored_cache = rows
        return rows
    finally:
        conn.close()

def add_node_ignored_target(node_pattern: str, target_pattern: str) -> int:
    """Adds a node-ignored target rule; cleans up existing matching peer_measurements.
    Returns how many peer measurements were cleaned up."""
    global _node_ignored_cache
    node_pat = (node_pattern or "").strip()
    target_pat = (target_pattern or "").strip()
    if not node_pat or not target_pat:
        return 0
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO node_ignored_targets (node_pattern, target_pattern) VALUES (?, ?)",
            (node_pat, target_pat)
        )
        _node_ignored_cache = None
        # Clean up any existing peer_measurements matching this rule
        cursor.execute("SELECT DISTINCT node_name, url FROM peer_measurements")
        to_del = []
        for n_name, u in cursor.fetchall():
            if node_matches_pattern(n_name, node_pat) and target_matches_ignore(u, [target_pat]):
                to_del.append((n_name, u))
        for n_name, u in to_del:
            cursor.execute("DELETE FROM peer_measurements WHERE node_name = ? AND url = ?", (n_name, u))
        return len(to_del)

def remove_node_ignored_target(node_pattern: str, target_pattern: str = None) -> int:
    """Removes matching rule(s). If target_pattern is None or '*', removes all rules for node_pattern.
    Returns count of removed rules."""
    global _node_ignored_cache
    node_pat = (node_pattern or "").strip()
    target_pat = (target_pattern or "").strip() if target_pattern else None
    if not node_pat:
        return 0
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        if target_pat and target_pat != "*":
            cursor.execute(
                "DELETE FROM node_ignored_targets WHERE LOWER(node_pattern) = LOWER(?) AND LOWER(target_pattern) = LOWER(?)",
                (node_pat, target_pat)
            )
        else:
            cursor.execute(
                "DELETE FROM node_ignored_targets WHERE LOWER(node_pattern) = LOWER(?)",
                (node_pat,)
            )
        removed = cursor.rowcount
        _node_ignored_cache = None
        return removed

def is_node_target_ignored(node_name: str, url: str) -> bool:
    """Checks whether a target URL is ignored for a specific node name by any active rule."""
    if not node_name or not url:
        return False
    rules = get_all_node_ignored_targets()
    for rule in rules:
        if node_matches_pattern(node_name, rule["node_pattern"]):
            if target_matches_ignore(url, [rule["target_pattern"]]):
                return True
    return False

# Initialize DB on module import
init_db()


# ---- Quorum alerting -----------------------------------------------------------

ALERT_MODES = ("quorum", "local")

def get_chat_alert_mode(dc_chat_id: int) -> str:
    """quorum (default): a target is down when most nodes cannot reach it. local: this node decides."""
    mode = get_config(f"alert_mode:{dc_chat_id}")
    return mode if mode in ALERT_MODES else "quorum"

def set_chat_alert_mode(dc_chat_id: int, mode: str):
    if mode not in ALERT_MODES:
        raise ValueError(f"alert mode must be one of {ALERT_MODES}")
    set_config(f"alert_mode:{dc_chat_id}", mode)

def parse_chat_report_partial(value) -> int | str:
    """The stored report_partial:<chat> value as minutes, "off" or the default of 10."""
    return "off" if value == "off" else int(value) if value is not None else 10


def get_chat_report_partial(dc_chat_id: int) -> int | str:
    return parse_chat_report_partial(get_config(f"report_partial:{dc_chat_id}"))


def get_chat_report_full(dc_chat_id: int) -> int:
    return parse_chat_report_full(get_config(f"report_full:{dc_chat_id}"))


def parse_chat_report_full(value: str | None) -> int:
    return int(value) if value is not None else 2


def _validate_report_minutes(minutes, allow_off=False):
    if allow_off and minutes == "off":
        return
    if type(minutes) is not int or not 0 <= minutes <= 1440:
        raise ValueError("report delay must be 0..1440 minutes" + (" or off" if allow_off else ""))


def set_chat_report_partial(dc_chat_id: int, minutes: int | str):
    _validate_report_minutes(minutes, allow_off=True)
    set_config(f"report_partial:{dc_chat_id}", str(minutes))


def set_chat_report_full(dc_chat_id: int, minutes: int):
    _validate_report_minutes(minutes)
    set_config(f"report_full:{dc_chat_id}", str(minutes))


def claim_incident_message(incident_id: int) -> bool:
    """Claim before RPC; an interrupted send is dropped rather than repeated on restart."""
    with _writer_transaction() as conn:
        return conn.execute(
            "UPDATE incidents SET message_claimed = 1, message_attempts = message_attempts + 1, message_attempted_at = ? "
            "WHERE id = ? AND message_claimed = 0 AND msg_id IS NULL AND status = 'ongoing' "
            "AND message_attempts < 3 AND (message_attempts = 0 OR message_attempted_at <= ?)",
            (int(time.time()), incident_id, int(time.time()) - 300)).rowcount == 1


def release_rejected_incident_message(incident_id: int):
    """Only a definite core rejection permits retry; exhausted claims stay consumed."""
    with _writer_transaction() as conn:
        conn.execute("UPDATE incidents SET message_claimed = 0 WHERE id = ? AND msg_id IS NULL "
                     "AND message_claimed = 1 AND message_attempts < 3", (incident_id,))


def get_pending_partial_notices() -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute("""
            SELECT r.*, po.id AS partial_id, po.started_at AS partial_started_at,
                   po.ended_at AS partial_ended_at, po.notice_state
            FROM partial_outages po JOIN resources r ON r.id = po.resource_id
            WHERE (po.ended_at IS NULL AND po.notice_state = 0)
               OR (po.ended_at IS NOT NULL AND po.notice_state = 2)
        """)]
    finally:
        conn.close()


def claim_partial_notice(partial_id: int, start: bool) -> bool:
    """States: -1 unknown, 0 pending, 1 start claimed, 2 start sent, 3 end claimed.

    Claims survive crashes; neither an uncertain start nor an uncertain end is retried.
    """
    with _writer_transaction() as conn:
        prefix = "start" if start else "end"
        return conn.execute(
            f"UPDATE partial_outages SET notice_state = ?, {prefix}_attempts = {prefix}_attempts + 1, {prefix}_attempted_at = ? "
            f"WHERE id = ? AND notice_state = ? AND {prefix}_attempts < 3 "
            f"AND ({prefix}_attempts = 0 OR {prefix}_attempted_at <= ?) "
            + ("AND ended_at IS NULL" if start else "AND ended_at IS NOT NULL"),
            (1 if start else 3, int(time.time()), partial_id, 0 if start else 2, int(time.time()) - 300)).rowcount == 1


def release_rejected_partial_notice(partial_id: int, start: bool):
    prefix = "start" if start else "end"
    with _writer_transaction() as conn:
        conn.execute(f"UPDATE partial_outages SET notice_state = ? WHERE id = ? AND notice_state = ? "
                     f"AND {prefix}_attempts < 3",
                     (0 if start else 2, partial_id, 1 if start else 3))


def mark_partial_notice_sent(partial_id: int):
    with _writer_transaction() as conn:
        conn.execute("UPDATE partial_outages SET notice_state = 2 WHERE id = ? AND notice_state = 1", (partial_id,))


def update_resource_alert_state(resource_id: int, alert_state: str, last_votes: str | None, degraded_since: int = 0):
    with _writer_transaction() as conn:
        conn.execute(
            "UPDATE resources SET alert_state = ?, last_votes = ?, degraded_since = ? WHERE id = ?",
            (alert_state, last_votes, degraded_since, resource_id)
        )

def update_resource_votes(resource_id: int, last_votes: str | None):
    with _writer_transaction() as conn:
        conn.execute("UPDATE resources SET last_votes = ? WHERE id = ?", (last_votes, resource_id))

def start_partial_outage(resource_id: int, started_at: int, nodes_down: str):
    """Opens a partial outage, or updates the unreachable nodes of the one already open."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM partial_outages WHERE resource_id = ? AND ended_at IS NULL", (resource_id,))
        row = cursor.fetchone()
        if row:
            # "[]": the nodes that could not reach it abstained this time; keep the last known ones
            if nodes_down and nodes_down != "[]":
                cursor.execute("UPDATE partial_outages SET nodes_down = ? WHERE id = ?", (nodes_down, row[0]))
        else:
            cursor.execute(
                "INSERT INTO partial_outages (resource_id, started_at, nodes_down, notice_state) VALUES (?, ?, ?, 0)",
                (resource_id, started_at, nodes_down)
            )

def end_partial_outage(resource_id: int, ended_at: int, notify_end: bool = True) -> int | None:
    """Closes the open partial outage; returns when it started (None if none was open)."""
    with _writer_transaction() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, started_at FROM partial_outages WHERE resource_id = ? AND ended_at IS NULL", (resource_id,))
        row = cursor.fetchone()
        if not row:
            return None
        # Escalation also cancels a start currently inside its RPC, so its completion
        # cannot restore a pending recovery after the incident has taken over.
        cursor.execute(
            "UPDATE partial_outages SET ended_at = ?, notice_state = CASE WHEN ? THEN notice_state ELSE 3 END WHERE id = ?",
            (ended_at, notify_end, row[0]))
        return row[1]

def get_partial_outages(resource_id: int, limit: int = 20) -> list[dict]:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM partial_outages WHERE resource_id = ? ORDER BY started_at DESC LIMIT ?",
            (resource_id, limit)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_chat_partial_outages(dc_chat_id: int, limit: int = 10, *, public_only: bool = False) -> list[dict]:
    """Recent partial outages of a chat's monitors, newest first, with the monitor's name and URL.
    public_only: without local-only monitors, left out before the limit."""
    public = " AND r.url NOT LIKE 'tls://%'" if public_only else ""
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        # Sort the index entries before fetching the rows that make the limit.
        # The old plan scanned the chat/status index forward and outage index backward.
        rows = conn.execute(f'''
            SELECT po.*, r.name, r.url
            FROM (
                SELECT po.id, po.started_at, po.resource_id, r.status
                FROM resources r INDEXED BY idx_resources_chat_status
                CROSS JOIN partial_outages po INDEXED BY idx_partial_outages_resource_started
                    ON po.resource_id = r.id
                WHERE r.dc_chat_id = ?{public}
                ORDER BY po.started_at DESC LIMIT ?
            ) latest
            CROSS JOIN partial_outages po ON po.id = latest.id
            CROSS JOIN resources r ON r.id = latest.resource_id
            ORDER BY latest.started_at DESC, latest.status, latest.resource_id, latest.id DESC
        ''', (dc_chat_id, limit)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_resources_by_urls(urls) -> list[dict]:
    urls = [u for u in set(urls or []) if u]
    if not urls:
        return []
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        rows = []
        for i in range(0, len(urls), 500):  # stay below SQLite's variable limit
            chunk = urls[i:i + 500]
            rows += conn.execute(
                f"SELECT * FROM resources WHERE url IN ({','.join('?' * len(chunk))})", chunk
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def rename_local_node(name: str):
    """Change the local name and move its measurements in the same transaction."""
    validate_monitor_fields(name=name)
    new_name = name.strip()
    with _write_lock:
        with _writer_transaction() as conn:
            if any(new_name.casefold() == (peer_name or "").casefold()
                   for peer_name, in conn.execute("SELECT node_name FROM peers")):
                raise ValueError("This node name is already used by a peer.")
            old_name = get_local_node_name()
            if old_name != new_name:
                # Older local measurements used the node name as the source.
                local_rows = """node_name = ? AND (source_peer IS NULL OR source_peer NOT IN (
                    SELECT email FROM peers WHERE email IS NOT NULL
                    UNION SELECT fingerprint FROM peers WHERE fingerprint IS NOT NULL))"""
                conn.execute(f"UPDATE OR IGNORE peer_measurements SET node_name = ?, source_peer = NULL WHERE {local_rows}",
                             (new_name, old_name))
                conn.execute(f"DELETE FROM peer_measurements WHERE {local_rows}", (old_name,))
            conn.execute("INSERT OR REPLACE INTO config(key, value) VALUES ('node_name', ?)", (new_name,))
        _invalidate_local_node_name_cache()

def _peer_name_taken(cursor, email, name):
    own = cursor.execute("SELECT value FROM config WHERE key = 'node_name'").fetchone()
    taken = {((own[0] if own else None) or os.getenv("NODE_NAME", "Node-1")).casefold()}
    taken.update((r[0] or "").casefold() for r in cursor.execute("SELECT node_name FROM peers WHERE email != ?", (email,)))
    return name.casefold() in taken


def rename_peer_node(email: str, new_name: str) -> bool:
    """Sets a peer's node name and moves its cached measurements to it."""
    email = email.lower().strip()
    with _writer_transaction() as conn:
        row = conn.execute("SELECT node_name FROM peers WHERE email = ?", (email,)).fetchone()
        if not row or _peer_name_taken(conn.cursor(), email, new_name):
            return False
        old_name = row[0]
        conn.execute("UPDATE peers SET node_name = ? WHERE email = ?", (new_name, email))
        if old_name and old_name != new_name:
            conn.execute("UPDATE OR IGNORE peer_measurements SET node_name = ? WHERE node_name = ?", (new_name, old_name))
            conn.execute("DELETE FROM peer_measurements WHERE node_name = ?", (old_name,))
        return True


def get_chat_report_live(dc_chat_id: int) -> str:
    return "on" if get_config(f"report_live:{dc_chat_id}") == "on" else "off"


def set_chat_report_live(dc_chat_id: int, mode: str):
    if mode not in ("off", "on"):
        raise ValueError("live mode must be off or on")
    get_or_create_chat_token(dc_chat_id)
    set_config(f"report_live:{dc_chat_id}", mode)


def get_chat_report_app(dc_chat_id: int) -> str:
    value = get_config(f"report_app:{dc_chat_id}")
    return value if value in ("off", "on", "only") else "off"


def set_chat_report_app(dc_chat_id: int, mode: str):
    if mode not in ("off", "on", "only"):
        raise ValueError("app mode must be off, on or only")
    get_or_create_chat_token(dc_chat_id)
    with _writer_transaction() as conn:
        previous = conn.execute("SELECT value FROM config WHERE key = ?", (f"report_app:{dc_chat_id}",)).fetchone()
        if previous and previous[0] == "only" and mode != "only":
            # Drop pending notices from app-only time, including open outages, rather than
            # flooding the chat when notices resume. Incident/history tracking stays intact.
            conn.execute("UPDATE partial_outages SET notice_state = 3 WHERE resource_id IN "
                         "(SELECT id FROM resources WHERE dc_chat_id = ?) AND notice_state IN (0, 2)", (dc_chat_id,))
            conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)",
                         (f"report_app_notices_after:{dc_chat_id}", str(int(time.time()))))
        conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (f"report_app:{dc_chat_id}", mode))


def get_chat_webxdc(dc_chat_id: int) -> dict:
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT webxdc_msg_id, webxdc_state_hash, webxdc_last_sent_at, status_line_msg_id, status_line_hash FROM chats WHERE dc_chat_id = ?",
                           (dc_chat_id,)).fetchone()
        return dict(row) if row else {"webxdc_msg_id": None, "webxdc_state_hash": None, "webxdc_last_sent_at": None, "status_line_msg_id": None, "status_line_hash": None}
    finally:
        conn.close()


def get_status_push_inputs(chat_ids, config_keys) -> tuple[dict, dict, dict]:
    """Everything the 30 s status app audit reads about many chats, from one connection:
    ({chat: chats row}, {config key: value} for config_keys, {chat: [monitor rows that show in the app]})."""
    chat_ids = list(dict.fromkeys(chat_ids))
    saved = {cid: {"webxdc_msg_id": None, "webxdc_state_hash": None, "webxdc_last_sent_at": None,
                   "status_line_msg_id": None, "status_line_hash": None} for cid in chat_ids}
    rows = {cid: [] for cid in chat_ids}
    settings = {}
    keys = list(dict.fromkeys(config_keys))
    with contextlib.closing(_connect()) as conn:
        conn.row_factory = sqlite3.Row
        for i in range(0, len(chat_ids), 500):  # stay below SQLite's bound-parameter limit
            chunk = chat_ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for r in conn.execute("SELECT dc_chat_id, webxdc_msg_id, webxdc_state_hash, webxdc_last_sent_at, "
                                  f"status_line_msg_id, status_line_hash FROM chats WHERE dc_chat_id IN ({marks})", chunk):
                saved[r["dc_chat_id"]] = {k: r[k] for k in r.keys() if k != "dc_chat_id"}
            for r in conn.execute("SELECT dc_chat_id, id, name, url, type, status, alert_state, last_changed, degraded_since, "
                                  f"maintenance_until, last_votes FROM resources WHERE dc_chat_id IN ({marks}) ORDER BY id", chunk):
                rows[r["dc_chat_id"]].append(dict(r))
        for i in range(0, len(keys), 500):
            chunk = keys[i:i + 500]
            marks = ",".join("?" * len(chunk))
            settings.update((r[0], r[1]) for r in conn.execute(f"SELECT key, value FROM config WHERE key IN ({marks})", chunk))
    return saved, settings, rows


def set_chat_webxdc(dc_chat_id: int, msg_id: int, state_hash=None, last_sent_at=None):
    get_or_create_chat_token(dc_chat_id)
    with _writer_transaction() as conn:
        conn.execute("UPDATE chats SET webxdc_msg_id = ?, webxdc_state_hash = ?, webxdc_last_sent_at = ? WHERE dc_chat_id = ?",
                     (msg_id, state_hash, last_sent_at, dc_chat_id))


def set_chat_status_line(dc_chat_id, msg_id, text_hash):
    get_or_create_chat_token(dc_chat_id)
    with _writer_transaction() as conn:
        conn.execute("UPDATE chats SET status_line_msg_id = ?, status_line_hash = ? WHERE dc_chat_id = ?",
                     (msg_id, text_hash, dc_chat_id))


def get_status_app_chats() -> list[int]:
    conn = _connect()
    try:
        return [row[0] for row in conn.execute("SELECT c.dc_chat_id FROM chats c JOIN config cfg "
                "ON cfg.key = 'report_app:' || c.dc_chat_id WHERE cfg.value IN ('on', 'only') AND c.abandoned_at IS NULL")]
    finally:
        conn.close()


def get_status_realtime_targets(forced_chat_ids=()) -> dict:
    """{status app message id: chat id} of the chats whose app answers realtime frames: the app is on (or the
    chat is forced by STATUS_REALTIME_CHATS), live updates are on (or forced), and it is not a peer's chat.
    One connection and one statement, whatever the number of chats."""
    forced = [int(c) for c in forced_chat_ids]
    marks = ",".join("?" * len(forced)) or "NULL"
    with contextlib.closing(_connect()) as conn:
        return {msg_id: chat_id for chat_id, msg_id in conn.execute(f"""
            SELECT c.dc_chat_id, c.webxdc_msg_id FROM chats c
            LEFT JOIN config app ON app.key = 'report_app:' || c.dc_chat_id
            LEFT JOIN config live ON live.key = 'report_live:' || c.dc_chat_id
            WHERE c.webxdc_msg_id IS NOT NULL
              AND (c.dc_chat_id IN ({marks})
                   OR (app.value IN ('on', 'only') AND c.abandoned_at IS NULL AND live.value = 'on'))
              AND c.dc_chat_id NOT IN (SELECT chat_id FROM peers WHERE chat_id IS NOT NULL)
            """, forced)}


NOTIFY_EVENT_KINDS = ("incident_start", "incident_end", "partial_start", "partial_end")
# Journal events that also move the urgent revision: a chat on the long interval does not wait for these.
# (Monitor edits move it through the journal_* triggers.) The milder rule, where every NOTIFY_EVENT_KINDS
# event is urgent in such a chat, is bot.BIG_CHAT_URGENT_ONLY_FOR_NEW_INCIDENTS = False; it needs no change here.
URGENT_EVENT_KINDS = ("incident_start",)


def _touch_chat_locked(cursor, dc_chat_id, urgent=False):
    for key in ((f"webxdc_dirty:{dc_chat_id}", f"webxdc_urgent:{dc_chat_id}") if urgent else (f"webxdc_dirty:{dc_chat_id}",)):
        cursor.execute("INSERT OR REPLACE INTO config(key, value) VALUES (?, COALESCE((SELECT CAST(value AS INTEGER) FROM config WHERE key = ?), 0) + 1)", (key, key))


def touch_chat(dc_chat_id: int, urgent=False):
    with _writer_transaction() as conn:
        _touch_chat_locked(conn, dc_chat_id, urgent)


def add_chat_event(dc_chat_id: int, kind: str, text: str, ts=None, once=None):
    """Append a journal entry; optional durable identity prevents repeated audit entries."""
    now = int(time.time()) if ts is None else int(ts)
    with _writer_transaction() as conn:
        if once is not None:
            key = f"journal:{kind}:{dc_chat_id}:{once}"
            if conn.execute("SELECT 1 FROM config WHERE key = ?", (key,)).fetchone():
                return None
            conn.execute("INSERT INTO config(key, value) VALUES (?, ?)", (key, str(now)))
        if kind in NOTIFY_EVENT_KINDS:
            _touch_chat_locked(conn, dc_chat_id, kind in URGENT_EVENT_KINDS)
        return conn.execute("INSERT INTO chat_events(dc_chat_id, ts, kind, text) VALUES (?, ?, ?, ?)",
                            (dc_chat_id, now, kind, ' '.join(text.split())[:140])).lastrowid


def get_recent_chat_events(dc_chat_id: int, limit: int = 20, after_id=None, *, resources=None):
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        if after_id is not None:
            # Info needs every unacknowledged outage, even when monitor edits fill the journal view.
            rows = conn.execute("SELECT * FROM chat_events WHERE dc_chat_id = ? AND id > ? AND kind IN ('incident_start','incident_end','partial_start','partial_end') ORDER BY id", (dc_chat_id, after_id)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM chat_events WHERE dc_chat_id = ? ORDER BY id DESC LIMIT ?", (dc_chat_id, limit)).fetchall()
    finally:
        conn.close()
    if resources is None:
        resources = get_resources(dc_chat_id)
    labels = journal_monitor_labels(resources) if rows else []
    return [{**dict(r), "text": short_journal_text(r["text"], labels=labels)} for r in rows]


RETIRE_PREFIX = "webxdc_retire:"


def get_retire_lists() -> dict:
    """Old status app instances waiting to be deleted for all: {chat_id: [[msg_id, replaced_at, attempts], ...]}.
    One query for all chats."""
    out = {}
    with contextlib.closing(_connect()) as conn:
        rows = conn.execute("SELECT key, value FROM config WHERE key LIKE ?", (RETIRE_PREFIX + "%",)).fetchall()
    for key, value in rows:
        try:
            chat_id = int(key[len(RETIRE_PREFIX):])
            entries = [[int(e[0]), int(e[1]), int(e[2]) if len(e) > 2 else 0] for e in json.loads(value)]
        except (ValueError, TypeError, IndexError):
            continue
        if entries:
            out[chat_id] = entries
    return out


def add_retire_entries(dc_chat_id: int, entries) -> int:
    """Record (msg_id, replaced_at) pairs for a chat; ids already listed are kept as they are. Returns how many were new."""
    key = f"{RETIRE_PREFIX}{dc_chat_id}"
    with _write_lock:
        with _writer_transaction() as conn:
            row = conn.execute("SELECT value FROM config WHERE key = ?", (key,)).fetchone()
            try:
                current = [list(e) for e in json.loads(row[0])] if row else []
            except (ValueError, TypeError):
                current = []
            known = {e[0] for e in current}
            added = 0
            for msg_id, replaced_at in entries:
                if msg_id not in known:
                    known.add(msg_id)
                    current.append([int(msg_id), int(replaced_at), 0])
                    added += 1
            if added:
                conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (key, json.dumps(current)))
            return added


def save_retire_lists(lists: dict):
    """Replace the retire list of every given chat in ONE transaction (an empty list removes the key)."""
    if not lists:
        return
    with _write_lock:
        with _writer_transaction() as conn:
            for chat_id, entries in lists.items():
                key = f"{RETIRE_PREFIX}{chat_id}"
                if entries:
                    conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES (?, ?)", (key, json.dumps(entries)))
                else:
                    conn.execute("DELETE FROM config WHERE key = ?", (key,))


def get_retire_message_ids() -> set:
    """Ids of old status app instances waiting to be deleted for all members (one query)."""
    return {entry[0] for entries in get_retire_lists().values() for entry in entries}


def get_chat_webxdc_ids() -> dict:
    """{chat_id: current status app message id} for every chat that has one."""
    with contextlib.closing(_connect()) as conn:
        return {r[0]: r[1] for r in conn.execute(
            "SELECT dc_chat_id, webxdc_msg_id FROM chats WHERE webxdc_msg_id IS NOT NULL")}


def get_retained_message_ids():
    conn = _connect()
    try:
        return {r[0] for r in conn.execute("SELECT webxdc_msg_id FROM chats WHERE webxdc_msg_id IS NOT NULL UNION SELECT status_line_msg_id FROM chats WHERE status_line_msg_id IS NOT NULL UNION SELECT msg_id FROM incidents WHERE status = 'ongoing' AND msg_id IS NOT NULL")}
    finally:
        conn.close()


def get_partial_journal_rows(chat_id=None, *, pending_only=False):
    conn = _connect()
    try:
        conn.row_factory = sqlite3.Row
        columns = """
            SELECT r.*, po.id AS partial_id, po.started_at AS partial_started_at,
                   po.ended_at AS partial_ended_at, po.nodes_down, po.notice_state
        """
        outages = "FROM partial_outages po JOIN resources r ON r.id = po.resource_id"
        scope = " AND r.dc_chat_id = ?" if chat_id is not None else ""
        scope_args = (chat_id,) if chat_id is not None else ()
        cutoff = int(time.time()) - 30 * 86400
        if pending_only:
            start_prefix = "journal:partial_start:"
            start_key = f"'{start_prefix}' || r.dc_chat_id || ':' || po.id"
            prefix = f"{start_prefix}{int(chat_id)}:" if isinstance(chat_id, int) else start_prefix
            suffix_offset = len(start_prefix) + 1
            suffix = f"substr(start.key, {suffix_offset})"
            # Find unpaired starts by indexed key range, then resolve their outage IDs.
            # Match the whole key after the join to exclude malformed IDs and mismatched chats.
            query = f"""
                {columns} {outages}
                WHERE po.ended_at IS NULL{scope}
                  AND NOT EXISTS (SELECT 1 FROM config WHERE key = {start_key})
                UNION ALL
                {columns} FROM config start
                CROSS JOIN partial_outages po
                  ON po.id = CAST(substr(start.key, {suffix_offset} + instr({suffix}, ':')) AS INTEGER)
                JOIN resources r ON r.id = po.resource_id
                WHERE start.key >= ? AND start.key < ?
                  AND NOT EXISTS (SELECT 1 FROM config WHERE key = 'journal:partial_end:' || {suffix})
                  AND po.ended_at >= ? AND start.key = {start_key}{scope}
            """
            args = (*scope_args, prefix, prefix[:-1] + ";", cutoff, *scope_args)
        else:
            query = f"{columns} {outages} WHERE (po.ended_at IS NULL OR po.ended_at >= ?){scope}"
            args = (cutoff, *scope_args)
        rows = sorted(conn.execute(query, args), key=lambda row: row["partial_id"])
        return [dict(row) for row in rows]
    finally:
        conn.close()
