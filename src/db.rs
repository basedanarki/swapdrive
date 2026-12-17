use crate::catalog::{
    decode_blob_page, decode_ct_pack, decode_mt_pack, decode_sha256_hex, iso_to_epoch,
    sha256_prefix_i64, CatalogObject, ContentTree, MetaTree, PackedBlob,
    AUTO_COMPACT_BLOBS_HOT_THRESHOLD, AUTO_COMPACT_MIRROR_HOT_THRESHOLD, BLOB_PAGE_SIZE,
    CATALOG_SCHEMA_VERSION, V2_SCHEMA_SQL,
};
use crate::stub::now_iso;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashRecord {
    pub rel_path: String,
    pub size: u64,
    pub mtime_ns: i64,
    #[serde(default)]
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub sha256: String,
    pub blake3: Option<String>,
    pub is_secret: bool,
    pub is_sqlite: bool,
    pub updated_at: String,
}

impl HashRecord {
    /// Strict freshness predicate: requires size, mtime_ns, non-zero ctime_ns, ino, and dev
    /// to ALL match so same-size edits with restored mtimes (`touch -r`, `rsync -t`, `cp -p`,
    /// `tar -x`) never reuse a stale cached digest.
    #[inline]
    pub fn matches_stat(&self, size: u64, mtime_ns: i64, ctime_ns: i64, ino: u64, dev: u64) -> bool {
        self.size == size
            && self.mtime_ns == mtime_ns
            && self.ctime_ns != 0
            && self.ctime_ns == ctime_ns
            && self.ino == ino
            && self.dev == dev
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteRecord {
    pub object_key: String,
    pub rel_path: Option<String>,
    pub sha256: String,
    pub blake3: Option<String>,
    pub bytes: u64,
    pub stored_bytes: u64,
    pub encoding: String,
    pub member: Option<String>,
    pub pack_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    pub verified_at: String,
    pub verify_mode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinRecord {
    pub id: String,
    pub path: String,
    pub holder: String,
    pub reason: String,
    pub pinned_at: String,
    pub expires_at: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirrorRecord {
    pub rel_path: String,
    pub sha256: String,
    pub bytes: u64,
    pub mtime_ns: i64,
    pub mode: u32,
    pub object_key: String,
    pub encoding: String,
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gdrive_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    pub synced_at: String,
}

#[derive(Default)]
struct V2Cache {
    objects_loaded: bool,
    objects_by_id: HashMap<i64, CatalogObject>,
    blob_pages: HashMap<i64, Vec<PackedBlob>>,
    ct_packs: HashMap<i64, Vec<ContentTree>>,
    mt_packs: HashMap<i64, Vec<MetaTree>>,
}

impl V2Cache {
    const MAX_CACHED_BLOB_PAGES: usize = 64;
    const MAX_CACHED_TREE_PACKS: usize = 32;

    fn clear_objects(&mut self) {
        self.objects_loaded = false;
        self.objects_by_id.clear();
    }
}

pub const REMOTE_BACKEND_META_KEY: &str = "remote_index_backend_id";

pub struct StateDb {
    conn: Connection,
    schema_version: i64,
    packed_blob_count: i64,
    root_ct_id: u32,
    root_mt_id: u32,
    has_pack_cols: bool,
    has_gdrive_profile_col: bool,
    has_storage_class_col: bool,
    has_mirror_table: bool,
    has_mirror_profile_col: bool,
    has_mirror_storage_class_col: bool,
    has_rollup_tables: bool,
    has_hash_ctime_col: bool,
    v2_cache: RefCell<V2Cache>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailyRollup {
    pub day: String,
    pub tracked_files: u64,
    pub local_bytes: u64,
    pub offloaded_bytes: u64,
    pub categories_json: String,
    pub provider: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransferSummary {
    pub provider: String,
    pub put_samples: u64,
    pub put_mibs_p50: Option<f64>,
    pub get_samples: u64,
    pub get_mibs_p50: Option<f64>,
    pub range_samples: u64,
    pub range_ttfb_ms_p50: Option<f64>,
    pub range_ttfb_ms_p95: Option<f64>,
    pub error_samples: u64,
    pub http_429_seen: bool,
    pub http_5xx_seen: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct TrafficSummary {
    pub uploaded_bytes_7d: u64,
    pub downloaded_bytes_7d: u64,
    pub uploaded_bytes_30d: u64,
    pub downloaded_bytes_30d: u64,
    pub put_ops_30d: u64,
    pub get_ops_30d: u64,
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return out;
    };
    for name in rows.flatten() {
        out.insert(name);
    }
    out
}

#[allow(clippy::let_and_return)]
fn table_has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    let found = rows.flatten().any(|name| name == col);
    found
}

fn detect_schema_version(conn: &Connection) -> i64 {
    let uv: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap_or(0);
    if uv >= CATALOG_SCHEMA_VERSION {
        return uv;
    }
    let has_v2: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='objects'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if has_v2 > 0 {
        return CATALOG_SCHEMA_VERSION;
    }
    let has_v1: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='remote_index'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if has_v1 > 0 {
        1
    } else {
        0
    }
}

fn read_meta_i64(conn: &Connection, key: &str) -> i64 {
    conn.query_row(
        "SELECT value FROM catalog_meta WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| s.parse::<i64>().ok())
    .unwrap_or(0)
}

impl StateDb {
    pub fn db_path(state_dir: &Path) -> std::path::PathBuf {
        let primary = state_dir.join("swapdrive.sqlite");
        if primary.is_file() {
            return primary;
        }
        let legacy = state_dir.join("cold.sqlite");
        if legacy.is_file() {
            return legacy;
        }
        primary
    }

    pub fn exists_in(state_dir: &Path) -> bool {
        state_dir.join("swapdrive.sqlite").is_file() || state_dir.join("cold.sqlite").is_file()
    }

    pub fn schema_version(&self) -> i64 {
        self.schema_version
    }

    pub fn open(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("failed creating state dir {}", state_dir.display()))?;
        let db_path = Self::db_path(state_dir);
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed opening sqlite db {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(30))?;

        let detected = detect_schema_version(&conn);
        if detected == 0 || detected >= CATALOG_SCHEMA_VERSION {
            // Brand-new database or existing compact v2 database: run full DDL only on init/upgrade;
            // existing v2 databases only need PRAGMAs + one ctime_ns column check.
            let uv: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap_or(0);
            if detected == 0 || uv < CATALOG_SCHEMA_VERSION {
                conn.execute_batch(V2_SCHEMA_SQL)?;
            } else {
                conn.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = FULL;
                     PRAGMA foreign_keys = ON;",
                )?;
            }
            let has_hash_ctime_col = if table_has_column(&conn, "hash_index", "ctime_ns") {
                true
            } else {
                let _ = conn.execute(
                    "ALTER TABLE hash_index ADD COLUMN ctime_ns INTEGER NOT NULL DEFAULT 0",
                    [],
                );
                table_has_column(&conn, "hash_index", "ctime_ns")
            };
            if detected == 0 {
                for (k, v) in [
                    ("schema_version", CATALOG_SCHEMA_VERSION.to_string()),
                    ("root_ct_id", "0".to_string()),
                    ("root_mt_id", "0".to_string()),
                    ("packed_blob_count", "0".to_string()),
                    ("mirror_tree_count", "0".to_string()),
                    ("total_packed_entries", "0".to_string()),
                    ("unique_pack_objects", "0".to_string()),
                ] {
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO catalog_meta(key, value) VALUES (?1, ?2)",
                        params![k, v],
                    );
                }
            }
            let packed_blob_count = read_meta_i64(&conn, "packed_blob_count");
            let root_ct_id = read_meta_i64(&conn, "root_ct_id").max(0) as u32;
            let root_mt_id = read_meta_i64(&conn, "root_mt_id").max(0) as u32;
            return Ok(Self {
                conn,
                schema_version: CATALOG_SCHEMA_VERSION,
                packed_blob_count,
                root_ct_id,
                root_mt_id,
                has_pack_cols: true,
                has_gdrive_profile_col: true,
                has_storage_class_col: true,
                has_mirror_table: true,
                has_mirror_profile_col: true,
                has_mirror_storage_class_col: true,
                has_rollup_tables: true,
                has_hash_ctime_col,
                v2_cache: RefCell::new(V2Cache::default()),
            });
        }

        // Legacy v1 SQLite database: keep 100% compatible until compacted/upgraded to v2.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS hash_index (
                 rel_path TEXT PRIMARY KEY,
                 size INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 ctime_ns INTEGER NOT NULL DEFAULT 0,
                 ino INTEGER NOT NULL,
                 dev INTEGER NOT NULL,
                 sha256 TEXT NOT NULL,
                 blake3 TEXT,
                 is_secret INTEGER NOT NULL DEFAULT 0,
                 is_sqlite INTEGER NOT NULL DEFAULT 0,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pins (
                 id TEXT PRIMARY KEY,
                 path TEXT NOT NULL,
                 holder TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 pinned_at TEXT NOT NULL,
                 expires_at TEXT NOT NULL,
                 bytes INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS bench_runs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 at TEXT NOT NULL,
                 suite TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS mirror_index (
                 rel_path TEXT PRIMARY KEY,
                 sha256 TEXT NOT NULL,
                 bytes INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 mode INTEGER NOT NULL DEFAULT 420,
                 object_key TEXT NOT NULL,
                 encoding TEXT NOT NULL,
                 member TEXT NOT NULL DEFAULT '',
                 pack_offset INTEGER,
                 pack_length INTEGER,
                 pack_codec TEXT,
                 gdrive_profile TEXT,
                 storage_class TEXT,
                 synced_at TEXT NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS daily_rollups (
                 day TEXT PRIMARY KEY,
                 tracked_files INTEGER NOT NULL,
                 local_bytes INTEGER NOT NULL,
                 offloaded_bytes INTEGER NOT NULL,
                 categories_json TEXT NOT NULL,
                 provider TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE IF NOT EXISTS transfer_samples (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 at_epoch INTEGER NOT NULL,
                 provider TEXT NOT NULL,
                 op TEXT NOT NULL,
                 bytes INTEGER NOT NULL,
                 elapsed_ms INTEGER NOT NULL,
                 status_code INTEGER NOT NULL DEFAULT 200
             );
             CREATE INDEX IF NOT EXISTS idx_transfer_epoch ON transfer_samples(at_epoch);",
        )?;
        for sql in [
            "ALTER TABLE remote_index ADD COLUMN pack_offset INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_length INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_codec TEXT",
            "ALTER TABLE remote_index ADD COLUMN gdrive_profile TEXT",
            "ALTER TABLE remote_index ADD COLUMN storage_class TEXT",
            "ALTER TABLE mirror_index ADD COLUMN gdrive_profile TEXT",
            "ALTER TABLE mirror_index ADD COLUMN storage_class TEXT",
            "UPDATE remote_index SET member = '' WHERE member IS NULL",
        ] {
            let _ = conn.execute(sql, []);
        }
        // Fix duplicate unique index bug: if `remote_index` already has `sqlite_autoindex_remote_index_1`
        // from its `UNIQUE(object_key, member)` table constraint, drop the redundant `idx_remote_key_member`.
        let has_autoindex: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='remote_index' AND name='sqlite_autoindex_remote_index_1'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_autoindex > 0 {
            let _ = conn.execute("DROP INDEX IF EXISTS idx_remote_key_member", []);
        } else {
            let _ = conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_remote_key_member ON remote_index(object_key, member)",
                [],
            );
        }

        if !table_has_column(&conn, "hash_index", "ctime_ns") {
            let _ = conn.execute(
                "ALTER TABLE hash_index ADD COLUMN ctime_ns INTEGER NOT NULL DEFAULT 0",
                [],
            );
        }
        let has_hash_ctime_col = table_has_column(&conn, "hash_index", "ctime_ns");
        let has_pack_cols = table_has_column(&conn, "remote_index", "pack_offset");
        let has_gdrive_profile_col = table_has_column(&conn, "remote_index", "gdrive_profile");
        let has_storage_class_col = table_has_column(&conn, "remote_index", "storage_class");
        let has_mirror_table = table_has_column(&conn, "mirror_index", "rel_path");
        let has_mirror_profile_col = table_has_column(&conn, "mirror_index", "gdrive_profile");
        let has_mirror_storage_class_col = table_has_column(&conn, "mirror_index", "storage_class");
        let has_rollup_tables = table_has_column(&conn, "daily_rollups", "day")
            && table_has_column(&conn, "transfer_samples", "at_epoch");
        Ok(Self {
            conn,
            schema_version: 1,
            packed_blob_count: 0,
            root_ct_id: 0,
            root_mt_id: 0,
            has_pack_cols,
            has_gdrive_profile_col,
            has_storage_class_col,
            has_mirror_table,
            has_mirror_profile_col,
            has_mirror_storage_class_col,
            has_rollup_tables,
            has_hash_ctime_col,
            v2_cache: RefCell::new(V2Cache::default()),
        })
    }

    pub fn open_readonly_if_exists(state_dir: &Path) -> Result<Option<Self>> {
        let db_path = Self::db_path(state_dir);
        if !db_path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(10))?;
        let detected = detect_schema_version(&conn);
        if detected >= CATALOG_SCHEMA_VERSION {
            let packed_blob_count = read_meta_i64(&conn, "packed_blob_count");
            let root_ct_id = read_meta_i64(&conn, "root_ct_id").max(0) as u32;
            let root_mt_id = read_meta_i64(&conn, "root_mt_id").max(0) as u32;
            let rollup_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('daily_rollups', 'transfer_samples')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let has_hash_ctime_col = table_has_column(&conn, "hash_index", "ctime_ns");
            return Ok(Some(Self {
                conn,
                schema_version: detected,
                packed_blob_count,
                root_ct_id,
                root_mt_id,
                has_pack_cols: true,
                has_gdrive_profile_col: true,
                has_storage_class_col: true,
                has_mirror_table: true,
                has_mirror_profile_col: true,
                has_mirror_storage_class_col: true,
                has_rollup_tables: rollup_cnt == 2,
                has_hash_ctime_col,
                v2_cache: RefCell::new(V2Cache::default()),
            }));
        }

        let remote_cols = table_columns(&conn, "remote_index");
        let mirror_cols = table_columns(&conn, "mirror_index");
        let has_pack_cols = remote_cols.contains("pack_offset");
        let has_gdrive_profile_col = remote_cols.contains("gdrive_profile");
        let has_storage_class_col = remote_cols.contains("storage_class");
        let has_mirror_table = mirror_cols.contains("rel_path");
        let has_mirror_profile_col = mirror_cols.contains("gdrive_profile");
        let has_mirror_storage_class_col = mirror_cols.contains("storage_class");
        let rollup_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('daily_rollups', 'transfer_samples')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let has_rollup_tables = rollup_cnt == 2;
        let has_hash_ctime_col = table_has_column(&conn, "hash_index", "ctime_ns");
        Ok(Some(Self {
            conn,
            schema_version: 1,
            packed_blob_count: 0,
            root_ct_id: 0,
            root_mt_id: 0,
            has_pack_cols,
            has_gdrive_profile_col,
            has_storage_class_col,
            has_mirror_table,
            has_mirror_profile_col,
            has_mirror_storage_class_col,
            has_rollup_tables,
            has_hash_ctime_col,
            v2_cache: RefCell::new(V2Cache::default()),
        }))
    }

    /// Return `(total_blobs, blobs_hot, total_mirrors, mirror_hot)` for status & auto-compact heuristics.
    pub fn catalog_counts(&self) -> Result<(usize, usize, usize, usize)> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let hot_blobs: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM blobs_hot", [], |r| r.get(0))
                .unwrap_or(0);
            let hot_mirrors: i64 = self
                .conn
                .query_row("SELECT COUNT(*) FROM mirror_hot", [], |r| r.get(0))
                .unwrap_or(0);
            let hot_active_mirrors: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM mirror_hot WHERE deleted = 0",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let tree_mirrors = read_meta_i64(&self.conn, "mirror_tree_count").max(0);
            let total_blobs = (self.packed_blob_count.max(0) + hot_blobs.max(0)) as usize;
            let total_mirrors = (tree_mirrors + hot_active_mirrors.max(0)) as usize;
            return Ok((
                total_blobs,
                hot_blobs.max(0) as usize,
                total_mirrors,
                hot_mirrors.max(0) as usize,
            ));
        }
        let r_cnt: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM remote_index", [], |r| r.get(0))
            .unwrap_or(0);
        let m_cnt: i64 = if self.has_mirror_table {
            self.conn
                .query_row("SELECT COUNT(*) FROM mirror_index", [], |r| r.get(0))
                .unwrap_or(0)
        } else {
            0
        };
        Ok((r_cnt.max(0) as usize, 0, m_cnt.max(0) as usize, 0))
    }

    pub fn get_meta_str(&self, key: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT value FROM catalog_meta WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .ok()
    }

    pub fn set_meta_str(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS catalog_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            [],
        )?;
        self.conn.execute(
            "INSERT INTO catalog_meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// True if this SQLite catalog's remote/mirror index belongs to `backend_id`
    /// (or has not yet been bound to a specific backend identity).
    pub fn remote_matches_backend(&self, backend_id: &str) -> bool {
        match self.get_meta_str(REMOTE_BACKEND_META_KEY) {
            Some(ref stored) => stored == backend_id,
            None => true,
        }
    }

    /// Ensure the catalog's remote and mirror indices belong strictly to `backend_id`.
    /// When switching to a different backend/bucket/prefix/local_path, atomically clears
    /// stale remote/mirror rows from the previous destination while preserving local
    /// `hash_index`, `pins`, `daily_rollups`, `transfer_samples`, and `bench_runs`.
    pub fn prepare_remote_backend(&mut self, backend_id: &str) -> Result<bool> {
        match self.get_meta_str(REMOTE_BACKEND_META_KEY) {
            Some(ref stored) if stored == backend_id => return Ok(false),
            None => {
                self.set_meta_str(REMOTE_BACKEND_META_KEY, backend_id)?;
                return Ok(false);
            }
            Some(_) => {}
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS catalog_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
            [],
        )?;
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            tx.execute_batch(
                "DELETE FROM blobs_hot;
                 DELETE FROM blob_pages;
                 DELETE FROM blob_sha_idx;
                 DELETE FROM objects;
                 DELETE FROM mirror_hot;
                 DELETE FROM ct_packs;
                 DELETE FROM mt_packs;
                 DELETE FROM sqlite_sequence WHERE name IN ('objects', 'blobs_hot');",
            )?;
            for (k, v) in [
                ("root_ct_id", "0"),
                ("root_mt_id", "0"),
                ("packed_blob_count", "0"),
                ("mirror_tree_count", "0"),
                ("total_packed_entries", "0"),
                ("unique_pack_objects", "0"),
            ] {
                tx.execute(
                    "INSERT INTO catalog_meta(key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![k, v],
                )?;
            }
        } else {
            tx.execute("DELETE FROM remote_index", [])?;
            if self.has_mirror_table {
                tx.execute("DELETE FROM mirror_index", [])?;
            }
        }
        tx.execute(
            "INSERT INTO catalog_meta(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![REMOTE_BACKEND_META_KEY, backend_id],
        )?;
        tx.commit()?;
        self.packed_blob_count = 0;
        self.root_ct_id = 0;
        self.root_mt_id = 0;
        let mut cache = self.v2_cache.borrow_mut();
        cache.clear_objects();
        cache.blob_pages.clear();
        cache.ct_packs.clear();
        cache.mt_packs.clear();
        Ok(true)
    }

    pub fn needs_auto_compact(&self) -> bool {
        if self.schema_version < CATALOG_SCHEMA_VERSION {
            return true;
        }
        let Ok((_, hot_blobs, _, hot_mirrors)) = self.catalog_counts() else {
            return false;
        };
        hot_blobs >= AUTO_COMPACT_BLOBS_HOT_THRESHOLD
            || hot_mirrors >= AUTO_COMPACT_MIRROR_HOT_THRESHOLD
    }

    // ---------- V2 Internal Helpers (Cached Object Map, Blob Pages, Split Merkle Trees) ----------

    fn ensure_objects_cached(&self) -> Result<()> {
        if self.v2_cache.borrow().objects_loaded {
            return Ok(());
        }
        let mut map = HashMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT obj_id, object_key, stored_bytes, encoding, pack_sha256, pack_codec, gdrive_profile, storage_class, verify_mode
             FROM objects",
        )?;
        let rows = stmt.query_map([], |r| {
            let psha: Option<Vec<u8>> = r.get(4)?;
            Ok(CatalogObject {
                obj_id: r.get(0)?,
                object_key: r.get(1)?,
                stored_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                encoding: r.get(3)?,
                pack_sha256: psha.map(hex::encode),
                pack_codec: r.get(5)?,
                gdrive_profile: r.get::<_, Option<String>>(6)?.filter(|s| !s.is_empty()),
                storage_class: r.get::<_, Option<String>>(7)?.filter(|s| !s.is_empty()),
                verify_mode: r.get(8)?,
            })
        })?;
        for row in rows {
            let obj = row?;
            map.insert(obj.obj_id, obj);
        }
        let mut cache = self.v2_cache.borrow_mut();
        cache.objects_by_id = map;
        cache.objects_loaded = true;
        Ok(())
    }

    fn get_object(&self, obj_id: i64) -> Result<Option<CatalogObject>> {
        self.ensure_objects_cached()?;
        Ok(self.v2_cache.borrow().objects_by_id.get(&obj_id).cloned())
    }

    fn load_blob_page_cached(&self, page_id: i64) -> Result<Option<Vec<PackedBlob>>> {
        if let Some(hit) = self.v2_cache.borrow().blob_pages.get(&page_id) {
            return Ok(Some(hit.clone()));
        }
        let raw_opt: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM blob_pages WHERE page_id = ?1",
                params![page_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(comp) = raw_opt else {
            return Ok(None);
        };
        let dec = decode_blob_page(page_id, &comp)?;
        let mut cache = self.v2_cache.borrow_mut();
        if cache.blob_pages.len() >= V2Cache::MAX_CACHED_BLOB_PAGES {
            cache.blob_pages.clear();
        }
        cache.blob_pages.insert(page_id, dec.clone());
        Ok(Some(dec))
    }

    fn load_hot_blob_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PackedBlob> {
        let sha_v: Vec<u8> = r.get(1)?;
        let mut sha256 = [0u8; 32];
        if sha_v.len() == 32 {
            sha256.copy_from_slice(&sha_v);
        }
        let b3_v: Option<Vec<u8>> = r.get(2)?;
        let blake3 = b3_v.and_then(|v| {
            if v.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&v);
                Some(arr)
            } else {
                None
            }
        });
        let member = r.get::<_, Option<String>>(5)?.filter(|s| !s.is_empty());
        Ok(PackedBlob {
            blob_id: r.get(0)?,
            sha256,
            blake3,
            bytes: r.get::<_, i64>(3)?.max(0) as u64,
            obj_id: r.get(4)?,
            member,
            rel_path: r.get(6)?,
            pack_offset: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
            pack_length: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
            verified_epoch: r.get(9)?,
            verify_mode: r.get(10)?,
            is_remote: r.get::<_, i64>(11)? != 0,
            rel_in_mirror: false,
        })
    }

    fn load_blob_by_id(&self, blob_id: i64) -> Result<Option<PackedBlob>> {
        if blob_id <= 0 {
            return Ok(None);
        }
        if blob_id <= self.packed_blob_count {
            let page_id = (blob_id - 1) / (BLOB_PAGE_SIZE as i64);
            let slot = ((blob_id - 1) % (BLOB_PAGE_SIZE as i64)) as usize;
            if let Some(page) = self.load_blob_page_cached(page_id)? {
                return Ok(page.get(slot).cloned());
            }
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT blob_id, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote
                 FROM blobs_hot WHERE blob_id = ?1",
                params![blob_id],
                Self::load_hot_blob_row,
            )
            .optional()
            .map_err(Into::into)
    }

    fn load_ct_node(&self, ct_id: u32) -> Result<Option<ContentTree>> {
        if ct_id == 0 {
            return Ok(None);
        }
        let target = ct_id as i64;
        // Fast check in cache
        {
            let cache = self.v2_cache.borrow();
            for (&first_id, pack) in &cache.ct_packs {
                if target >= first_id && target < first_id + (pack.len() as i64) {
                    return Ok(Some(pack[(target - first_id) as usize].clone()));
                }
            }
        }
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT first_ct_id, payload FROM ct_packs WHERE first_ct_id <= ?1 ORDER BY first_ct_id DESC LIMIT 1",
                params![target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((first_id, comp)) = row else {
            return Ok(None);
        };
        let pack = decode_ct_pack(&comp)?;
        let slot = (target - first_id) as usize;
        let result = pack.get(slot).cloned();
        let mut cache = self.v2_cache.borrow_mut();
        if cache.ct_packs.len() >= V2Cache::MAX_CACHED_TREE_PACKS {
            cache.ct_packs.clear();
        }
        cache.ct_packs.insert(first_id, pack);
        Ok(result)
    }

    fn load_mt_node(&self, mt_id: u32) -> Result<Option<MetaTree>> {
        if mt_id == 0 {
            return Ok(None);
        }
        let target = mt_id as i64;
        {
            let cache = self.v2_cache.borrow();
            for (&first_id, pack) in &cache.mt_packs {
                if target >= first_id && target < first_id + (pack.len() as i64) {
                    return Ok(Some(pack[(target - first_id) as usize].clone()));
                }
            }
        }
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT first_mt_id, payload FROM mt_packs WHERE first_mt_id <= ?1 ORDER BY first_mt_id DESC LIMIT 1",
                params![target],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((first_id, comp)) = row else {
            return Ok(None);
        };
        let pack = decode_mt_pack(&comp)?;
        let slot = (target - first_id) as usize;
        let result = pack.get(slot).cloned();
        let mut cache = self.v2_cache.borrow_mut();
        if cache.mt_packs.len() >= V2Cache::MAX_CACHED_TREE_PACKS {
            cache.mt_packs.clear();
        }
        cache.mt_packs.insert(first_id, pack);
        Ok(result)
    }

    fn find_mirror_in_merkle(&self, rel_path: &str) -> Result<Option<(i64, i64, u32, i64)>> {
        if self.root_ct_id == 0 || self.root_mt_id == 0 || rel_path.is_empty() {
            return Ok(None);
        }
        let parts: Vec<&str> = rel_path.split('/').collect();
        let mut ct_id = self.root_ct_id;
        let mut mt_id = self.root_mt_id;
        for &comp in &parts[..parts.len() - 1] {
            let Some(ct) = self.load_ct_node(ct_id)? else {
                return Ok(None);
            };
            let Ok(idx) = ct.subdirs.binary_search_by(|(name, _)| name.as_str().cmp(comp)) else {
                return Ok(None);
            };
            let Some(mt) = self.load_mt_node(mt_id)? else {
                return Ok(None);
            };
            ct_id = ct.subdirs[idx].1;
            mt_id = *mt.child_mt_ids.get(idx).unwrap_or(&0);
            if ct_id == 0 || mt_id == 0 {
                return Ok(None);
            }
        }
        let leaf = parts[parts.len() - 1];
        let Some(ct) = self.load_ct_node(ct_id)? else {
            return Ok(None);
        };
        let Ok(idx) = ct.files.binary_search_by(|(name, _, _)| name.as_str().cmp(leaf)) else {
            return Ok(None);
        };
        let Some(mt) = self.load_mt_node(mt_id)? else {
            return Ok(None);
        };
        let (_, blob_id, mode) = &ct.files[idx];
        let mtime_ns = *mt.mtime_ns.get(idx).unwrap_or(&0);
        let synced_ep = *mt.synced_epoch.get(idx).unwrap_or(&0);
        Ok(Some((*blob_id, mtime_ns, *mode, synced_ep)))
    }

    fn walk_merkle_all<F>(&self, mut visit: F) -> Result<()>
    where
        F: FnMut(String, i64, i64, u32, i64) -> Result<()>,
    {
        if self.root_ct_id == 0 || self.root_mt_id == 0 {
            return Ok(());
        }
        // Load all ct_packs and mt_packs once in RAM for fast full-tree traversal (zero repeated queries).
        let mut all_ct: Vec<ContentTree> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT payload FROM ct_packs ORDER BY first_ct_id")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let comp: Vec<u8> = r.get(0)?;
                all_ct.extend(decode_ct_pack(&comp)?);
            }
        }
        let mut all_mt: Vec<MetaTree> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT payload FROM mt_packs ORDER BY first_mt_id")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let comp: Vec<u8> = r.get(0)?;
                all_mt.extend(decode_mt_pack(&comp)?);
            }
        }

        // Iterative DFS stack: (prefix, ct_id, mt_id)
        let mut stack: Vec<(String, u32, u32)> = vec![(String::new(), self.root_ct_id, self.root_mt_id)];
        while let Some((prefix, ct_id, mt_id)) = stack.pop() {
            if ct_id == 0 || mt_id == 0 {
                continue;
            }
            let Some(ct) = all_ct.get((ct_id - 1) as usize) else {
                continue;
            };
            let Some(mt) = all_mt.get((mt_id - 1) as usize) else {
                continue;
            };
            // Push subdirs in reverse so DFS pops them in sorted ascending order.
            for idx in (0..ct.subdirs.len()).rev() {
                let (ref dname, child_ct) = ct.subdirs[idx];
                let child_mt = *mt.child_mt_ids.get(idx).unwrap_or(&0);
                let child_pfx = if prefix.is_empty() {
                    dname.clone()
                } else {
                    format!("{prefix}/{dname}")
                };
                stack.push((child_pfx, child_ct, child_mt));
            }
            for (idx, (fname, blob_id, mode)) in ct.files.iter().enumerate() {
                let mtime_ns = *mt.mtime_ns.get(idx).unwrap_or(&0);
                let synced_ep = *mt.synced_epoch.get(idx).unwrap_or(&0);
                let rel = if prefix.is_empty() {
                    fname.clone()
                } else {
                    format!("{prefix}/{fname}")
                };
                visit(rel, *blob_id, mtime_ns, *mode, synced_ep)?;
            }
        }
        Ok(())
    }

    fn load_all_v2_blobs_map(&self) -> Result<Vec<PackedBlob>> {
        let mut packed: Vec<PackedBlob> = Vec::with_capacity(self.packed_blob_count.max(0) as usize);
        {
            let mut stmt = self
                .conn
                .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let pid: i64 = r.get(0)?;
                let comp: Vec<u8> = r.get(1)?;
                packed.extend(decode_blob_page(pid, &comp)?);
            }
        }
        let mut stmt = self.conn.prepare(
            "SELECT blob_id, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote
             FROM blobs_hot ORDER BY blob_id",
        )?;
        let hot: Vec<PackedBlob> = stmt
            .query_map([], Self::load_hot_blob_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        packed.extend(hot);
        Ok(packed)
    }

    // ---------- Public Hash Index API ----------

    pub fn load_all_hashes(&self) -> Result<Vec<HashRecord>> {
        let ctime_sel = if self.has_hash_ctime_col {
            "ctime_ns"
        } else {
            "0 AS ctime_ns"
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT rel_path, size, mtime_ns, {ctime_sel}, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at
             FROM hash_index ORDER BY rel_path"
        ))?;
        let rows = stmt.query_map([], |r| {
            Ok(HashRecord {
                rel_path: r.get(0)?,
                size: r.get::<_, i64>(1)? as u64,
                mtime_ns: r.get(2)?,
                ctime_ns: r.get(3)?,
                ino: r.get::<_, i64>(4)? as u64,
                dev: r.get::<_, i64>(5)? as u64,
                sha256: r.get(6)?,
                blake3: r.get(7)?,
                is_secret: r.get::<_, i64>(8)? != 0,
                is_sqlite: r.get::<_, i64>(9)? != 0,
                updated_at: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn upsert_hashes(&mut self, records: &[HashRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO hash_index(rel_path, size, mtime_ns, ctime_ns, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(rel_path) DO UPDATE SET
                   size=excluded.size,
                   mtime_ns=excluded.mtime_ns,
                   ctime_ns=excluded.ctime_ns,
                   ino=excluded.ino,
                   dev=excluded.dev,
                   sha256=excluded.sha256,
                   blake3=excluded.blake3,
                   is_secret=excluded.is_secret,
                   is_sqlite=excluded.is_sqlite,
                   updated_at=excluded.updated_at",
            )?;
            for r in records {
                stmt.execute(params![
                    r.rel_path,
                    r.size as i64,
                    r.mtime_ns,
                    r.ctime_ns,
                    r.ino as i64,
                    r.dev as i64,
                    r.sha256,
                    r.blake3,
                    r.is_secret as i64,
                    r.is_sqlite as i64,
                    r.updated_at
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // ---------- Public Remote Index API (Dual v1 / v2) ----------

    pub fn upsert_remotes(&mut self, records: &[RemoteRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let tx = self.conn.transaction()?;
            {
                let mut upsert_obj = tx.prepare(
                    "INSERT INTO objects(object_key, stored_bytes, encoding, pack_sha256, pack_codec, gdrive_profile, storage_class, verify_mode)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(object_key) DO UPDATE SET
                       stored_bytes = MAX(objects.stored_bytes, excluded.stored_bytes),
                       encoding = excluded.encoding,
                       pack_sha256 = COALESCE(excluded.pack_sha256, objects.pack_sha256),
                       pack_codec = COALESCE(excluded.pack_codec, objects.pack_codec),
                       gdrive_profile = COALESCE(excluded.gdrive_profile, objects.gdrive_profile),
                       storage_class = COALESCE(excluded.storage_class, objects.storage_class),
                       verify_mode = excluded.verify_mode",
                )?;
                let mut sel_obj = tx.prepare("SELECT obj_id FROM objects WHERE object_key = ?1")?;
                let mut ins_blob = tx.prepare(
                    "INSERT INTO blobs_hot(sha_prefix, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1)
                     ON CONFLICT(obj_id, member) DO UPDATE SET
                       sha_prefix = excluded.sha_prefix,
                       sha256 = excluded.sha256,
                       blake3 = excluded.blake3,
                       bytes = excluded.bytes,
                       rel_path = excluded.rel_path,
                       pack_offset = excluded.pack_offset,
                       pack_length = excluded.pack_length,
                       verified_epoch = excluded.verified_epoch,
                       verify_mode = excluded.verify_mode,
                       is_remote = 1",
                )?;
                let mut local_oid_cache: HashMap<String, i64> = HashMap::new();
                for rec in records {
                    let oid = if let Some(&id) = local_oid_cache.get(&rec.object_key) {
                        id
                    } else {
                        let psha = rec
                            .pack_sha256
                            .as_deref()
                            .and_then(|s| decode_sha256_hex(s).ok())
                            .map(|b| b.to_vec());
                        upsert_obj.execute(params![
                            rec.object_key,
                            rec.stored_bytes as i64,
                            rec.encoding,
                            psha,
                            rec.pack_codec,
                            rec.gdrive_profile,
                            rec.storage_class,
                            rec.verify_mode,
                        ])?;
                        let id: i64 =
                            sel_obj.query_row(params![rec.object_key], |r| r.get(0))?;
                        local_oid_cache.insert(rec.object_key.clone(), id);
                        id
                    };
                    let sha_bytes = decode_sha256_hex(&rec.sha256)?;
                    let sha_pfx = sha256_prefix_i64(&sha_bytes);
                    let b3_bytes = rec
                        .blake3
                        .as_deref()
                        .and_then(|s| decode_sha256_hex(s).ok())
                        .map(|b| b.to_vec());
                    let member_key = rec.member.as_deref().unwrap_or("");
                    ins_blob.execute(params![
                        sha_pfx,
                        sha_bytes.as_slice(),
                        b3_bytes,
                        rec.bytes as i64,
                        oid,
                        member_key,
                        rec.rel_path,
                        rec.pack_offset.map(|v| v as i64),
                        rec.pack_length.map(|v| v as i64),
                        iso_to_epoch(&rec.verified_at),
                        rec.verify_mode,
                    ])?;
                }
            }
            tx.commit()?;
            self.v2_cache.borrow_mut().clear_objects();
            return Ok(());
        }

        // Legacy v1 path
        let tx = self.conn.transaction()?;
        {
            let mut ins = tx.prepare(
                "INSERT INTO remote_index(object_key, rel_path, sha256, blake3, bytes, stored_bytes, encoding, member, pack_sha256, pack_offset, pack_length, pack_codec, gdrive_profile, storage_class, verified_at, verify_mode)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(object_key, member) DO UPDATE SET
                   rel_path=excluded.rel_path,
                   sha256=excluded.sha256,
                   blake3=excluded.blake3,
                   bytes=excluded.bytes,
                   stored_bytes=excluded.stored_bytes,
                   encoding=excluded.encoding,
                   pack_sha256=excluded.pack_sha256,
                   pack_offset=excluded.pack_offset,
                   pack_length=excluded.pack_length,
                   pack_codec=excluded.pack_codec,
                   gdrive_profile=excluded.gdrive_profile,
                   storage_class=COALESCE(excluded.storage_class, remote_index.storage_class),
                   verified_at=excluded.verified_at,
                   verify_mode=excluded.verify_mode",
            )?;
            for rec in records {
                let member_key = rec.member.as_deref().unwrap_or("");
                ins.execute(params![
                    rec.object_key,
                    rec.rel_path,
                    rec.sha256,
                    rec.blake3,
                    rec.bytes as i64,
                    rec.stored_bytes as i64,
                    rec.encoding,
                    member_key,
                    rec.pack_sha256,
                    rec.pack_offset.map(|v| v as i64),
                    rec.pack_length.map(|v| v as i64),
                    rec.pack_codec,
                    rec.gdrive_profile,
                    rec.storage_class,
                    rec.verified_at,
                    rec.verify_mode,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn find_remote_key_and_profile_by_path_or_key(
        &self,
        norm: &str,
    ) -> Result<Option<(String, Option<String>)>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            // 1. Direct match on `objects.object_key` (O(1) on tiny `objects` table).
            if let Some(hit) = self
                .conn
                .query_row(
                    "SELECT object_key, gdrive_profile FROM objects WHERE object_key = ?1 LIMIT 1",
                    params![norm],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?.filter(|s| !s.is_empty()),
                        ))
                    },
                )
                .optional()?
            {
                return Ok(Some(hit));
            }
            // 2. Direct match on `blobs_hot.rel_path` (indexed).
            if let Some(oid) = self
                .conn
                .query_row(
                    "SELECT obj_id FROM blobs_hot WHERE rel_path = ?1 AND is_remote = 1 ORDER BY blob_id DESC LIMIT 1",
                    params![norm],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
            {
                if let Some(obj) = self.get_object(oid)? {
                    return Ok(Some((obj.object_key, obj.gdrive_profile)));
                }
            }
            // 3. Fast O(depth) check via mirror Merkle tree / mirror_hot.
            if let Some(m) = self.find_mirror(norm)? {
                return Ok(Some((m.object_key, m.gdrive_profile)));
            }
            // 4. Fallback scan of packed blob_pages for non-mirrored offloaded rel_path.
            let mut stmt = self
                .conn
                .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id DESC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let pid: i64 = r.get(0)?;
                let comp: Vec<u8> = r.get(1)?;
                let page = decode_blob_page(pid, &comp)?;
                for b in page.iter().rev() {
                    if b.is_remote && b.rel_path.as_deref() == Some(norm) {
                        if let Some(obj) = self.get_object(b.obj_id)? {
                            return Ok(Some((obj.object_key, obj.gdrive_profile)));
                        }
                    }
                }
            }
            return Ok(None);
        }

        let prof_col = if self.has_gdrive_profile_col {
            "gdrive_profile"
        } else {
            "NULL AS gdrive_profile"
        };
        self.conn
            .query_row(
                &format!(
                    "SELECT object_key, {prof_col} FROM remote_index WHERE rel_path = ?1 OR object_key = ?1 ORDER BY id DESC LIMIT 1"
                ),
                params![norm],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Look up the most recent remote object record indexed for `rel_path` (works on both v2 and v1).
    pub fn find_remote_by_rel_path(&self, norm: &str) -> Result<Option<RemoteRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            if let Some(b) = self
                .conn
                .query_row(
                    "SELECT blob_id, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote
                     FROM blobs_hot WHERE rel_path = ?1 AND is_remote = 1 ORDER BY blob_id DESC LIMIT 1",
                    params![norm],
                    Self::load_hot_blob_row,
                )
                .optional()?
            {
                if let Some(obj) = self.get_object(b.obj_id)? {
                    return Ok(Some(b.to_remote_record(&obj)));
                }
            }
            let mut stmt = self
                .conn
                .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id DESC")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let pid: i64 = r.get(0)?;
                let comp: Vec<u8> = r.get(1)?;
                let page = decode_blob_page(pid, &comp)?;
                for b in page.iter().rev() {
                    if b.is_remote && b.rel_path.as_deref() == Some(norm) {
                        if let Some(obj) = self.get_object(b.obj_id)? {
                            return Ok(Some(b.to_remote_record(&obj)));
                        }
                    }
                }
            }
            return Ok(None);
        }

        let cols = self.remote_select_cols();
        self.conn
            .query_row(
                &format!(
                    "SELECT {cols} FROM remote_index WHERE rel_path = ?1 ORDER BY id DESC LIMIT 1"
                ),
                params![norm],
                Self::row_to_remote,
            )
            .optional()
            .map_err(Into::into)
    }

    fn remote_select_cols(&self) -> String {
        let pack = if self.has_pack_cols {
            "pack_offset, pack_length, pack_codec"
        } else {
            "NULL AS pack_offset, NULL AS pack_length, NULL AS pack_codec"
        };
        let prof = if self.has_gdrive_profile_col {
            "gdrive_profile"
        } else {
            "NULL AS gdrive_profile"
        };
        let sc = if self.has_storage_class_col {
            "storage_class"
        } else {
            "NULL AS storage_class"
        };
        format!(
            "object_key, rel_path, sha256, blake3, bytes, stored_bytes, encoding, member, pack_sha256, {pack}, {prof}, {sc}, verified_at, verify_mode"
        )
    }

    pub fn find_remote_for_path_or_sha(
        &self,
        rel_path: &str,
        sha256: &str,
        require_exact_path: bool,
    ) -> Result<Option<RemoteRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let Ok(sha_bytes) = decode_sha256_hex(sha256) else {
                return Ok(None);
            };
            let pfx = sha256_prefix_i64(&sha_bytes);

            // Gather candidate blobs matching 64-bit prefix & exact 256-bit SHA-256 (hot first, then packed DESC).
            let mut candidates: Vec<PackedBlob> = Vec::new();
            {
                let mut stmt = self.conn.prepare(
                    "SELECT blob_id, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote
                     FROM blobs_hot WHERE sha_prefix = ?1 AND is_remote = 1 ORDER BY blob_id DESC",
                )?;
                let rows = stmt.query_map(params![pfx], Self::load_hot_blob_row)?;
                for row in rows {
                    let b = row?;
                    if b.sha256 == sha_bytes {
                        candidates.push(b);
                    }
                }
            }
            {
                let mut stmt = self.conn.prepare(
                    "SELECT blob_id FROM blob_sha_idx WHERE sha_prefix = ?1 ORDER BY blob_id DESC",
                )?;
                let bids: Vec<i64> = stmt
                    .query_map(params![pfx], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for bid in bids {
                    if let Some(b) = self.load_blob_by_id(bid)? {
                        if b.is_remote && b.sha256 == sha_bytes {
                            candidates.push(b);
                        }
                    }
                }
            }

            // Prefer exact `rel_path` match first (preserving v1 precedence).
            if let Some(exact) = candidates
                .iter()
                .find(|b| b.rel_path.as_deref() == Some(rel_path))
            {
                if let Some(obj) = self.get_object(exact.obj_id)? {
                    return Ok(Some(exact.to_remote_record(&obj)));
                }
            }
            // If `rel_path` was elided from `blob_pages` because it lives in the Merkle mirror tree,
            // verify the exact path in O(depth) via `find_mirror`.
            if candidates.iter().any(|b| b.rel_in_mirror) {
                if let Some(m) = self.find_mirror(rel_path)? {
                    if m.sha256 == sha256 {
                        if let Some(matched) = candidates.iter().find(|b| {
                            b.rel_in_mirror
                                && b.pack_offset == m.pack_offset
                                && b.pack_length == m.pack_length
                        }) {
                            if let Some(obj) = self.get_object(matched.obj_id)? {
                                let mut rec = matched.to_remote_record(&obj);
                                rec.rel_path = Some(rel_path.to_string());
                                return Ok(Some(rec));
                            }
                        }
                    }
                }
            }
            if require_exact_path {
                return Ok(None);
            }
            if let Some(any) = candidates.first() {
                if let Some(obj) = self.get_object(any.obj_id)? {
                    return Ok(Some(any.to_remote_record(&obj)));
                }
            }
            return Ok(None);
        }

        let cols = self.remote_select_cols();
        let by_path = self
            .conn
            .query_row(
                &format!(
                    "SELECT {cols} FROM remote_index WHERE rel_path = ?1 AND sha256 = ?2 ORDER BY id DESC LIMIT 1"
                ),
                params![rel_path, sha256],
                Self::row_to_remote,
            )
            .optional()?;
        if by_path.is_some() || require_exact_path {
            return Ok(by_path);
        }
        self.conn
            .query_row(
                &format!(
                    "SELECT {cols} FROM remote_index WHERE sha256 = ?1 ORDER BY id DESC LIMIT 1"
                ),
                params![sha256],
                Self::row_to_remote,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn load_all_remotes(&self) -> Result<Vec<RemoteRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let mut out = self.load_all_remotes_by_id()?;
            out.sort_by(|a, b| {
                let ka = a.rel_path.as_deref().unwrap_or(&a.object_key);
                let kb = b.rel_path.as_deref().unwrap_or(&b.object_key);
                ka.cmp(kb)
            });
            return Ok(out);
        }
        let cols = self.remote_select_cols();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {cols} FROM remote_index ORDER BY COALESCE(rel_path, object_key)"
        ))?;
        let rows = stmt.query_map([], Self::row_to_remote)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Fast sequential primary-key scan of remote blobs (avoids SQLite temp B-tree sort under
    /// 132+ concurrent readers) preserving row insertion order (`ORDER BY id`).
    pub fn load_all_remotes_by_id(&self) -> Result<Vec<RemoteRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            self.ensure_objects_cached()?;
            let cache = self.v2_cache.borrow();
            let hot_rows: Vec<PackedBlob> = {
                let mut stmt = self.conn.prepare(
                    "SELECT blob_id, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote
                     FROM blobs_hot WHERE is_remote = 1 ORDER BY blob_id",
                )?;
                let rows = stmt.query_map([], Self::load_hot_blob_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let hot_override: HashSet<(i64, String)> = if hot_rows.is_empty() {
                HashSet::new()
            } else {
                hot_rows
                    .iter()
                    .map(|b| (b.obj_id, b.member.clone().unwrap_or_default()))
                    .collect()
            };

            let mut out: Vec<RemoteRecord> =
                Vec::with_capacity((self.packed_blob_count.max(0) as usize) + hot_rows.len());
            let mut need_mirror_rel: Vec<(usize, i64)> = Vec::new();
            {
                let mut stmt = self
                    .conn
                    .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let pid: i64 = r.get(0)?;
                    let comp: Vec<u8> = r.get(1)?;
                    for b in decode_blob_page(pid, &comp)? {
                        if !b.is_remote {
                            continue;
                        }
                        if !hot_override.is_empty()
                            && hot_override.contains(&(b.obj_id, b.member.clone().unwrap_or_default()))
                        {
                            continue;
                        }
                        if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                            let idx = out.len();
                            if b.rel_in_mirror && b.rel_path.is_none() {
                                need_mirror_rel.push((idx, b.blob_id));
                            }
                            out.push(b.to_remote_record(obj));
                        }
                    }
                }
            }
            drop(cache);
            if !need_mirror_rel.is_empty() {
                // Collect live mirror_hot tombstones/overrides so deleted paths aren't assigned.
                let mut deleted_paths: HashSet<String> = HashSet::new();
                let mut hot_paths_by_bid: HashMap<i64, String> = HashMap::new();
                {
                    let mut stmt = self
                        .conn
                        .prepare("SELECT rel_path, blob_id, deleted FROM mirror_hot")?;
                    let mut rows = stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        let rel: String = r.get(0)?;
                        let bid: i64 = r.get(1)?;
                        let del: i64 = r.get(2)?;
                        if del != 0 {
                            deleted_paths.insert(rel);
                        } else {
                            hot_paths_by_bid.entry(bid).or_insert(rel);
                        }
                    }
                }
                let mut wanted: HashMap<i64, Vec<usize>> =
                    HashMap::with_capacity(need_mirror_rel.len());
                for (idx, bid) in need_mirror_rel {
                    if let Some(hp) = hot_paths_by_bid.get(&bid) {
                        out[idx].rel_path = Some(hp.clone());
                    } else {
                        wanted.entry(bid).or_default().push(idx);
                    }
                }
                if !wanted.is_empty() {
                    self.walk_merkle_all(|rel, blob_id, _, _, _| {
                        if wanted.contains_key(&blob_id) && !deleted_paths.contains(&rel) {
                            if let Some(idxs) = wanted.remove(&blob_id) {
                                for idx in idxs {
                                    out[idx].rel_path = Some(rel.clone());
                                }
                            }
                        }
                        Ok(())
                    })?;
                }
            }
            let cache = self.v2_cache.borrow();
            for b in hot_rows {
                if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                    out.push(b.to_remote_record(obj));
                }
            }
            return Ok(out);
        }

        let cols = self.remote_select_cols();
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {cols} FROM remote_index ORDER BY id"))?;
        let rows = stmt.query_map([], Self::row_to_remote)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Load only `mirror` rows whose `rel_path` is not already present in remote blobs.
    pub fn load_mirrors_missing_from_remotes(&self) -> Result<Vec<MirrorRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let mut remote_paths: HashSet<String> = HashSet::new();
            {
                let mut stmt = self
                    .conn
                    .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let pid: i64 = r.get(0)?;
                    let comp: Vec<u8> = r.get(1)?;
                    for b in decode_blob_page(pid, &comp)? {
                        if b.is_remote {
                            if let Some(rp) = b.rel_path {
                                remote_paths.insert(rp);
                            }
                        }
                    }
                }
            }
            {
                let mut stmt = self
                    .conn
                    .prepare("SELECT rel_path FROM blobs_hot WHERE is_remote = 1 AND rel_path IS NOT NULL")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let rp: String = r.get(0)?;
                    remote_paths.insert(rp);
                }
            }
            let all_mirrors = self.load_all_mirrors()?;
            return Ok(all_mirrors
                .into_iter()
                .filter(|m| !remote_paths.contains(&m.rel_path))
                .collect());
        }

        if !self.has_mirror_table {
            return Ok(Vec::new());
        }
        let cols = self.mirror_select_cols();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {cols} FROM mirror_index m
             WHERE NOT EXISTS (SELECT 1 FROM remote_index r WHERE r.rel_path = m.rel_path)"
        ))?;
        let rows = stmt.query_map([], Self::row_to_mirror)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn remote_summary(&self) -> Result<(u64, u64)> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            // Only count objects that have at least one remote blob (or if packed/hot is all remote).
            // Fast O(1) when all objects are remote (common case), exact when mirror-only objects exist.
            let has_non_remote_hot: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM blobs_hot WHERE is_remote = 0 LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if has_non_remote_hot == 0 && self.packed_blob_count >= 0 {
                // Fast check if any object has verify_mode = 'mirror' (mirror-only synthetic object).
                let (cnt, bytes): (i64, i64) = self.conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(stored_bytes), 0) FROM objects WHERE verify_mode != 'mirror'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                return Ok((cnt.max(0) as u64, bytes.max(0) as u64));
            }
            let mut obj_ids: HashSet<i64> = HashSet::new();
            for b in self.load_all_v2_blobs_map()? {
                if b.is_remote {
                    obj_ids.insert(b.obj_id);
                }
            }
            self.ensure_objects_cached()?;
            let cache = self.v2_cache.borrow();
            let mut sum = 0u64;
            for oid in &obj_ids {
                if let Some(o) = cache.objects_by_id.get(oid) {
                    sum = sum.saturating_add(o.stored_bytes);
                }
            }
            return Ok((obj_ids.len() as u64, sum));
        }

        let (cnt, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(DISTINCT object_key), COALESCE(SUM(stored), 0)
             FROM (SELECT object_key, MAX(stored_bytes) AS stored FROM remote_index GROUP BY object_key)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((cnt.max(0) as u64, bytes.max(0) as u64))
    }

    pub fn stored_bytes_for_keys(&self, keys: &[String]) -> Result<HashMap<String, u64>> {
        let mut out = HashMap::new();
        if keys.is_empty() {
            return Ok(out);
        }
        let sql = if self.schema_version >= CATALOG_SCHEMA_VERSION {
            "SELECT stored_bytes FROM objects WHERE object_key = ?1 LIMIT 1"
        } else {
            "SELECT stored_bytes FROM remote_index WHERE object_key = ?1 LIMIT 1"
        };
        let mut stmt = self.conn.prepare(sql)?;
        for k in keys {
            if let Some(sz) = stmt.query_row(params![k], |r| r.get::<_, i64>(0)).optional()? {
                if sz > 0 {
                    out.insert(k.clone(), sz as u64);
                }
            }
        }
        Ok(out)
    }

    fn row_to_remote(r: &rusqlite::Row<'_>) -> rusqlite::Result<RemoteRecord> {
        Ok(RemoteRecord {
            object_key: r.get(0)?,
            rel_path: r.get(1)?,
            sha256: r.get(2)?,
            blake3: r.get(3)?,
            bytes: r.get::<_, i64>(4)? as u64,
            stored_bytes: r.get::<_, i64>(5)? as u64,
            encoding: r.get(6)?,
            member: r.get::<_, Option<String>>(7)?.filter(|s| !s.is_empty()),
            pack_sha256: r.get(8)?,
            pack_offset: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
            pack_length: r.get::<_, Option<i64>>(10)?.map(|v| v as u64),
            pack_codec: r.get(11)?,
            gdrive_profile: r.get::<_, Option<String>>(12)?.filter(|s| !s.is_empty()),
            storage_class: r.get::<_, Option<String>>(13)?.filter(|s| !s.is_empty()),
            verified_at: r.get(14)?,
            verify_mode: r.get(15)?,
        })
    }

    // ---------- Public Pins API ----------

    pub fn pin_add(&self, pin: &PinRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pins(id, path, holder, reason, pinned_at, expires_at, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                pin.id,
                pin.path,
                pin.holder,
                pin.reason,
                pin.pinned_at,
                pin.expires_at,
                pin.bytes as i64
            ],
        )?;
        Ok(())
    }

    pub fn pin_rm(&self, id: &str) -> Result<bool> {
        let n = self.conn.execute("DELETE FROM pins WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn pin_gc(&self, now_iso_str: &str) -> Result<usize> {
        Ok(self
            .conn
            .execute("DELETE FROM pins WHERE expires_at <= ?1", params![now_iso_str])?)
    }

    pub fn pins_list(&self, only_active: bool) -> Result<Vec<PinRecord>> {
        let now = now_iso();
        let sql = if only_active {
            "SELECT id, path, holder, reason, pinned_at, expires_at, bytes FROM pins WHERE expires_at > ?1 ORDER BY expires_at ASC"
        } else {
            "SELECT id, path, holder, reason, pinned_at, expires_at, bytes FROM pins ORDER BY expires_at ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mapper = |r: &rusqlite::Row<'_>| {
            Ok(PinRecord {
                id: r.get(0)?,
                path: r.get(1)?,
                holder: r.get(2)?,
                reason: r.get(3)?,
                pinned_at: r.get(4)?,
                expires_at: r.get(5)?,
                bytes: r.get::<_, i64>(6)? as u64,
            })
        };
        let rows = if only_active {
            stmt.query_map(params![now], mapper)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map([], mapper)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(rows)
    }

    // ---------- Public Mirror Index API (Dual v1 / v2 LSM+Merkle) ----------

    fn mirror_select_cols(&self) -> String {
        let prof = if self.has_mirror_profile_col {
            "gdrive_profile"
        } else {
            "NULL AS gdrive_profile"
        };
        let sc = if self.has_mirror_storage_class_col {
            "storage_class"
        } else {
            "NULL AS storage_class"
        };
        format!(
            "rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, pack_offset, pack_length, pack_codec, {prof}, {sc}, synced_at"
        )
    }

    pub fn upsert_mirrors(&mut self, records: &[MirrorRecord]) -> Result<()> {
        if records.is_empty() || !self.has_mirror_table {
            return Ok(());
        }
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let tx = self.conn.transaction()?;
            {
                let mut upsert_obj = tx.prepare(
                    "INSERT INTO objects(object_key, stored_bytes, encoding, pack_sha256, pack_codec, gdrive_profile, storage_class, verify_mode)
                     VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, 'mirror')
                     ON CONFLICT(object_key) DO UPDATE SET
                       pack_codec = COALESCE(objects.pack_codec, excluded.pack_codec),
                       gdrive_profile = COALESCE(objects.gdrive_profile, excluded.gdrive_profile),
                       storage_class = COALESCE(excluded.storage_class, objects.storage_class)",
                )?;
                let mut sel_obj = tx.prepare("SELECT obj_id FROM objects WHERE object_key = ?1")?;
                let mut sel_hot_blob = tx.prepare(
                    "SELECT blob_id FROM blobs_hot WHERE obj_id = ?1 AND member = ?2 LIMIT 1",
                )?;
                let mut sel_packed_sha = tx.prepare(
                    "SELECT blob_id FROM blob_sha_idx WHERE sha_prefix = ?1",
                )?;
                let mut sel_page =
                    tx.prepare("SELECT payload FROM blob_pages WHERE page_id = ?1")?;
                let mut ins_hot_blob = tx.prepare(
                    "INSERT INTO blobs_hot(sha_prefix, sha256, blake3, bytes, obj_id, member, rel_path, pack_offset, pack_length, verified_epoch, verify_mode, is_remote)
                     VALUES (?1, ?2, NULL, ?3, ?4, ?5, NULL, ?6, ?7, ?8, 'mirror', 0)
                     ON CONFLICT(obj_id, member) DO UPDATE SET
                       pack_offset = COALESCE(blobs_hot.pack_offset, excluded.pack_offset),
                       pack_length = COALESCE(blobs_hot.pack_length, excluded.pack_length)",
                )?;
                let mut upsert_m = tx.prepare(
                    "INSERT INTO mirror_hot(rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0)
                     ON CONFLICT(rel_path) DO UPDATE SET
                       blob_id = excluded.blob_id,
                       mtime_ns = excluded.mtime_ns,
                       mode = excluded.mode,
                       synced_epoch = excluded.synced_epoch,
                       deleted = 0",
                )?;

                let mut oid_cache: HashMap<String, i64> = HashMap::new();
                let mut bid_cache: HashMap<(i64, String, [u8; 32]), i64> = HashMap::new();
                let mut local_pages: HashMap<i64, Vec<PackedBlob>> = HashMap::new();

                for r in records {
                    let oid = if let Some(&id) = oid_cache.get(&r.object_key) {
                        id
                    } else {
                        upsert_obj.execute(params![
                            r.object_key,
                            r.pack_length.unwrap_or(r.bytes) as i64,
                            r.encoding,
                            r.pack_codec,
                            r.gdrive_profile,
                            r.storage_class,
                        ])?;
                        let id: i64 = sel_obj.query_row(params![r.object_key], |row| row.get(0))?;
                        oid_cache.insert(r.object_key.clone(), id);
                        id
                    };

                    let sha_bytes = decode_sha256_hex(&r.sha256)?;
                    let sha_pfx = sha256_prefix_i64(&sha_bytes);
                    let member_key = r.member.clone().unwrap_or_default();
                    let cache_k = (oid, member_key.clone(), sha_bytes);

                    let bid = if let Some(&id) = bid_cache.get(&cache_k) {
                        id
                    } else if let Some(hot_id) = sel_hot_blob
                        .query_row(params![oid, &member_key], |row| row.get::<_, i64>(0))
                        .optional()?
                    {
                        bid_cache.insert(cache_k, hot_id);
                        hot_id
                    } else {
                        // Check existing packed blob_pages via 64-bit sha_prefix index.
                        let mut found_packed = None;
                        if self.packed_blob_count > 0 {
                            let cands: Vec<i64> = sel_packed_sha
                                .query_map(params![sha_pfx], |row| row.get(0))?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            for cid in cands {
                                let pid = (cid - 1) / (BLOB_PAGE_SIZE as i64);
                                let slot = ((cid - 1) % (BLOB_PAGE_SIZE as i64)) as usize;
                                let page = if let Some(p) = local_pages.get(&pid) {
                                    p
                                } else {
                                    let comp: Vec<u8> =
                                        sel_page.query_row(params![pid], |row| row.get(0))?;
                                    let dec = decode_blob_page(pid, &comp)?;
                                    if local_pages.len() >= 64 {
                                        local_pages.clear();
                                    }
                                    local_pages.insert(pid, dec);
                                    local_pages.get(&pid).unwrap()
                                };
                                if let Some(pb) = page.get(slot) {
                                    if pb.sha256 == sha_bytes
                                        && pb.obj_id == oid
                                        && pb.member.as_deref().unwrap_or("") == member_key
                                        && pb.pack_offset == r.pack_offset
                                        && pb.pack_length == r.pack_length
                                    {
                                        found_packed = Some(pb.blob_id);
                                        break;
                                    }
                                }
                            }
                        }
                        let id = if let Some(pid_match) = found_packed {
                            pid_match
                        } else {
                            ins_hot_blob.execute(params![
                                sha_pfx,
                                sha_bytes.as_slice(),
                                r.bytes as i64,
                                oid,
                                &member_key,
                                r.pack_offset.map(|v| v as i64),
                                r.pack_length.map(|v| v as i64),
                                iso_to_epoch(&r.synced_at),
                            ])?;
                            sel_hot_blob.query_row(params![oid, &member_key], |row| row.get(0))?
                        };
                        bid_cache.insert(cache_k, id);
                        id
                    };

                    upsert_m.execute(params![
                        r.rel_path,
                        bid,
                        r.mtime_ns,
                        r.mode as i64,
                        iso_to_epoch(&r.synced_at),
                    ])?;
                }
            }
            tx.commit()?;
            self.v2_cache.borrow_mut().clear_objects();
            return Ok(());
        }

        // Legacy v1 path
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO mirror_index(rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, pack_offset, pack_length, pack_codec, gdrive_profile, storage_class, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(rel_path) DO UPDATE SET
                   sha256=excluded.sha256,
                   bytes=excluded.bytes,
                   mtime_ns=excluded.mtime_ns,
                   mode=excluded.mode,
                   object_key=excluded.object_key,
                   encoding=excluded.encoding,
                   member=excluded.member,
                   pack_offset=excluded.pack_offset,
                   pack_length=excluded.pack_length,
                   pack_codec=excluded.pack_codec,
                   gdrive_profile=excluded.gdrive_profile,
                   storage_class=COALESCE(excluded.storage_class, mirror_index.storage_class),
                   synced_at=excluded.synced_at",
            )?;
            for r in records {
                let member_key = r.member.as_deref().unwrap_or("");
                stmt.execute(params![
                    r.rel_path,
                    r.sha256,
                    r.bytes as i64,
                    r.mtime_ns,
                    r.mode as i64,
                    r.object_key,
                    r.encoding,
                    member_key,
                    r.pack_offset.map(|v| v as i64),
                    r.pack_length.map(|v| v as i64),
                    r.pack_codec,
                    r.gdrive_profile,
                    r.storage_class,
                    r.synced_at,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Stream every tracked mirror row without materializing a multi-million-row `Vec<MirrorRecord>`.
    pub fn for_each_mirror<F>(&self, mut visit: F) -> Result<()>
    where
        F: FnMut(MirrorRecord) -> Result<()>,
    {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            self.ensure_objects_cached()?;
            let all_blobs = self.load_all_v2_blobs_map()?;
            let mut blob_by_id: HashMap<i64, &PackedBlob> = HashMap::with_capacity(all_blobs.len());
            for b in &all_blobs {
                blob_by_id.insert(b.blob_id, b);
            }
            let mut hot_map: HashMap<String, Option<(i64, i64, u32, i64)>> = HashMap::new();
            {
                let mut stmt = self.conn.prepare(
                    "SELECT rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted FROM mirror_hot",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let rel: String = r.get(0)?;
                    let del: i64 = r.get(5)?;
                    if del != 0 {
                        hot_map.insert(rel, None);
                    } else {
                        hot_map.insert(
                            rel,
                            Some((
                                r.get(1)?,
                                r.get(2)?,
                                r.get::<_, i64>(3)?.max(0) as u32,
                                r.get(4)?,
                            )),
                        );
                    }
                }
            }
            let cache = self.v2_cache.borrow();
            let mut seen_hot: HashSet<String> = HashSet::new();
            self.walk_merkle_all(|rel, mut blob_id, mut mtime_ns, mut mode, mut synced_ep| {
                if let Some(ov) = hot_map.get(&rel) {
                    seen_hot.insert(rel.clone());
                    let Some(&(hb, hm, hmo, hse)) = ov.as_ref() else {
                        return Ok(());
                    };
                    blob_id = hb;
                    mtime_ns = hm;
                    mode = hmo;
                    synced_ep = hse;
                }
                if let Some(b) = blob_by_id.get(&blob_id) {
                    if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                        visit(b.to_mirror_record(obj, rel, mtime_ns, mode, synced_ep))?;
                    }
                }
                Ok(())
            })?;
            for (rel, ov) in hot_map {
                if seen_hot.contains(&rel) {
                    continue;
                }
                let Some((blob_id, mtime_ns, mode, synced_ep)) = ov else {
                    continue;
                };
                if let Some(b) = blob_by_id.get(&blob_id) {
                    if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                        visit(b.to_mirror_record(obj, rel, mtime_ns, mode, synced_ep))?;
                    }
                }
            }
            return Ok(());
        }

        if !self.has_mirror_table {
            return Ok(());
        }
        let cols = self.mirror_select_cols();
        // No ORDER BY needed for streaming compaction (avoids massive SQLite temp B-tree sort!).
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {cols} FROM mirror_index"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let rec = Self::row_to_mirror(row)?;
            visit(rec)?;
        }
        Ok(())
    }

    pub fn load_all_mirrors(&self) -> Result<Vec<MirrorRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            self.ensure_objects_cached()?;
            let all_blobs = self.load_all_v2_blobs_map()?;
            let mut blob_by_id: HashMap<i64, &PackedBlob> = HashMap::with_capacity(all_blobs.len());
            for b in &all_blobs {
                blob_by_id.insert(b.blob_id, b);
            }

            // Load mirror_hot overlay (deletes & updates/inserts).
            let mut hot_map: HashMap<String, Option<(i64, i64, u32, i64)>> = HashMap::new();
            {
                let mut stmt = self.conn.prepare(
                    "SELECT rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted FROM mirror_hot",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let rel: String = r.get(0)?;
                    let del: i64 = r.get(5)?;
                    if del != 0 {
                        hot_map.insert(rel, None);
                    } else {
                        hot_map.insert(
                            rel,
                            Some((
                                r.get(1)?,
                                r.get(2)?,
                                r.get::<_, i64>(3)?.max(0) as u32,
                                r.get(4)?,
                            )),
                        );
                    }
                }
            }

            let cache = self.v2_cache.borrow();
            let mut out: Vec<MirrorRecord> = Vec::new();
            let mut seen_hot: HashSet<String> = HashSet::new();

            self.walk_merkle_all(|rel, mut blob_id, mut mtime_ns, mut mode, mut synced_ep| {
                if let Some(ov) = hot_map.get(&rel) {
                    seen_hot.insert(rel.clone());
                    let Some(&(hb, hm, hmo, hse)) = ov.as_ref() else {
                        return Ok(()); // tombstoned
                    };
                    blob_id = hb;
                    mtime_ns = hm;
                    mode = hmo;
                    synced_ep = hse;
                }
                if let Some(b) = blob_by_id.get(&blob_id) {
                    if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                        out.push(b.to_mirror_record(obj, rel, mtime_ns, mode, synced_ep));
                    }
                }
                Ok(())
            })?;

            // Append newly inserted hot rows not present in Merkle tree.
            let mut added_hot = false;
            for (rel, ov) in hot_map {
                if seen_hot.contains(&rel) {
                    continue;
                }
                let Some((blob_id, mtime_ns, mode, synced_ep)) = ov else {
                    continue;
                };
                if let Some(b) = blob_by_id.get(&blob_id) {
                    if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                        out.push(b.to_mirror_record(obj, rel, mtime_ns, mode, synced_ep));
                        added_hot = true;
                    }
                }
            }
            if added_hot {
                out.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
            }
            return Ok(out);
        }

        if !self.has_mirror_table {
            return Ok(Vec::new());
        }
        let cols = self.mirror_select_cols();
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {cols} FROM mirror_index ORDER BY rel_path"))?;
        let rows = stmt.query_map([], Self::row_to_mirror)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn find_mirror(&self, rel_path: &str) -> Result<Option<MirrorRecord>> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            // 1. Check mirror_hot delta first.
            let hot: Option<(i64, i64, i64, i64, i64)> = self
                .conn
                .query_row(
                    "SELECT blob_id, mtime_ns, mode, synced_epoch, deleted FROM mirror_hot WHERE rel_path = ?1",
                    params![rel_path],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let raw = match hot {
                Some((_, _, _, _, del)) if del != 0 => return Ok(None),
                Some((bid, mt, mo, ep, _)) => Some((bid, mt, mo.max(0) as u32, ep)),
                None => self.find_mirror_in_merkle(rel_path)?,
            };
            let Some((blob_id, mtime_ns, mode, synced_ep)) = raw else {
                return Ok(None);
            };
            let Some(blob) = self.load_blob_by_id(blob_id)? else {
                return Ok(None);
            };
            let Some(obj) = self.get_object(blob.obj_id)? else {
                return Ok(None);
            };
            return Ok(Some(blob.to_mirror_record(
                &obj,
                rel_path.to_string(),
                mtime_ns,
                mode,
                synced_ep,
            )));
        }

        if !self.has_mirror_table {
            return Ok(None);
        }
        let cols = self.mirror_select_cols();
        self.conn
            .query_row(
                &format!("SELECT {cols} FROM mirror_index WHERE rel_path = ?1"),
                params![rel_path],
                Self::row_to_mirror,
            )
            .optional()
            .map_err(Into::into)
    }

    fn row_to_mirror(r: &rusqlite::Row<'_>) -> rusqlite::Result<MirrorRecord> {
        Ok(MirrorRecord {
            rel_path: r.get(0)?,
            sha256: r.get(1)?,
            bytes: r.get::<_, i64>(2)? as u64,
            mtime_ns: r.get(3)?,
            mode: r.get::<_, i64>(4)? as u32,
            object_key: r.get(5)?,
            encoding: r.get(6)?,
            member: r.get::<_, Option<String>>(7)?.filter(|s| !s.is_empty()),
            pack_offset: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
            pack_length: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
            pack_codec: r.get(10)?,
            gdrive_profile: r.get::<_, Option<String>>(11)?.filter(|s| !s.is_empty()),
            storage_class: r.get::<_, Option<String>>(12)?.filter(|s| !s.is_empty()),
            synced_at: r.get(13)?,
        })
    }

    pub fn find_hash(&self, rel_path: &str) -> Result<Option<HashRecord>> {
        let ctime_sel = if self.has_hash_ctime_col {
            "ctime_ns"
        } else {
            "0 AS ctime_ns"
        };
        self.conn
            .query_row(
                &format!(
                    "SELECT rel_path, size, mtime_ns, {ctime_sel}, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at
                     FROM hash_index WHERE rel_path = ?1"
                ),
                params![rel_path],
                |r| {
                    Ok(HashRecord {
                        rel_path: r.get(0)?,
                        size: r.get::<_, i64>(1)? as u64,
                        mtime_ns: r.get(2)?,
                        ctime_ns: r.get(3)?,
                        ino: r.get::<_, i64>(4)? as u64,
                        dev: r.get::<_, i64>(5)? as u64,
                        sha256: r.get(6)?,
                        blake3: r.get(7)?,
                        is_secret: r.get::<_, i64>(8)? != 0,
                        is_sqlite: r.get::<_, i64>(9)? != 0,
                        updated_at: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn delete_tracked_path(&mut self, rel_path: &str) -> Result<()> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let in_merkle = self.find_mirror_in_merkle(rel_path)?.is_some();
            let tx = self.conn.transaction()?;
            tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![rel_path])?;
            if in_merkle {
                tx.execute(
                    "INSERT INTO mirror_hot(rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted)
                     VALUES (?1, 0, 0, 420, 0, 1)
                     ON CONFLICT(rel_path) DO UPDATE SET deleted = 1",
                    params![rel_path],
                )?;
            } else {
                tx.execute("DELETE FROM mirror_hot WHERE rel_path = ?1", params![rel_path])?;
            }
            tx.commit()?;
            return Ok(());
        }

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![rel_path])?;
        if self.has_mirror_table {
            tx.execute("DELETE FROM mirror_index WHERE rel_path = ?1", params![rel_path])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn rename_tracked_path(&mut self, old_rel: &str, new_rel: &str) -> Result<()> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let existing_hot: Option<(i64, i64, i64, i64, i64)> = self
                .conn
                .query_row(
                    "SELECT blob_id, mtime_ns, mode, synced_epoch, deleted FROM mirror_hot WHERE rel_path = ?1",
                    params![old_rel],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let in_merkle_old = self.find_mirror_in_merkle(old_rel)?;
            let src_entry = match existing_hot {
                Some((_, _, _, _, del)) if del != 0 => None,
                Some((bid, mt, mo, ep, _)) => Some((bid, mt, mo.max(0) as u32, ep)),
                None => in_merkle_old,
            };

            let tx = self.conn.transaction()?;
            tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![new_rel])?;
            tx.execute(
                "UPDATE hash_index SET rel_path = ?2 WHERE rel_path = ?1",
                params![old_rel, new_rel],
            )?;
            tx.execute(
                "UPDATE pins SET path = ?2 WHERE path = ?1",
                params![old_rel, new_rel],
            )?;
            if let Some((bid, mt, mo, ep)) = src_entry {
                tx.execute(
                    "INSERT INTO mirror_hot(rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0)
                     ON CONFLICT(rel_path) DO UPDATE SET
                       blob_id = excluded.blob_id,
                       mtime_ns = excluded.mtime_ns,
                       mode = excluded.mode,
                       synced_epoch = excluded.synced_epoch,
                       deleted = 0",
                    params![new_rel, bid, mt, mo as i64, ep],
                )?;
                if in_merkle_old.is_some() {
                    tx.execute(
                        "INSERT INTO mirror_hot(rel_path, blob_id, mtime_ns, mode, synced_epoch, deleted)
                         VALUES (?1, 0, 0, 420, 0, 1)
                         ON CONFLICT(rel_path) DO UPDATE SET deleted = 1",
                        params![old_rel],
                    )?;
                } else {
                    tx.execute("DELETE FROM mirror_hot WHERE rel_path = ?1", params![old_rel])?;
                }
            }
            tx.commit()?;
            return Ok(());
        }

        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![new_rel])?;
        tx.execute(
            "UPDATE hash_index SET rel_path = ?2 WHERE rel_path = ?1",
            params![old_rel, new_rel],
        )?;
        tx.execute(
            "UPDATE pins SET path = ?2 WHERE path = ?1",
            params![old_rel, new_rel],
        )?;
        if self.has_mirror_table {
            tx.execute("DELETE FROM mirror_index WHERE rel_path = ?1", params![new_rel])?;
            tx.execute(
                "UPDATE mirror_index SET rel_path = ?2 WHERE rel_path = ?1",
                params![old_rel, new_rel],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn count_expired_pins(&self, now_iso_str: &str) -> Result<usize> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pins WHERE expires_at <= ?1",
            params![now_iso_str],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as usize)
    }

    pub fn delete_hashes(&mut self, rel_paths: &[String]) -> Result<usize> {
        if rel_paths.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut total = 0usize;
        {
            let mut stmt = tx.prepare("DELETE FROM hash_index WHERE rel_path = ?1")?;
            for p in rel_paths {
                total += stmt.execute(params![p])?;
            }
        }
        tx.commit()?;
        Ok(total)
    }

    pub fn wal_checkpoint_truncate(&self) -> Result<()> {
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    /// Stream `(rel_path, size, mtime_ns)` from `hash_index` row-by-row with O(1) memory.
    pub fn for_each_hash_shape<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut(&str, u64, i64),
    {
        let mut stmt = self
            .conn
            .prepare("SELECT rel_path, size, mtime_ns FROM hash_index")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let rel: String = row.get(0)?;
            let sz = row.get::<_, i64>(1)?.max(0) as u64;
            let mt: i64 = row.get(2)?;
            f(&rel, sz, mt);
        }
        Ok(())
    }

    /// Stream `(rel_path_opt, object_key, bytes, encoding)` from remote blobs with bounded memory.
    pub fn for_each_remote_shape<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut(Option<&str>, &str, u64, &str),
    {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            self.ensure_objects_cached()?;
            let cache = self.v2_cache.borrow();
            {
                let mut stmt = self
                    .conn
                    .prepare("SELECT page_id, payload FROM blob_pages ORDER BY page_id")?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let pid: i64 = r.get(0)?;
                    let comp: Vec<u8> = r.get(1)?;
                    for b in decode_blob_page(pid, &comp)? {
                        if !b.is_remote {
                            continue;
                        }
                        if let Some(obj) = cache.objects_by_id.get(&b.obj_id) {
                            f(b.rel_path.as_deref(), &obj.object_key, b.bytes, &obj.encoding);
                        }
                    }
                }
            }
            {
                let mut stmt = self.conn.prepare(
                    "SELECT obj_id, rel_path, bytes FROM blobs_hot WHERE is_remote = 1",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let oid: i64 = r.get(0)?;
                    let rel: Option<String> = r.get(1)?;
                    let sz = r.get::<_, i64>(2)?.max(0) as u64;
                    if let Some(obj) = cache.objects_by_id.get(&oid) {
                        f(rel.as_deref(), &obj.object_key, sz, &obj.encoding);
                    }
                }
            }
            return Ok(());
        }

        let mut stmt = self
            .conn
            .prepare("SELECT rel_path, object_key, bytes, encoding FROM remote_index")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let rel: Option<String> = row.get(0)?;
            let key: String = row.get(1)?;
            let sz = row.get::<_, i64>(2)?.max(0) as u64;
            let enc: String = row.get(3)?;
            f(rel.as_deref(), &key, sz, &enc);
        }
        Ok(())
    }

    // ---------- Auxiliary Table Readers (Used by Atomic v2 Compaction) ----------

    pub fn load_all_daily_rollups(&self) -> Result<Vec<DailyRollup>> {
        if !self.has_rollup_tables {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT day, tracked_files, local_bytes, offloaded_bytes, categories_json, provider
             FROM daily_rollups ORDER BY day ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DailyRollup {
                day: r.get(0)?,
                tracked_files: r.get::<_, i64>(1)?.max(0) as u64,
                local_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                offloaded_bytes: r.get::<_, i64>(3)?.max(0) as u64,
                categories_json: r.get(4)?,
                provider: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    #[allow(clippy::type_complexity)]
    pub fn load_all_transfer_samples(&self) -> Result<Vec<(i64, String, String, i64, i64, i64)>> {
        if !self.has_rollup_tables {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT at_epoch, provider, op, bytes, elapsed_ms, status_code FROM transfer_samples ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn load_all_bench_runs(&self) -> Result<Vec<(String, String, String)>> {
        let has_bench: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='bench_runs'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_bench == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT at, suite, payload_json FROM bench_runs ORDER BY id ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Persist one compact daily rollup row per calendar day (UTC `YYYY-MM-DD`).
    pub fn upsert_daily_rollup(&self, rollup: &DailyRollup) -> Result<()> {
        if !self.has_rollup_tables {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO daily_rollups(day, tracked_files, local_bytes, offloaded_bytes, categories_json, provider)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(day) DO UPDATE SET
               tracked_files=excluded.tracked_files,
               local_bytes=excluded.local_bytes,
               offloaded_bytes=excluded.offloaded_bytes,
               categories_json=excluded.categories_json,
               provider=excluded.provider",
            params![
                rollup.day,
                rollup.tracked_files as i64,
                rollup.local_bytes as i64,
                rollup.offloaded_bytes as i64,
                rollup.categories_json,
                rollup.provider,
            ],
        )?;
        Ok(())
    }

    /// Return the closest daily rollup at or before `target_day` (`YYYY-MM-DD`) and total rollup count.
    pub fn rollup_on_or_before(&self, target_day: &str) -> Result<Option<DailyRollup>> {
        if !self.has_rollup_tables {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT day, tracked_files, local_bytes, offloaded_bytes, categories_json, provider
                 FROM daily_rollups WHERE day <= ?1 ORDER BY day DESC LIMIT 1",
                params![target_day],
                |r| {
                    Ok(DailyRollup {
                        day: r.get(0)?,
                        tracked_files: r.get::<_, i64>(1)?.max(0) as u64,
                        local_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                        offloaded_bytes: r.get::<_, i64>(3)?.max(0) as u64,
                        categories_json: r.get(4)?,
                        provider: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// O(1)-RAM summary of packed entries and distinct pack objects.
    pub fn pack_reduction_summary(&self) -> Result<(u64, u64)> {
        if self.schema_version >= CATALOG_SCHEMA_VERSION {
            let base_entries = read_meta_i64(&self.conn, "total_packed_entries").max(0) as u64;
            let (hot_entries, total_pack_objs): (i64, i64) = self.conn.query_row(
                "SELECT
                   (SELECT COUNT(*) FROM blobs_hot b JOIN objects o ON o.obj_id = b.obj_id WHERE b.is_remote = 1 AND o.encoding = 'pack'),
                   (SELECT COUNT(*) FROM objects WHERE encoding = 'pack' AND verify_mode != 'mirror')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            return Ok((
                base_entries.saturating_add(hot_entries.max(0) as u64),
                total_pack_objs.max(0) as u64,
            ));
        }

        let (entries, unique_packs): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COUNT(DISTINCT object_key) FROM remote_index WHERE encoding = 'pack'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((entries.max(0) as u64, unique_packs.max(0) as u64))
    }

    /// Return the earliest daily rollup recorded in this drive's SQLite ledger.
    pub fn earliest_rollup(&self) -> Result<Option<DailyRollup>> {
        if !self.has_rollup_tables {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT day, tracked_files, local_bytes, offloaded_bytes, categories_json, provider
                 FROM daily_rollups ORDER BY day ASC LIMIT 1",
                [],
                |r| {
                    Ok(DailyRollup {
                        day: r.get(0)?,
                        tracked_files: r.get::<_, i64>(1)?.max(0) as u64,
                        local_bytes: r.get::<_, i64>(2)?.max(0) as u64,
                        offloaded_bytes: r.get::<_, i64>(3)?.max(0) as u64,
                        categories_json: r.get(4)?,
                        provider: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Record a batch of passive transfer timing samples in one SQLite transaction
    /// (prunes entries older than 30 days once per batch instead of per file).
    pub fn record_transfer_samples_batch(
        &mut self,
        samples: &[(u64, &str, &str, u64, u64, u16)],
    ) -> Result<()> {
        if !self.has_rollup_tables || samples.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO transfer_samples(at_epoch, provider, op, bytes, elapsed_ms, status_code)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for &(at_epoch, provider, op, bytes, elapsed_ms, status_code) in samples {
                stmt.execute(params![
                    at_epoch as i64,
                    provider,
                    op,
                    bytes as i64,
                    elapsed_ms as i64,
                    status_code as i64,
                ])?;
            }
        }
        let max_epoch = samples.iter().map(|s| s.0).max().unwrap_or(0);
        let cutoff = max_epoch.saturating_sub(30 * 86_400) as i64;
        let _ = tx.execute(
            "DELETE FROM transfer_samples WHERE at_epoch < ?1",
            params![cutoff],
        );
        tx.commit()?;
        Ok(())
    }

    /// Record one passive real transfer timing sample (prunes entries older than 30 days).
    pub fn record_transfer_sample(
        &self,
        at_epoch: u64,
        provider: &str,
        op: &str,
        bytes: u64,
        elapsed_ms: u64,
        status_code: u16,
    ) -> Result<()> {
        if !self.has_rollup_tables {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO transfer_samples(at_epoch, provider, op, bytes, elapsed_ms, status_code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                at_epoch as i64,
                provider,
                op,
                bytes as i64,
                elapsed_ms as i64,
                status_code as i64,
            ],
        )?;
        let cutoff = at_epoch.saturating_sub(30 * 86_400) as i64;
        let _ = self
            .conn
            .execute("DELETE FROM transfer_samples WHERE at_epoch < ?1", params![cutoff]);
        Ok(())
    }

    /// Summarize successful bytes pushed out and pulled back in over the last 7d and 30d.
    pub fn traffic_summary(&self, now_epoch: u64) -> Result<TrafficSummary> {
        if !self.has_rollup_tables {
            return Ok(TrafficSummary::default());
        }
        let since_30d = now_epoch.saturating_sub(30 * 86_400) as i64;
        let since_7d = now_epoch.saturating_sub(7 * 86_400) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT op,
                    SUM(CASE WHEN at_epoch >= ?1 THEN bytes ELSE 0 END),
                    SUM(bytes),
                    COUNT(*)
             FROM transfer_samples
             WHERE at_epoch >= ?2 AND status_code < 400
             GROUP BY op",
        )?;
        let mut out = TrafficSummary::default();
        let mut rows = stmt.query(params![since_7d, since_30d])?;
        while let Some(r) = rows.next()? {
            let op: String = r.get(0)?;
            let b7 = r.get::<_, Option<i64>>(1)?.unwrap_or(0).max(0) as u64;
            let b30 = r.get::<_, Option<i64>>(2)?.unwrap_or(0).max(0) as u64;
            let ops30 = r.get::<_, i64>(3)?.max(0) as u64;
            match op.as_str() {
                "put" => {
                    out.uploaded_bytes_7d = out.uploaded_bytes_7d.saturating_add(b7);
                    out.uploaded_bytes_30d = out.uploaded_bytes_30d.saturating_add(b30);
                    out.put_ops_30d = out.put_ops_30d.saturating_add(ops30);
                }
                "get" | "range_get" => {
                    out.downloaded_bytes_7d = out.downloaded_bytes_7d.saturating_add(b7);
                    out.downloaded_bytes_30d = out.downloaded_bytes_30d.saturating_add(b30);
                    out.get_ops_30d = out.get_ops_30d.saturating_add(ops30);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Summarize passive transfer speeds and latencies since `since_epoch` for the primary provider
    /// (bounded to the 4,096 most recent samples so background telemetry stays constant-memory).
    pub fn summarize_transfers_since(&self, since_epoch: u64) -> Result<Option<TransferSummary>> {
        if !self.has_rollup_tables {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare(
            "SELECT provider, op, bytes, elapsed_ms, status_code
             FROM transfer_samples
             WHERE at_epoch >= ?1
             ORDER BY at_epoch DESC
             LIMIT 4096",
        )?;
        let mut rows = stmt.query(params![since_epoch as i64])?;
        let mut provider = String::new();
        let mut put_mibs: Vec<f64> = Vec::new();
        let mut get_mibs: Vec<f64> = Vec::new();
        let mut range_ms: Vec<f64> = Vec::new();
        let mut error_samples = 0u64;
        let mut http_429_seen = false;
        let mut http_5xx_seen = false;
        let mut total = 0u64;

        while let Some(r) = rows.next()? {
            total += 1;
            let prov: String = r.get(0)?;
            if provider.is_empty() {
                provider = prov;
            }
            let op: String = r.get(1)?;
            let bytes = r.get::<_, i64>(2)?.max(0) as f64;
            let elapsed_ms = r.get::<_, i64>(3)?.max(1) as f64;
            let status = r.get::<_, i64>(4)?.max(0) as u16;
            if status == 429 {
                http_429_seen = true;
                error_samples += 1;
                continue;
            }
            if status >= 500 {
                http_5xx_seen = true;
                error_samples += 1;
                continue;
            }
            if status >= 400 {
                error_samples += 1;
                continue;
            }
            let mibs = (bytes / (1024.0 * 1024.0)) / (elapsed_ms / 1000.0);
            match op.as_str() {
                "put" => put_mibs.push(mibs),
                "get" => get_mibs.push(mibs),
                "range_get" => range_ms.push(elapsed_ms),
                _ => {}
            }
        }
        if total == 0 {
            return Ok(None);
        }
        fn percentile(v: &mut [f64], p: f64) -> Option<f64> {
            if v.is_empty() {
                return None;
            }
            v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let idx = (((v.len() - 1) as f64) * p).round() as usize;
            Some(v[idx.min(v.len() - 1)])
        }
        Ok(Some(TransferSummary {
            provider,
            put_samples: put_mibs.len() as u64,
            put_mibs_p50: percentile(&mut put_mibs, 0.50),
            get_samples: get_mibs.len() as u64,
            get_mibs_p50: percentile(&mut get_mibs, 0.50),
            range_samples: range_ms.len() as u64,
            range_ttfb_ms_p50: percentile(&mut range_ms, 0.50),
            range_ttfb_ms_p95: percentile(&mut range_ms, 0.95),
            error_samples,
            http_429_seen,
            http_5xx_seen,
        }))
    }
}
