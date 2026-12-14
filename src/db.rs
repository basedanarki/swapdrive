use crate::stub::now_iso;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashRecord {
    pub rel_path: String,
    pub size: u64,
    pub mtime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub sha256: String,
    pub blake3: Option<String>,
    pub is_secret: bool,
    pub is_sqlite: bool,
    pub updated_at: String,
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

pub struct StateDb {
    conn: Connection,
    has_pack_cols: bool,
    has_gdrive_profile_col: bool,
    has_storage_class_col: bool,
    has_mirror_table: bool,
    has_mirror_profile_col: bool,
    has_mirror_storage_class_col: bool,
    has_rollup_tables: bool,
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

fn table_columns(conn: &Connection, table: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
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

    pub fn open(state_dir: &Path) -> Result<Self> {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("failed creating state dir {}", state_dir.display()))?;
        let db_path = Self::db_path(state_dir);
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed opening sqlite db {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(30))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS hash_index (
                 rel_path TEXT PRIMARY KEY,
                 size INTEGER NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 ino INTEGER NOT NULL,
                 dev INTEGER NOT NULL,
                 sha256 TEXT NOT NULL,
                 blake3 TEXT,
                 is_secret INTEGER NOT NULL DEFAULT 0,
                 is_sqlite INTEGER NOT NULL DEFAULT 0,
                 updated_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_hash_sha256 ON hash_index(sha256);

             CREATE TABLE IF NOT EXISTS remote_index (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 object_key TEXT NOT NULL,
                 rel_path TEXT,
                 sha256 TEXT NOT NULL,
                 blake3 TEXT,
                 bytes INTEGER NOT NULL,
                 stored_bytes INTEGER NOT NULL,
                 encoding TEXT NOT NULL,
                 member TEXT NOT NULL DEFAULT '',
                 pack_sha256 TEXT,
                 pack_offset INTEGER,
                 pack_length INTEGER,
                 pack_codec TEXT,
                 gdrive_profile TEXT,
                 storage_class TEXT,
                 verified_at TEXT NOT NULL,
                 verify_mode TEXT NOT NULL,
                 UNIQUE(object_key, member)
             );
             CREATE INDEX IF NOT EXISTS idx_remote_sha256 ON remote_index(sha256);
             CREATE INDEX IF NOT EXISTS idx_remote_rel_path ON remote_index(rel_path);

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
             );
             CREATE INDEX IF NOT EXISTS idx_mirror_sha256 ON mirror_index(sha256);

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
        // Idempotent migration for existing sqlite files predating pack_offset, gdrive_profile, or NOT NULL member.
        for sql in [
            "ALTER TABLE remote_index ADD COLUMN pack_offset INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_length INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_codec TEXT",
            "ALTER TABLE remote_index ADD COLUMN gdrive_profile TEXT",
            "ALTER TABLE remote_index ADD COLUMN storage_class TEXT",
            "ALTER TABLE mirror_index ADD COLUMN gdrive_profile TEXT",
            "ALTER TABLE mirror_index ADD COLUMN storage_class TEXT",
            "UPDATE remote_index SET member = '' WHERE member IS NULL",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_remote_key_member ON remote_index(object_key, member)",
        ] {
            let _ = conn.execute(sql, []);
        }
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
            has_pack_cols,
            has_gdrive_profile_col,
            has_storage_class_col,
            has_mirror_table,
            has_mirror_profile_col,
            has_mirror_storage_class_col,
            has_rollup_tables,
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
        Ok(Some(Self {
            conn,
            has_pack_cols,
            has_gdrive_profile_col,
            has_storage_class_col,
            has_mirror_table,
            has_mirror_profile_col,
            has_mirror_storage_class_col,
            has_rollup_tables,
        }))
    }

    pub fn load_all_hashes(&self) -> Result<Vec<HashRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, size, mtime_ns, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at
             FROM hash_index ORDER BY rel_path",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(HashRecord {
                rel_path: r.get(0)?,
                size: r.get::<_, i64>(1)? as u64,
                mtime_ns: r.get(2)?,
                ino: r.get::<_, i64>(3)? as u64,
                dev: r.get::<_, i64>(4)? as u64,
                sha256: r.get(5)?,
                blake3: r.get(6)?,
                is_secret: r.get::<_, i64>(7)? != 0,
                is_sqlite: r.get::<_, i64>(8)? != 0,
                updated_at: r.get(9)?,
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
                "INSERT INTO hash_index(rel_path, size, mtime_ns, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(rel_path) DO UPDATE SET
                   size=excluded.size,
                   mtime_ns=excluded.mtime_ns,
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

    pub fn upsert_remotes(&mut self, records: &[RemoteRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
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
        let cols = self.remote_select_cols();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {cols} FROM remote_index ORDER BY COALESCE(rel_path, object_key)"
        ))?;
        let rows = stmt.query_map([], Self::row_to_remote)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Fast sequential primary-key scan of `remote_index` (avoids SQLite temp B-tree sort under
    /// 132+ concurrent readers) preserving row insertion order (`ORDER BY id`).
    pub fn load_all_remotes_by_id(&self) -> Result<Vec<RemoteRecord>> {
        let cols = self.remote_select_cols();
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {cols} FROM remote_index ORDER BY id"))?;
        let rows = stmt.query_map([], Self::row_to_remote)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Load only `mirror_index` rows whose `rel_path` is not already present in `remote_index`
    /// (uses `idx_remote_rel_path` inside SQLite, avoiding redundant allocations for non-dedup rows).
    pub fn load_mirrors_missing_from_remotes(&self) -> Result<Vec<MirrorRecord>> {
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
        let (cnt, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(DISTINCT object_key), COALESCE(SUM(stored), 0)
             FROM (SELECT object_key, MAX(stored_bytes) AS stored FROM remote_index GROUP BY object_key)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((cnt.max(0) as u64, bytes.max(0) as u64))
    }

    pub fn stored_bytes_for_keys(&self, keys: &[String]) -> Result<std::collections::HashMap<String, u64>> {
        let mut out = std::collections::HashMap::new();
        if keys.is_empty() {
            return Ok(out);
        }
        let mut stmt = self.conn.prepare(
            "SELECT stored_bytes FROM remote_index WHERE object_key = ?1 LIMIT 1",
        )?;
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

    pub fn load_all_mirrors(&self) -> Result<Vec<MirrorRecord>> {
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
        self.conn
            .query_row(
                "SELECT rel_path, size, mtime_ns, ino, dev, sha256, blake3, is_secret, is_sqlite, updated_at
                 FROM hash_index WHERE rel_path = ?1",
                params![rel_path],
                |r| {
                    Ok(HashRecord {
                        rel_path: r.get(0)?,
                        size: r.get::<_, i64>(1)? as u64,
                        mtime_ns: r.get(2)?,
                        ino: r.get::<_, i64>(3)? as u64,
                        dev: r.get::<_, i64>(4)? as u64,
                        sha256: r.get(5)?,
                        blake3: r.get(6)?,
                        is_secret: r.get::<_, i64>(7)? != 0,
                        is_sqlite: r.get::<_, i64>(8)? != 0,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn delete_tracked_path(&mut self, rel_path: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![rel_path])?;
        if self.has_mirror_table {
            tx.execute("DELETE FROM mirror_index WHERE rel_path = ?1", params![rel_path])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn rename_tracked_path(&mut self, old_rel: &str, new_rel: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM hash_index WHERE rel_path = ?1", params![new_rel])?;
        tx.execute(
            "UPDATE hash_index SET rel_path = ?2 WHERE rel_path = ?1",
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

    /// Stream `(rel_path_opt, object_key, bytes, encoding)` from `remote_index` with O(1) memory.
    pub fn for_each_remote_shape<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut(Option<&str>, &str, u64, &str),
    {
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

    /// O(1)-RAM SQLite summary of packed entries and distinct pack objects (avoids allocating a HashSet in RAM).
    pub fn pack_reduction_summary(&self) -> Result<(u64, u64)> {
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
