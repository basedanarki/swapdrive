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
    pub synced_at: String,
}

pub struct StateDb {
    conn: Connection,
    has_pack_cols: bool,
    has_mirror_table: bool,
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
             PRAGMA synchronous = NORMAL;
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
                 synced_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_mirror_sha256 ON mirror_index(sha256);",
        )?;
        // Idempotent migration for existing sqlite files predating pack_offset or NOT NULL member.
        for sql in [
            "ALTER TABLE remote_index ADD COLUMN pack_offset INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_length INTEGER",
            "ALTER TABLE remote_index ADD COLUMN pack_codec TEXT",
            "UPDATE remote_index SET member = '' WHERE member IS NULL",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_remote_key_member ON remote_index(object_key, member)",
        ] {
            let _ = conn.execute(sql, []);
        }
        let has_pack_cols = table_has_column(&conn, "remote_index", "pack_offset");
        let has_mirror_table = table_has_column(&conn, "mirror_index", "rel_path");
        Ok(Self {
            conn,
            has_pack_cols,
            has_mirror_table,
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
        let has_pack_cols = table_has_column(&conn, "remote_index", "pack_offset");
        let has_mirror_table = table_has_column(&conn, "mirror_index", "rel_path");
        Ok(Some(Self {
            conn,
            has_pack_cols,
            has_mirror_table,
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
                "INSERT INTO remote_index(object_key, rel_path, sha256, blake3, bytes, stored_bytes, encoding, member, pack_sha256, pack_offset, pack_length, pack_codec, verified_at, verify_mode)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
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
                    rec.verified_at,
                    rec.verify_mode,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn find_remote_key_by_path_or_key(&self, norm: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT object_key FROM remote_index WHERE rel_path = ?1 OR object_key = ?1 ORDER BY id DESC LIMIT 1",
                params![norm],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn remote_select_cols(&self) -> &'static str {
        if self.has_pack_cols {
            "object_key, rel_path, sha256, blake3, bytes, stored_bytes, encoding, member, pack_sha256, pack_offset, pack_length, pack_codec, verified_at, verify_mode"
        } else {
            "object_key, rel_path, sha256, blake3, bytes, stored_bytes, encoding, member, pack_sha256, NULL AS pack_offset, NULL AS pack_length, NULL AS pack_codec, verified_at, verify_mode"
        }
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

    pub fn remote_summary(&self) -> Result<(u64, u64)> {
        let (cnt, bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(DISTINCT object_key), COALESCE(SUM(stored), 0)
             FROM (SELECT object_key, MAX(stored_bytes) AS stored FROM remote_index GROUP BY object_key)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((cnt.max(0) as u64, bytes.max(0) as u64))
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
            verified_at: r.get(12)?,
            verify_mode: r.get(13)?,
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

    pub fn upsert_mirrors(&mut self, records: &[MirrorRecord]) -> Result<()> {
        if records.is_empty() || !self.has_mirror_table {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO mirror_index(rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, pack_offset, pack_length, pack_codec, synced_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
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
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, pack_offset, pack_length, pack_codec, synced_at
             FROM mirror_index ORDER BY rel_path",
        )?;
        let rows = stmt.query_map([], Self::row_to_mirror)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn find_mirror(&self, rel_path: &str) -> Result<Option<MirrorRecord>> {
        if !self.has_mirror_table {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT rel_path, sha256, bytes, mtime_ns, mode, object_key, encoding, member, pack_offset, pack_length, pack_codec, synced_at
                 FROM mirror_index WHERE rel_path = ?1",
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
            synced_at: r.get(11)?,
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
}
