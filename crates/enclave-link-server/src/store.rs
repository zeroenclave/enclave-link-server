//! `devices.db` and `server.key`. Keys and credentials only:
//! no timestamps, no addresses, no names.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::state::Device;

/// A row of `vaults`.
pub struct VaultRow {
    pub id: u32,
    pub name: Option<String>,
    pub reservation_bytes: u64,
    /// Entry block and access key.
    pub head: Head,
}

/// What lets a device with the master password in, and linked devices prove themselves.
#[derive(Default, Clone)]
pub struct Head {
    pub entry: Option<Vec<u8>>,
    pub access: Option<[u8; 32]>,
}

pub struct Store {
    db: Mutex<Connection>,
}

fn db_err(e: rusqlite::Error) -> io::Error {
    io::Error::other(e.to_string())
}

impl Store {
    pub fn open(path: &Path) -> io::Result<Store> {
        let fresh = !path.exists();
        let db = Connection::open(path).map_err(db_err)?;
        if fresh {
            fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        }
        db.execute_batch(
            "PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY CHECK (id = 1), pw TEXT, totp BLOB);
             CREATE TABLE IF NOT EXISTS vaults (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT,
                 reservation INTEGER NOT NULL DEFAULT 0, entry BLOB, access BLOB);
             CREATE TABLE IF NOT EXISTS links (pk BLOB PRIMARY KEY, vault INTEGER NOT NULL, key BLOB NOT NULL);
             DROP TABLE IF EXISTS devices;
             CREATE TABLE IF NOT EXISTS purges (pk BLOB PRIMARY KEY, purge BLOB NOT NULL);",
        )
        .map_err(db_err)?;
        Ok(Store { db: Mutex::new(db) })
    }

    /// Paired devices with the vault each belongs to, in the order they were paired.
    pub fn devices(&self) -> io::Result<Vec<([u8; 32], u32)>> {
        let db = self.db.lock().unwrap();
        let mut st = db
            .prepare("SELECT pk, vault FROM links ORDER BY rowid")
            .map_err(db_err)?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?)))
            .map_err(db_err)?;
        let mut out = Vec::new();
        for r in rows {
            let (pk, vault) = r.map_err(db_err)?;
            if let Ok(pk) = <[u8; 32]>::try_from(pk.as_slice()) {
                out.push((pk, vault));
            }
        }
        Ok(out)
    }

    /// The same with the key each shares with this server.
    pub fn links(&self) -> io::Result<Vec<([u8; 32], Device)>> {
        let db = self.db.lock().unwrap();
        let mut st = db
            .prepare("SELECT pk, vault, key FROM links")
            .map_err(db_err)?;
        let rows = st.query_map([], |r| {
            let (vault, key) = (r.get(1)?, r.get(2)?);
            Ok((r.get(0)?, Device { vault, key }))
        });
        rows.and_then(|r| r.collect()).map_err(db_err)
    }

    fn run(&self, sql: &str, p: impl rusqlite::Params) -> io::Result<usize> {
        self.db.lock().unwrap().execute(sql, p).map_err(db_err)
    }

    pub fn add_device(&self, pk: &[u8; 32], key: &[u8; 32], vault: u32) -> io::Result<()> {
        let sql = "INSERT OR IGNORE INTO links (pk, vault, key) VALUES (?1, ?2, ?3)";
        self.run(sql, params![pk.as_slice(), vault, key.as_slice()])
            .map(|_| ())
    }

    /// Empties the vault's head and leaves the purge order for every device it has now.
    pub fn purge(&self, vault: u32, order: &[u8]) -> io::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(db_err)?;
        tx.execute(
            "UPDATE vaults SET entry = NULL, access = NULL WHERE id = ?1",
            params![vault],
        )
        .map_err(db_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO purges (pk, purge) SELECT pk, ?2 FROM links WHERE vault = ?1",
            params![vault, order],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// Vaults with devices that have not heard of a purge yet.
    pub fn purging_vaults(&self) -> io::Result<Vec<u32>> {
        let sql = "SELECT DISTINCT d.vault FROM links d JOIN purges p ON p.pk = d.pk";
        let db = self.db.lock().unwrap();
        let mut q = db.prepare(sql).map_err(db_err)?;
        let rows = q.query_map([], |r| r.get(0)).map_err(db_err)?;
        rows.collect::<Result<_, _>>().map_err(db_err)
    }

    /// The purge order waiting for a device.
    pub fn purge_for(&self, pk: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        let sql = "SELECT purge FROM purges WHERE pk = ?1";
        let db = self.db.lock().unwrap();
        db.query_row(sql, params![pk.as_slice()], |r| r.get(0))
            .optional()
            .map_err(db_err)
    }

    pub fn remove_device(&self, pk: &[u8; 32]) -> io::Result<bool> {
        self.run("DELETE FROM purges WHERE pk = ?1", params![pk.as_slice()])?;
        let sql = "DELETE FROM links WHERE pk = ?1";
        self.run(sql, params![pk.as_slice()]).map(|n| n > 0)
    }

    pub fn vaults(&self) -> io::Result<Vec<VaultRow>> {
        let db = self.db.lock().unwrap();
        let mut st = db
            .prepare("SELECT id, name, reservation, entry, access FROM vaults ORDER BY id")
            .map_err(db_err)?;
        let rows = st.query_map([], |r| {
            Ok(VaultRow {
                id: r.get(0)?,
                name: r.get(1)?,
                reservation_bytes: r.get::<_, i64>(2)? as u64,
                head: Head {
                    entry: r.get(3)?,
                    access: r.get(4)?,
                },
            })
        });
        rows.and_then(|r| r.collect()).map_err(db_err)
    }

    /// The id the next vault gets. Ids are never used twice.
    pub fn next_vault_id(&self) -> io::Result<u32> {
        let sql = "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'vaults'), 0) + 1";
        let db = self.db.lock().unwrap();
        db.query_row(sql, [], |r| r.get(0)).map_err(db_err)
    }

    pub fn add_vault(&self, id: u32, name: Option<&str>) -> io::Result<()> {
        let sql = "INSERT INTO vaults (id, name) VALUES (?1, ?2)";
        self.run(sql, params![id, name]).map(|_| ())
    }

    /// Removes the vault and its devices together.
    pub fn remove_vault(&self, id: u32) -> io::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(db_err)?;
        for sql in [
            "DELETE FROM purges WHERE pk IN (SELECT pk FROM links WHERE vault = ?1)",
            "DELETE FROM links WHERE vault = ?1",
            "DELETE FROM vaults WHERE id = ?1",
        ] {
            tx.execute(sql, params![id]).map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    pub fn set_vault_name(&self, id: u32, name: Option<&str>) -> io::Result<()> {
        let sql = "UPDATE vaults SET name = ?2 WHERE id = ?1";
        self.run(sql, params![id, name]).map(|_| ())
    }

    pub fn set_reservation(&self, id: u32, bytes: u64) -> io::Result<()> {
        let sql = "UPDATE vaults SET reservation = ?2 WHERE id = ?1";
        self.run(sql, params![id, bytes as i64]).map(|_| ())
    }

    pub fn set_head(&self, id: u32, head: &Head) -> io::Result<()> {
        let sql = "UPDATE vaults SET entry = ?2, access = ?3 WHERE id = ?1";
        self.run(sql, params![id, head.entry, head.access])
            .map(|_| ())
    }

    /// Admin password hash (PHC string) and TOTP secret.
    pub fn admin(&self) -> io::Result<Option<(String, Option<Vec<u8>>)>> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT pw, totp FROM admin WHERE id = 1", [], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .optional()
            .map_err(db_err)
    }

    pub fn set_totp(&self, secret: Option<&[u8]>) -> io::Result<()> {
        self.db
            .lock()
            .unwrap()
            .execute("UPDATE admin SET totp = ?1 WHERE id = 1", params![secret])
            .map_err(db_err)?;
        Ok(())
    }

    pub fn set_admin_password(&self, phc: &str) -> io::Result<()> {
        self.db
            .lock()
            .unwrap()
            .execute("INSERT INTO admin (id, pw, totp) VALUES (1, ?1, NULL) ON CONFLICT(id) DO UPDATE SET pw = ?1", params![phc])
            .map_err(db_err)?;
        Ok(())
    }
}

/// Loads `server.key` or creates it (32 random bytes, mode 0600).
pub fn load_or_create_server_key(path: &Path) -> io::Result<[u8; 32]> {
    match fs::read(path) {
        Ok(b) => <[u8; 32]>::try_from(b.as_slice())
            .map_err(|_| io::Error::other("server.key must be 32 bytes")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut sk = [0u8; 32];
            getrandom::fill(&mut sk).map_err(|e| io::Error::other(e.to_string()))?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            f.write_all(&sk)?;
            f.sync_all()?;
            Ok(sk)
        }
        Err(e) => Err(e),
    }
}
