use packetweir_proto::{
    AppIdentity, BlockedEvent, EngineSettings, FilterListSubscription, FirewallRule,
    HistoryBreakdownItem, HistoryPoint, HistoryQuery, HistoryRange, HistorySummary, SecurityAlert,
    SystemConfigBackup, TrafficPolicy, WhitelistEntry,
};
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct MinuteUsageDelta {
    pub bucket_ts: i64,
    pub app_id: u64,
    pub app_name: String,
    pub interface_idx: u32,
    pub interface_name: String,
    pub country_code: String,
    pub domain: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub connections: u64,
}

/// SQLite WAL-backed storage with 4-Tier Time-Series Rollup:
/// - Tier 0: 1-second live samples in RAM (0 disk I/O)
/// - Tier 1: `usage_minute` (retained 48 hours)
/// - Tier 2: `usage_hour` (retained 90 days)
/// - Tier 3: `usage_day` (retained permanently!)
pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(db_path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        Self::init_connection(conn)
    }

    pub fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> anyhow::Result<Self> {
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA mmap_size = 67108864;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS kv_config (
                key TEXT PRIMARY KEY,
                val TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS apps (
                app_id INTEGER PRIMARY KEY,
                exe_path TEXT NOT NULL,
                display_name TEXT NOT NULL,
                service_name TEXT,
                package_family_name TEXT,
                trusted_sha256 TEXT,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                total_up INTEGER NOT NULL DEFAULT 0,
                total_down INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS firewall_rules (
                id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_policies (
                id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS filter_lists (
                id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS whitelists (
                id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_alerts (
                id TEXT PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON security_alerts(timestamp DESC);

            CREATE TABLE IF NOT EXISTS blocked_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_blocked_ts ON blocked_events(timestamp DESC);

            CREATE TABLE IF NOT EXISTS usage_minute (
                bucket_ts INTEGER NOT NULL,
                app_id INTEGER NOT NULL,
                app_name TEXT NOT NULL,
                interface_idx INTEGER NOT NULL,
                interface_name TEXT NOT NULL,
                country_code TEXT NOT NULL,
                domain TEXT NOT NULL,
                bytes_up INTEGER NOT NULL,
                bytes_down INTEGER NOT NULL,
                connections INTEGER NOT NULL,
                PRIMARY KEY (bucket_ts, app_id, interface_idx, country_code, domain)
            );
            CREATE INDEX IF NOT EXISTS idx_umin_ts ON usage_minute(bucket_ts);

            CREATE TABLE IF NOT EXISTS usage_hour (
                bucket_ts INTEGER NOT NULL,
                app_id INTEGER NOT NULL,
                app_name TEXT NOT NULL,
                interface_idx INTEGER NOT NULL,
                interface_name TEXT NOT NULL,
                country_code TEXT NOT NULL,
                domain TEXT NOT NULL,
                bytes_up INTEGER NOT NULL,
                bytes_down INTEGER NOT NULL,
                connections INTEGER NOT NULL,
                PRIMARY KEY (bucket_ts, app_id, interface_idx, country_code, domain)
            );
            CREATE INDEX IF NOT EXISTS idx_uhour_ts ON usage_hour(bucket_ts);

            CREATE TABLE IF NOT EXISTS usage_day (
                bucket_ts INTEGER NOT NULL,
                app_id INTEGER NOT NULL,
                app_name TEXT NOT NULL,
                interface_idx INTEGER NOT NULL,
                interface_name TEXT NOT NULL,
                country_code TEXT NOT NULL,
                domain TEXT NOT NULL,
                bytes_up INTEGER NOT NULL,
                bytes_down INTEGER NOT NULL,
                connections INTEGER NOT NULL,
                PRIMARY KEY (bucket_ts, app_id, interface_idx, country_code, domain)
            );
            CREATE INDEX IF NOT EXISTS idx_uday_ts ON usage_day(bucket_ts);
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    // --- Settings ---
    pub fn load_settings(&self) -> EngineSettings {
        let conn = self.conn.lock();
        let res: Result<String, _> = conn.query_row(
            "SELECT val FROM kv_config WHERE key = 'engine_settings'",
            [],
            |r| r.get(0),
        );
        res.ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &EngineSettings) -> anyhow::Result<()> {
        let json = serde_json::to_string(settings)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO kv_config(key, val) VALUES ('engine_settings', ?1)
             ON CONFLICT(key) DO UPDATE SET val = excluded.val",
            params![json],
        )?;
        Ok(())
    }

    // --- Apps & Integrity ---
    pub fn load_known_apps(&self) -> Vec<(u64, Option<String>, u64, u64)> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare(
            "SELECT app_id, trusted_sha256, total_up, total_down FROM apps",
        ) else {
            return Vec::new();
        };
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
            ))
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    pub fn upsert_app(&self, app: &AppIdentity, delta_up: u64, delta_down: u64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO apps(app_id, exe_path, display_name, service_name, package_family_name, trusted_sha256, first_seen, last_seen, total_up, total_down)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(app_id) DO UPDATE SET
               display_name = excluded.display_name,
               last_seen = excluded.last_seen,
               total_up = apps.total_up + excluded.total_up,
               total_down = apps.total_down + excluded.total_down",
            params![
                app.app_id as i64,
                app.exe_path,
                app.display_name,
                app.service_name,
                app.package_family_name,
                app.sha256,
                app.first_seen,
                app.last_seen,
                delta_up as i64,
                delta_down as i64,
            ],
        )?;
        Ok(())
    }

    pub fn update_trusted_hash(&self, app_id: u64, sha256: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE apps SET trusted_sha256 = ?2 WHERE app_id = ?1",
            params![app_id as i64, sha256],
        )?;
        Ok(())
    }

    // --- Firewall Rules ---
    pub fn list_rules(&self) -> Vec<FirewallRule> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT json FROM firewall_rules") else {
            return Vec::new();
        };
        let mut list: Vec<FirewallRule> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.filter_map(|r| r.ok())
                    .filter_map(|j| serde_json::from_str(&j).ok())
                    .collect()
            })
            .unwrap_or_default();
        list.sort_by(|a, b| b.priority_order.cmp(&a.priority_order).then(a.name.cmp(&b.name)));
        list
    }

    pub fn upsert_rule(&self, rule: &FirewallRule) -> anyhow::Result<()> {
        let json = serde_json::to_string(rule)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO firewall_rules(id, json) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![rule.id.to_string(), json],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, id: Uuid) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM firewall_rules WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }

    // --- Traffic Policies ---
    pub fn list_policies(&self) -> Vec<TrafficPolicy> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT json FROM traffic_policies") else {
            return Vec::new();
        };
        stmt.query_map([], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.filter_map(|r| r.ok())
                    .filter_map(|j| serde_json::from_str(&j).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn upsert_policy(&self, policy: &TrafficPolicy) -> anyhow::Result<()> {
        let json = serde_json::to_string(policy)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO traffic_policies(id, json) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![policy.id.to_string(), json],
        )?;
        Ok(())
    }

    pub fn delete_policy(&self, id: Uuid) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM traffic_policies WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }

    // --- Filter Lists & Whitelists ---
    pub fn list_filter_lists(&self) -> Vec<FilterListSubscription> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT json FROM filter_lists") else {
            return Vec::new();
        };
        stmt.query_map([], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.filter_map(|r| r.ok())
                    .filter_map(|j| serde_json::from_str(&j).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn upsert_filter_list(&self, sub: &FilterListSubscription) -> anyhow::Result<()> {
        let json = serde_json::to_string(sub)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO filter_lists(id, json) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![sub.id.to_string(), json],
        )?;
        Ok(())
    }

    pub fn delete_filter_list(&self, id: Uuid) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM filter_lists WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }

    pub fn list_whitelists(&self) -> Vec<WhitelistEntry> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT json FROM whitelists") else {
            return Vec::new();
        };
        stmt.query_map([], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.filter_map(|r| r.ok())
                    .filter_map(|j| serde_json::from_str(&j).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn upsert_whitelist(&self, entry: &WhitelistEntry) -> anyhow::Result<()> {
        let json = serde_json::to_string(entry)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO whitelists(id, json) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![entry.id.to_string(), json],
        )?;
        Ok(())
    }

    pub fn delete_whitelist(&self, id: Uuid) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM whitelists WHERE id = ?1", params![id.to_string()])?;
        Ok(())
    }

    // --- Alerts & Blocked Log ---
    pub fn insert_alert(&self, alert: &SecurityAlert) -> anyhow::Result<()> {
        let json = serde_json::to_string(alert)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO security_alerts(id, timestamp, resolved, json) VALUES (?1, ?2, ?3, ?4)",
            params![alert.id.to_string(), alert.timestamp, i32::from(alert.resolved), json],
        )?;
        // Cap alert history at 5,000 rows
        conn.execute(
            "DELETE FROM security_alerts WHERE id NOT IN (SELECT id FROM security_alerts ORDER BY timestamp DESC LIMIT 5000)",
            [],
        )?;
        Ok(())
    }

    pub fn list_alerts(&self, limit: usize) -> Vec<SecurityAlert> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT json FROM security_alerts ORDER BY timestamp DESC LIMIT ?1") else {
            return Vec::new();
        };
        stmt.query_map(params![limit.min(2000) as i64], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.filter_map(|r| r.ok())
                    .filter_map(|j| {
                        let mut alert: SecurityAlert = serde_json::from_str(&j).ok()?;
                        // Mask pre-existing 64-bit app_id rows to JS-safe 53-bit integer
                        alert.app_id &= 0x001F_FFFF_FFFF_FFFF;
                        Some(alert)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn unread_alert_count(&self) -> usize {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT COUNT(*) FROM security_alerts WHERE resolved = 0",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize
    }

    pub fn mark_alert_resolved(&self, id: Uuid) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT json FROM security_alerts WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .ok();
        if let Some(json) = existing {
            if let Ok(mut alert) = serde_json::from_str::<SecurityAlert>(&json) {
                alert.resolved = true;
                let updated = serde_json::to_string(&alert)?;
                conn.execute(
                    "UPDATE security_alerts SET resolved = 1, json = ?2 WHERE id = ?1",
                    params![id.to_string(), updated],
                )?;
            }
        }
        Ok(())
    }

    pub fn mark_all_alerts_resolved(&self) -> anyhow::Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, json FROM security_alerts WHERE resolved = 0")?;
            let collected = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .filter_map(|r| r.ok())
                .collect();
            collected
        };
        for (id, json) in rows {
            if let Ok(mut alert) = serde_json::from_str::<SecurityAlert>(&json) {
                alert.resolved = true;
                if let Ok(updated) = serde_json::to_string(&alert) {
                    tx.execute(
                        "UPDATE security_alerts SET resolved = 1, json = ?2 WHERE id = ?1",
                        params![id, updated],
                    )?;
                }
            }
        }
        tx.execute("UPDATE security_alerts SET resolved = 1 WHERE resolved = 0", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn clear_alerts(&self) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM security_alerts", [])?;
        Ok(())
    }

    pub fn insert_blocked_event(&self, event: &BlockedEvent) -> anyhow::Result<u64> {
        let conn = self.conn.lock();
        let json = serde_json::to_string(event)?;
        conn.execute(
            "INSERT INTO blocked_events(timestamp, json) VALUES (?1, ?2)",
            params![event.timestamp, json],
        )?;
        let id = conn.last_insert_rowid() as u64;
        // Keep latest 10,000 blocked log entries for zero SSD bloat
        conn.execute(
            "DELETE FROM blocked_events WHERE id <= (SELECT COALESCE(MAX(id), 0) - 10000 FROM blocked_events)",
            [],
        )?;
        Ok(id)
    }

    pub fn list_blocked_events(&self, limit: usize) -> Vec<BlockedEvent> {
        let conn = self.conn.lock();
        let Ok(mut stmt) = conn.prepare("SELECT id, json FROM blocked_events ORDER BY id DESC LIMIT ?1") else {
            return Vec::new();
        };
        stmt.query_map(params![limit.min(2000) as i64], |r| {
            let id = r.get::<_, i64>(0)? as u64;
            let j = r.get::<_, String>(1)?;
            Ok((id, j))
        })
        .map(|rows| {
            rows.filter_map(|r| r.ok())
                .filter_map(|(id, j)| {
                    let mut ev: BlockedEvent = serde_json::from_str(&j).ok()?;
                    ev.id = id;
                    ev.app_id &= 0x001F_FFFF_FFFF_FFFF;
                    Some(ev)
                })
                .collect()
        })
        .unwrap_or_default()
    }

    // --- 4-Tier Time-Series Rollup (1m -> 1h -> 1d) ---
    pub fn flush_minute_deltas(&self, deltas: &[MinuteUsageDelta]) -> anyhow::Result<()> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO usage_minute(bucket_ts, app_id, app_name, interface_idx, interface_name, country_code, domain, bytes_up, bytes_down, connections)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(bucket_ts, app_id, interface_idx, country_code, domain) DO UPDATE SET
                   bytes_up = usage_minute.bytes_up + excluded.bytes_up,
                   bytes_down = usage_minute.bytes_down + excluded.bytes_down,
                   connections = usage_minute.connections + excluded.connections",
            )?;
            for d in deltas {
                let min_bucket = (d.bucket_ts / 60) * 60;
                stmt.execute(params![
                    min_bucket,
                    d.app_id as i64,
                    d.app_name,
                    d.interface_idx as i64,
                    d.interface_name,
                    d.country_code,
                    d.domain,
                    d.bytes_up as i64,
                    d.bytes_down as i64,
                    d.connections as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Rolls up minute buckets -> hourly -> daily, and prunes expired fine-grained tiers.
    pub fn run_rollup_and_prune(&self, now_unix: i64) -> anyhow::Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;

        // Rollup minute -> hour (including active hour via monotonic MAX)
        tx.execute(
            "INSERT INTO usage_hour(bucket_ts, app_id, app_name, interface_idx, interface_name, country_code, domain, bytes_up, bytes_down, connections)
             SELECT (bucket_ts / 3600) * 3600, app_id, MAX(app_name), interface_idx, MAX(interface_name), country_code, domain,
                    SUM(bytes_up), SUM(bytes_down), SUM(connections)
             FROM usage_minute
             GROUP BY (bucket_ts / 3600) * 3600, app_id, interface_idx, country_code, domain
             ON CONFLICT(bucket_ts, app_id, interface_idx, country_code, domain) DO UPDATE SET
               bytes_up = MAX(usage_hour.bytes_up, excluded.bytes_up),
               bytes_down = MAX(usage_hour.bytes_down, excluded.bytes_down),
               connections = MAX(usage_hour.connections, excluded.connections)",
            [],
        )?;

        // Rollup hour -> day (permanent forever tier, including active day!)
        tx.execute(
            "INSERT INTO usage_day(bucket_ts, app_id, app_name, interface_idx, interface_name, country_code, domain, bytes_up, bytes_down, connections)
             SELECT (bucket_ts / 86400) * 86400, app_id, MAX(app_name), interface_idx, MAX(interface_name), country_code, domain,
                    SUM(bytes_up), SUM(bytes_down), SUM(connections)
             FROM usage_hour
             GROUP BY (bucket_ts / 86400) * 86400, app_id, interface_idx, country_code, domain
             ON CONFLICT(bucket_ts, app_id, interface_idx, country_code, domain) DO UPDATE SET
               bytes_up = MAX(usage_day.bytes_up, excluded.bytes_up),
               bytes_down = MAX(usage_day.bytes_down, excluded.bytes_down),
               connections = MAX(usage_day.connections, excluded.connections)",
            [],
        )?;

        // Prune minute > 48h and hour > 90 days
        tx.execute(
            "DELETE FROM usage_minute WHERE bucket_ts < ?1",
            params![now_unix - 48 * 3600],
        )?;
        tx.execute(
            "DELETE FROM usage_hour WHERE bucket_ts < ?1",
            params![now_unix - 90 * 86400],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn query_history(&self, query: &HistoryQuery, now_unix: i64) -> HistorySummary {
        let (table, since) = match query.range {
            HistoryRange::LastHour => ("usage_minute", now_unix - 3600),
            HistoryRange::Last24Hours => ("usage_minute", now_unix - 86400),
            HistoryRange::Last7Days => ("usage_hour", now_unix - 7 * 86400),
            HistoryRange::Last30Days => ("usage_day", now_unix - 30 * 86400),
            HistoryRange::AllTime => ("usage_day", 0),
        };

        let conn = self.conn.lock();
        // If querying hour/day when data is still fresh in usage_minute, fall back to usage_minute if target tier is empty
        let effective_table = if table != "usage_minute" {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {}", table), [], |r| r.get(0))
                .unwrap_or(0);
            if count == 0 { "usage_minute" } else { table }
        } else {
            table
        };

        let mut where_parts = vec!["bucket_ts >= ?1".to_string()];
        if let Some(aid) = query.app_id {
            where_parts.push(format!("app_id = {}", aid as i64));
        }
        if let Some(ifx) = query.interface_idx {
            where_parts.push(format!("interface_idx = {}", ifx as i64));
        }
        let where_sql = where_parts.join(" AND ");

        let timeline: Vec<HistoryPoint> = conn
            .prepare(&format!(
                "SELECT bucket_ts, SUM(bytes_up), SUM(bytes_down) FROM {} WHERE {} GROUP BY bucket_ts ORDER BY bucket_ts ASC",
                effective_table, where_sql
            ))
            .ok()
            .and_then(|mut s| {
                s.query_map(params![since], |r| {
                    Ok(HistoryPoint {
                        bucket_ts: r.get(0)?,
                        bytes_up: r.get::<_, i64>(1)? as u64,
                        bytes_down: r.get::<_, i64>(2)? as u64,
                    })
                })
                .ok()
                .map(|rows| rows.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let total_up: u64 = timeline.iter().map(|p| p.bytes_up).sum();
        let total_down: u64 = timeline.iter().map(|p| p.bytes_down).sum();

        let by_app = query_breakdown(
            &conn,
            &format!(
                "SELECT CAST(app_id AS TEXT), MAX(app_name), NULL, SUM(bytes_up), SUM(bytes_down), SUM(connections)
                 FROM {} WHERE {} GROUP BY app_id ORDER BY (SUM(bytes_up) + SUM(bytes_down)) DESC LIMIT 50",
                effective_table, where_sql
            ),
            since,
        );
        let by_country = query_breakdown(
            &conn,
            &format!(
                "SELECT country_code, country_code, NULL, SUM(bytes_up), SUM(bytes_down), SUM(connections)
                 FROM {} WHERE {} AND country_code != '' GROUP BY country_code ORDER BY (SUM(bytes_up) + SUM(bytes_down)) DESC LIMIT 50",
                effective_table, where_sql
            ),
            since,
        );
        let by_domain = query_breakdown(
            &conn,
            &format!(
                "SELECT domain, domain, NULL, SUM(bytes_up), SUM(bytes_down), SUM(connections)
                 FROM {} WHERE {} AND domain != '' GROUP BY domain ORDER BY (SUM(bytes_up) + SUM(bytes_down)) DESC LIMIT 50",
                effective_table, where_sql
            ),
            since,
        );
        let by_interface = query_breakdown(
            &conn,
            &format!(
                "SELECT CAST(interface_idx AS TEXT), MAX(interface_name), NULL, SUM(bytes_up), SUM(bytes_down), SUM(connections)
                 FROM {} WHERE {} GROUP BY interface_idx ORDER BY (SUM(bytes_up) + SUM(bytes_down)) DESC LIMIT 20",
                effective_table, where_sql
            ),
            since,
        );

        HistorySummary {
            range: query.range,
            total_up,
            total_down,
            timeline,
            by_app,
            by_country,
            by_domain,
            by_interface,
        }
    }

    // --- CSV Export ---
    pub fn export_history_csv(&self, range: HistoryRange, now_unix: i64) -> (String, usize) {
        let (table, since) = match range {
            HistoryRange::LastHour => ("usage_minute", now_unix - 3600),
            HistoryRange::Last24Hours => ("usage_minute", now_unix - 86400),
            HistoryRange::Last7Days => ("usage_hour", now_unix - 7 * 86400),
            HistoryRange::Last30Days => ("usage_day", now_unix - 30 * 86400),
            HistoryRange::AllTime => ("usage_day", 0),
        };

        let conn = self.conn.lock();
        let effective_table = if table != "usage_minute" {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {}", table), [], |r| r.get(0))
                .unwrap_or(0);
            if count == 0 {
                "usage_minute"
            } else {
                table
            }
        } else {
            table
        };

        // Prepend UTF-8 BOM for seamless Excel / Thai Unicode compatibility
        let mut csv = String::from("\u{FEFF}timestamp_iso,app_name,interface_name,country_code,domain,bytes_down,bytes_up,connections\n");
        let mut row_count = 0usize;

        let sql = format!(
            "SELECT bucket_ts, app_name, interface_name, country_code, domain, bytes_down, bytes_up, connections
             FROM {} WHERE bucket_ts >= ?1 ORDER BY bucket_ts DESC LIMIT 100000",
            effective_table
        );

        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(rows) = stmt.query_map(params![since], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? as u64,
                    r.get::<_, i64>(6)? as u64,
                    r.get::<_, i64>(7)? as u64,
                ))
            }) {
                for row in rows.flatten() {
                    let ts_iso = chrono::DateTime::<chrono::Utc>::from_timestamp(row.0, 0)
                        .map(|dt| dt.to_rfc3339())
                        .unwrap_or_else(|| row.0.to_string());
                    csv.push_str(&format!(
                        "{},{},{},{},{},{},{},{}\n",
                        csv_escape(&ts_iso),
                        csv_escape(&row.1),
                        csv_escape(&row.2),
                        csv_escape(&row.3),
                        csv_escape(&row.4),
                        row.5,
                        row.6,
                        row.7
                    ));
                    row_count += 1;
                }
            }
        }

        (csv, row_count)
    }

    // --- Full Backup Export / Import ---
    pub fn export_backup(&self) -> SystemConfigBackup {
        SystemConfigBackup {
            schema_version: 1,
            exported_at: chrono::Utc::now().timestamp(),
            settings: self.load_settings(),
            rules: self.list_rules(),
            policies: self.list_policies(),
            filter_lists: self.list_filter_lists(),
            whitelists: self.list_whitelists(),
        }
    }

    pub fn import_backup(&self, backup: &SystemConfigBackup) -> anyhow::Result<()> {
        self.save_settings(&backup.settings)?;
        for r in &backup.rules {
            self.upsert_rule(r)?;
        }
        for p in &backup.policies {
            self.upsert_policy(p)?;
        }
        for fl in &backup.filter_lists {
            self.upsert_filter_list(fl)?;
        }
        for wl in &backup.whitelists {
            self.upsert_whitelist(wl)?;
        }
        Ok(())
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn query_breakdown(conn: &Connection, sql: &str, since: i64) -> Vec<HistoryBreakdownItem> {
    conn.prepare(sql)
        .ok()
        .and_then(|mut s| {
            s.query_map(params![since], |r| {
                Ok(HistoryBreakdownItem {
                    key: r.get(0)?,
                    label: r.get(1)?,
                    sublabel: r.get(2)?,
                    bytes_up: r.get::<_, i64>(3)? as u64,
                    bytes_down: r.get::<_, i64>(4)? as u64,
                    connections: r.get::<_, i64>(5)? as u64,
                })
            })
            .ok()
            .map(|rows| rows.filter_map(|x| x.ok()).collect())
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_tier_sqlite_rollup_and_backup_roundtrip_work() {
        let db = Storage::open_in_memory().unwrap();
        let base_ts = 1_700_000_000i64; // fixed historical point
        let deltas = vec![
            MinuteUsageDelta {
                bucket_ts: base_ts,
                app_id: 1,
                app_name: "chrome.exe".into(),
                interface_idx: 4,
                interface_name: "Ethernet".into(),
                country_code: "US".into(),
                domain: "github.com".into(),
                bytes_up: 1000,
                bytes_down: 50_000,
                connections: 3,
            },
            MinuteUsageDelta {
                bucket_ts: base_ts + 120,
                app_id: 1,
                app_name: "chrome.exe".into(),
                interface_idx: 4,
                interface_name: "Ethernet".into(),
                country_code: "US".into(),
                domain: "github.com".into(),
                bytes_up: 2000,
                bytes_down: 75_000,
                connections: 5,
            },
        ];
        db.flush_minute_deltas(&deltas).unwrap();
        // Rollup 2 days later so minute -> hour -> day all cascade
        db.run_rollup_and_prune(base_ts + 3 * 86400).unwrap();

        let hist = db.query_history(
            &HistoryQuery {
                range: HistoryRange::AllTime,
                app_id: None,
                interface_idx: None,
            },
            base_ts + 3 * 86400,
        );
        assert_eq!(hist.total_up, 3000);
        assert_eq!(hist.total_down, 125_000);
        assert_eq!(hist.by_app.len(), 1);
        assert_eq!(hist.by_country[0].key, "US");
        assert_eq!(hist.by_domain[0].key, "github.com");

        let (csv, rows) = db.export_history_csv(HistoryRange::AllTime, base_ts + 3 * 86400);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.contains("chrome.exe,Ethernet,US,github.com,125000,3000,8"));
        assert_eq!(rows, 1);

        let backup = db.export_backup();
        db.import_backup(&backup).unwrap();
    }
}
