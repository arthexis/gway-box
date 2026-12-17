//! Disposable Box fixture acceptance using original Codex crates, never a session.
use codex_app_server_protocol::ThreadItemPayload;
use codex_protocol::items::TurnItem;
use codex_utils_absolute_path::test_support::PathExt;
use serde_json::Value;
use sqlx::Row;
use std::path::PathBuf;
use tempfile::TempDir;

#[tokio::test]
async fn box_native_reconstructed_subset() {
    let root = PathBuf::from(std::env::var_os("BOX_NATIVE_FIXTURE").expect("fixture path"));
    let source = root.join("subset.sqlite");
    let core: Value = serde_json::from_slice(&std::fs::read(root.join("core.json")).unwrap()).unwrap();
    let home = TempDir::new().unwrap();
    let config = codex_state::SqliteConfig::new_for_testing(home.path().abs());
    let pool = codex_state::open_thread_history_db(&config).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let versions = sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations WHERE success=1 ORDER BY version")
        .fetch_all(&mut *conn).await.unwrap();
    assert_eq!(versions, (1..=10).collect::<Vec<i64>>());
    // Source is an explicit disposable fixture. No copy of the migration ledger.
    sqlx::query("ATTACH DATABASE ? AS reconstructed").bind(source.to_str().unwrap())
        .execute(&mut *conn).await.unwrap();
    sqlx::query("INSERT INTO thread_history_projection_state SELECT * FROM reconstructed.thread_history_projection_state")
        .execute(&mut *conn).await.unwrap();
    sqlx::query("INSERT INTO thread_turns SELECT * FROM reconstructed.thread_turns")
        .execute(&mut *conn).await.unwrap();
    sqlx::query("INSERT INTO thread_items SELECT * FROM reconstructed.thread_items")
        .execute(&mut *conn).await.unwrap();
    sqlx::query("DETACH DATABASE reconstructed").execute(&mut *conn).await.unwrap();
    drop(conn);
    pool.close().await;
    let pool = codex_state::open_thread_history_db(&config).await.unwrap();
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM thread_turns")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(count, 3);
    let rows = sqlx::query("SELECT item_id,item_json FROM thread_items")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(rows.len(), 7);
    let mut compared = 0;
    for row in rows {
        let id: String = row.get("item_id");
        let raw: String = row.get("item_json");
        let payload: ThreadItemPayload = serde_json::from_str(&raw).unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(serde_json::to_value(payload).unwrap(), value, "native serde: {id}");
        let item = core.get(&id).expect("each reconstructed item has a source");
        let native: TurnItem = serde_json::from_value(item.clone()).unwrap();
        let projected = ThreadItemPayload::from(native);
        assert_eq!(serde_json::to_value(projected).unwrap(), value, "native projection: {id}");
        compared += 1;
    }
    assert_eq!(compared, 7);
    let ok = sqlx::query_scalar::<_, String>("PRAGMA integrity_check").fetch_one(&pool).await.unwrap();
    assert_eq!(ok,"ok");
    let versions = sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations WHERE success=1 ORDER BY version")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(versions,(1..=10).collect::<Vec<i64>>());
    pool.close().await;
    println!("Native SQLx migrations and reconstructed payload acceptance passed");
}
