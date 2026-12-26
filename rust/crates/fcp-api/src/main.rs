//! Protection Family API server binary (Rust/Axum replacement for `cmd/server`).

use std::net::SocketAddr;

use fcp_api::{config::Config, db, router, AppState};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = run().await {
        eprintln!("fcp-api gagal dimulai: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::from_env().map_err(|e| format!("konfigurasi tidak valid: {e}"))?;
    let pool = db::connect(&cfg).await.map_err(|e| format!("koneksi database gagal: {e}"))?;
    if cfg.run_migrations {
        db::migrate(&pool, &cfg.search_path).await.map_err(|e| format!("migrasi gagal: {e}"))?;
    }
    let addr: SocketAddr = cfg.http_addr.parse()?;
    let state = AppState::new(pool, cfg);
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "fcp-api mendengarkan");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
