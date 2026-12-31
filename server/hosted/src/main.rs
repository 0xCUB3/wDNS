//! Starts the hosted resolver. The portal and DoH listen on `WDNS_HTTP_ADDR`.
//! Plain DNS on UDP and TCP listens on `WDNS_DNS_ADDR`, and DNS over TLS on
//! `WDNS_DOT_ADDR`, when those are set. SIGHUP reloads the index and the DoT
//! certificate without a restart.

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Release;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use wdns_core::multi::MultiIndex;
use wdns_hosted::cache::DnsCache;
use wdns_hosted::cluster::{self, Cluster};
use wdns_hosted::config::Config;
use wdns_hosted::custom_lists::CustomListManager;
use wdns_hosted::dns_server::{load_tls_config, serve_dot_until, serve_tcp_until, serve_udp_until};
use wdns_hosted::engine::Engine;
use wdns_hosted::http::{router, AppState};
use wdns_hosted::store::Store;
use wdns_hosted::upstream::UpstreamClient;

const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")))
        .init();

    let config = Config::from_env()?;
    std::fs::create_dir_all(&config.data_dir)?;
    let cluster = match config.load_cluster() {
        Ok(cluster) => cluster,
        // The primary serves on alone rather than stop over a missing secret.
        Err(e) if config.primary.is_none() => {
            warn!("no cluster: {e}");
            Cluster::default()
        }
        Err(e) => return Err(e.into()),
    };
    let is_replica = cluster.is_replica();
    // A replica's profiles come from the primary and live in memory.
    let store = Arc::new(if is_replica {
        Store::open_in_memory()?
    } else {
        Store::open(config.data_dir.join("profiles.db"))?
    });
    let index = if config.index_path.exists() {
        MultiIndex::open(&config.index_path)?
    } else {
        warn!("no index at {}; filtering with an empty one", config.index_path.display());
        MultiIndex::empty()
    };
    let custom_lists = Arc::new(CustomListManager::new(config.data_dir.join("custom-lists")));
    let missing_custom = custom_lists.load_from_disk(&store.all_custom_lists());
    let engine = Arc::new(
        Engine::new(
            store.clone(),
            index,
            Arc::new(DnsCache::new(config.cache_max_entries)),
            Arc::new(UpstreamClient::new(config.upstream_test_addr)),
            config.load_exceptions()?,
            config.dns_host.clone(),
        )
        .with_custom_lists(custom_lists.clone()),
    );
    // So do its custom lists, compiled.
    if !is_replica {
        let (store, custom_lists) = (store.clone(), custom_lists.clone());
        tokio::spawn(async move {
            if !missing_custom.is_empty() {
                custom_lists.refresh_and_gc(&store.all_custom_lists()).await;
            }
            let mut ticker = tokio::time::interval(Duration::from_secs(6 * 3600));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                custom_lists.refresh_and_gc(&store.all_custom_lists()).await;
            }
        });
    }
    let mut state = AppState::new(config.clone(), config.load_catalog()?, store.clone(), engine.clone());
    state.cluster = cluster;
    let state = Arc::new(state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let wait_shutdown = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|done| *done).await;
    };

    let web = TcpListener::bind(config.http_addr).await?;
    info!("portal and DoH on {}", config.http_addr);
    let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let mut http_task = tokio::spawn(
        axum::serve(web, app)
            .with_graceful_shutdown(wait_shutdown(shutdown_rx.clone()))
            .into_future(),
    );

    let mut listeners = Vec::new();
    if let Some(addr) = config.cluster_addr {
        let listener = TcpListener::bind(addr).await?;
        info!("cluster on {addr}");
        let app = cluster::router(state.clone());
        tokio::spawn(axum::serve(listener, app).into_future());
    }
    if is_replica {
        tokio::spawn(cluster::follow_primary(state.clone()));
    }
    {
        let state = state.clone();
        let mut stop = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = cluster::maintain_links(&state).await {
                    warn!("could not refresh linked addresses: {e}");
                }
                // The first sync supplies the primary's TTL. Until then the
                // default five-minute interval might outlast a short lease.
                let interval = if state.cluster.is_replica() && state.cluster.sync_age().is_none() {
                    Duration::from_secs(1)
                } else if !state.cluster.is_replica() {
                    state.store.maintenance_interval().min(Duration::from_secs(60))
                } else {
                    state.store.maintenance_interval()
                };
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });
    }
    if let Some(addr) = config.dns_addr {
        let udp = UdpSocket::bind(addr).await?;
        let tcp = TcpListener::bind(addr).await?;
        info!("DNS on {addr}");
        listeners.push(tokio::spawn(serve_udp_until(
            udp,
            store.clone(),
            engine.clone(),
            state.dns_limiter.clone(),
            wait_shutdown(shutdown_rx.clone()),
        )));
        listeners.push(tokio::spawn(serve_tcp_until(
            tcp,
            store.clone(),
            engine.clone(),
            state.dns_limiter.clone(),
            wait_shutdown(shutdown_rx.clone()),
        )));
    }

    let dot_tls = load_dot(&config);
    if let (Some(addr), Some(tls)) = (config.dot_addr, &dot_tls) {
        let listener = TcpListener::bind(addr).await?;
        info!("DNS over TLS on {addr}");
        listeners.push(tokio::spawn(serve_dot_until(
            listener,
            tls.clone(),
            config.dns_host.clone(),
            engine.clone(),
            state.dns_limiter.clone(),
            wait_shutdown(shutdown_rx.clone()),
        )));
    }

    #[cfg(unix)]
    spawn_reload(config.clone(), store.clone(), engine.clone(), dot_tls.clone())?;

    let http_result = tokio::select! {
        served = &mut http_task => Some(served?),
        () = shutdown_signal() => {
            info!("shutting down");
            state.draining.store(true, Release);
            let _ = shutdown_tx.send(true);
            None
        }
    };
    if let Some(res) = http_result {
        state.draining.store(true, Release);
        let _ = shutdown_tx.send(true);
        res?;
    } else {
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
            let _ = http_task.await;
            for task in listeners {
                let _ = task.await;
            }
        })
        .await;
    }
    if let Err(e) = cluster::maintain_links(&state).await {
        warn!("could not flush linked addresses: {e}");
    }
    cluster::say_goodbye(&state).await;
    Ok(())
}

/// The DoT certificate, when DoT is configured and its files load. Otherwise DoT stays off.
fn load_dot(config: &Config) -> Option<Arc<ArcSwap<ServerConfig>>> {
    config.dot_addr?;
    let (Some(cert), Some(key)) = (&config.dot_cert, &config.dot_key) else {
        warn!("WDNS_DOT_ADDR is set but WDNS_DOT_CERT and WDNS_DOT_KEY are not; DoT is off");
        return None;
    };
    match load_tls_config(cert, key) {
        Ok(tls) => Some(Arc::new(ArcSwap::from_pointee(tls))),
        Err(e) => {
            warn!("DoT is off: {e}");
            None
        }
    }
}

/// On SIGUSR1, reloads only the shared multi-list index (avoids re-reading SQLite
/// and resetting replica sync epochs on nightly list updates).
/// On SIGHUP, reloads the index, the profile database (not on a replica), and,
/// when DoT is on, the certificate. A failed reload is logged and the previous
/// state stays in place.
#[cfg(unix)]
fn spawn_reload(
    config: Config,
    store: Arc<Store>,
    engine: Arc<Engine>,
    tls: Option<Arc<ArcSwap<ServerConfig>>>,
) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut hangup = signal(SignalKind::hangup())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(()) = usr1.recv() => {
                    match MultiIndex::open(&config.index_path) {
                        Ok(index) => engine.swap_index(index),
                        Err(e) => warn!("SIGUSR1: index not reloaded: {e}"),
                    }
                }
                Some(()) = hangup.recv() => {
                    match MultiIndex::open(&config.index_path) {
                        Ok(index) => engine.swap_index(index),
                        Err(e) => warn!("SIGHUP: index not reloaded: {e}"),
                    }
                    if config.primary.is_some() {
                        // The primary's copy is newer than anything here.
                    } else if let Err(e) = store.reload_from_db() {
                        warn!("SIGHUP: profile store not reloaded: {e}");
                    } else {
                        let lists = store.all_custom_lists();
                        let custom_lists = engine.custom_lists().clone();
                        if lists.iter().any(|cl| custom_lists.get_index(&cl.id).is_none()) {
                            tokio::spawn(async move { custom_lists.refresh_and_gc(&lists).await });
                        }
                    }
                    if let (Some(tls), Some(cert), Some(key)) = (&tls, &config.dot_cert, &config.dot_key) {
                        match load_tls_config(cert, key) {
                            Ok(next) => tls.store(Arc::new(next)),
                            Err(e) => warn!("SIGHUP: TLS config not reloaded: {e}"),
                        }
                    }
                }
                else => break,
            }
        }
    });
    Ok(())
}

async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let terminate = async {
            match signal(SignalKind::terminate()) {
                Ok(mut stream) => {
                    stream.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = interrupt => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = interrupt.await;
    }
}
