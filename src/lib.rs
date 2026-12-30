// pathdns is Linux-only by construction: recvmmsg/sendmmsg, netlink (ipset/nftset),
// SO_REUSEPORT and other Linux APIs are used unconditionally. Fail with one clear
// message instead of a cascade of unresolved-symbol errors.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(clippy::expect_used, clippy::unwrap_used)]

#[cfg(not(target_os = "linux"))]
compile_error!("pathdns only builds on Linux (requires recvmmsg, netlink, SO_REUSEPORT, ...).");

mod cache;
mod config;
mod dns;
mod domain;
mod hasher;
mod ipset;
mod listener;
mod persist;
mod querylog;
mod resolver;
mod response_filter;
mod route_index;
mod ruleset;
mod server;
mod singleflight;
#[allow(unsafe_code)]
mod sys;
mod udp_recv;
mod udp_send;
mod upstream;

use anyhow::Result;
use config::Config;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

pub fn main() {
    if let Err(err) = run() {
        eprintln!("startup status=failed error={err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let (cfg, config_path) = Config::parse_args()?;
    let worker_threads = cfg.worker_threads.max(1);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        // Check socket readiness between bursts of runnable DNS tasks.
        .event_interval(31)
        // Name each worker thread (pthread_setname_np → prctl(PR_SET_NAME)) so the
        // SO_REUSEPORT shards are individually visible in `top -H`, `/proc/<pid>/task`
        // and perf. Kept under the 15-char comm limit.
        .thread_name_fn(|| {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("pathdns-w{id}")
        })
        // The resolve pipeline is a deep single future (slow path → resolve_query
        // → exchange_with_dedupe → resolve_with_filters → upstream exchange).
        // Unoptimized debug builds keep every level's locals live in one poll
        // frame, which overflows tokio's default 2 MiB worker stack. The chain's
        // major awaits are now `Box::pin`-boxed (see resolver.rs) so ancestor
        // frames hold only pointers — the UDP integration path fits under 2 MiB
        // with that alone. We still reserve 4 MiB (virtual until touched) as
        // margin for deeper TLS, DoT and QUIC upstream calls.
        .thread_stack_size(4 * 1024 * 1024)
        .enable_io()
        .enable_time()
        .build()?;

    rt.block_on(async_main(cfg, config_path))
}

async fn async_main(cfg: Config, config_path: std::path::PathBuf) -> Result<()> {
    // Build querylog handle before AppState so it can be threaded in.
    let (ql_handle, ql_worker, ql_shutdown) = crate::querylog::build(&cfg.api, cfg.worker_threads);

    let app_state = server::AppState::new(cfg, Some(config_path), ql_handle).await?;
    let state = Arc::new(app_state);
    let (querylog_bind, querylog_token) = {
        let hot = state.hot.load();
        (hot.cfg.api.bind.clone(), hot.cfg.api.token.clone())
    };
    let mut listeners = JoinSet::new();
    let mut workers = JoinSet::new();

    if !querylog_bind.is_empty() {
        let ring = ql_worker
            .as_ref()
            .map(|ws| ws.ring.clone())
            .unwrap_or_else(|| Arc::new(querylog::ring::EventRing::new(0)));
        spawn_api_listeners(
            &querylog_bind,
            &querylog_token,
            ring,
            &state,
            &mut listeners,
        )?;
    }
    server::spawn_reload_watchers(&state, &mut listeners);
    if let Some(ws) = ql_worker {
        workers.spawn(querylog::worker::run(ws.rxs, ws.ring, ws.shutdown));
    }
    if !querylog_bind.is_empty() {
        workers.spawn(querylog::worker::run_stats_sampler(
            state.querylog.counters.clone(),
            ql_shutdown.subscribe(),
        ));
    }

    let interval = state.hot.load().cfg.cache_persist_interval;
    let periodic = (interval > 0 && state.hot.load().cfg.cache_persist_path.is_some()).then(|| {
        tokio::spawn(periodic_save(
            state.clone(),
            Duration::from_secs(interval),
            ql_shutdown.subscribe(),
        ))
    });

    // Capture the listener result without `?` so the cache save below always runs,
    // even when the listener exits with an error.
    let serve_result: Result<()> = tokio::select! {
        result = server::serve(state.clone()) => result,
        _ = shutdown_signal() => {
            Ok(())
        }
    };

    listeners.shutdown().await;
    let _ = ql_shutdown.send(true);
    let drain = async {
        while let Some(result) = workers.join_next().await {
            if let Err(err) = result {
                eprintln!("querylog worker failed: {err}");
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .is_err()
    {
        workers.shutdown().await;
    }
    // Never detach a blocking file write. Join it before the final snapshot.
    if let Some(task) = periodic {
        if let Err(err) = task.await {
            eprintln!("cache persist=task_failed error={err}");
        }
    }
    save_cache(&state).await;
    serve_result
}

async fn periodic_save(
    state: Arc<server::AppState>,
    period: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            _ = ticker.tick() => save_cache(&state).await,
        }
    }
}

/// Start one HTTP API task per address and interface.
fn spawn_api_listeners(
    querylog_bind: &[(std::net::SocketAddr, Option<String>)],
    querylog_token: &Option<String>,
    api_ring: Arc<crate::querylog::ring::EventRing>,
    state: &Arc<server::AppState>,
    listeners: &mut JoinSet<()>,
) -> Result<()> {
    for (addr, iface) in querylog_bind {
        let api_listener = crate::listener::bind_tcp_listener(*addr, iface.as_deref())
            .map_err(|e| anyhow::anyhow!("api: failed to bind {addr}: {e}"))?;
        let (addr, iface, token, ring, state) = (
            *addr,
            iface.clone(),
            querylog_token.clone(),
            api_ring.clone(),
            state.clone(),
        );
        listeners.spawn(async move {
            let mut listener = api_listener;
            loop {
                crate::querylog::api::serve(listener, token.clone(), ring.clone(), state.clone())
                    .await;
                // Transient accept errors are already handled by ListenerErrors.
                let mut delay = Duration::from_secs(1);
                loop {
                    tokio::time::sleep(delay).await;
                    match listener::bind_tcp_listener(addr, iface.as_deref()) {
                        Ok(next) => {
                            listener = next;
                            break;
                        }
                        Err(err) => eprintln!("api rebind={addr} error={err:#}"),
                    }
                    delay = (delay * 2).min(Duration::from_secs(60));
                }
            }
        });
    }
    Ok(())
}

async fn save_cache(state: &server::AppState) {
    let hot = state.hot.load_full();
    if !hot.cache.needs_save() {
        return;
    }
    if let Err(err) = tokio::task::spawn_blocking(move || {
        if let (Some(fp), Some(path)) = (hot.cache_fingerprint, &hot.cfg.cache_persist_path) {
            if let Err(e) = hot.cache.save_to_file(path, fp) {
                eprintln!("cache persist=save_failed error={e:#}");
            }
        }
    })
    .await
    {
        eprintln!("cache persist=task_failed error={err}");
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}
