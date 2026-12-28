use std::path::PathBuf;

use anyhow::Context as _;
use flagme_webauthn::Verifier;
use serde::Deserialize;
use service_core::contracts::health::OVERALL;
use service_core::contracts::webauthn::v1::webauthn_service_server::WebauthnServiceServer;
use service_core::health::{Serving, health_reporter};
use service_core::{listen, settings, shutdown};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tracing_subscriber::EnvFilter;
use url::Url;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    socket: PathBuf,
    rp_id: String,
    origin: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let settings: Settings = settings::read(&settings::path_from_args()?)?;
    let origin = Url::parse(&settings.origin).context("origin")?;
    let verifier = Verifier::new(&settings.rp_id, &origin).context("rp_id und origin")?;

    let (reporter, health) = health_reporter();
    reporter.set_service_status(OVERALL, Serving::Serving).await;
    let stop = shutdown::signal_received()?;
    let listener = listen::service_listener(&settings.socket).await?;
    tracing::info!("webauthn bereit");
    let server = Server::builder()
        .add_service(health)
        .add_service(WebauthnServiceServer::new(verifier))
        .serve_with_incoming(UnixListenerStream::new(listener));
    tokio::select! {
        result = server => result.context("gRPC-Server")?,
        () = stop => tracing::info!("webauthn beendet"),
    }
    Ok(())
}
