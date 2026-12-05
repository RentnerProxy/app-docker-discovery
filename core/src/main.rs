use std::process::ExitCode;

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match rentnerproxy_app_docker_discovery::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Docker Discovery stopped before it could finish serving.");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("Docker Discovery requires Unix domain sockets.");
    ExitCode::FAILURE
}
