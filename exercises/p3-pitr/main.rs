use edi_local::HorizonDb;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match tokio::task::spawn_blocking(HorizonDb::run_p3_pitr_fixture).await {
        Ok(status) => status,
        Err(_) => ExitCode::FAILURE,
    }
}
