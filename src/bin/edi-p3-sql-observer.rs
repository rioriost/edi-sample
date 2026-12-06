use edi_local::HorizonDb;
use std::process::ExitCode;

fn main() -> ExitCode {
    HorizonDb::run_p3_sql_observer()
}
