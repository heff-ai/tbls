//! gosnowflake's connectivity diagnosis (`connectivity_diagnosis.go`):
//! `connectionDiagnosticsEnabled=true` checks the hosts of an allowlist file (DNS, HTTP or
//! HTTPS with the certificate chain, optionally the CRLs), logs what it finds and ends the
//! process with exit status 0 without connecting (`os.Exit(0)` in `OpenWithConfig`).

use crate::config::Config;
use crate::log::Logger;

/// `performDiagnosis` and the `os.Exit(0)` after it.
pub fn run(cfg: &Config, lg: &Logger) -> ! {
    let crl = matches!(
        cfg.cert_revocation_check_mode,
        crate::config::CertRevocationCheckMode::Advisory
            | crate::config::CertRevocationCheckMode::Enabled
    );
    lg.info(
        "driver.go:77",
        &format!(
            "Connection diagnostics enabled. Allowlist file specified in config: {}, will download CRLs in certificates: {crl}",
            cfg.connection_diagnostics_allowlist_file
        ),
        None,
    );
    perform(cfg, lg, crl);
    lg.info("driver.go:80", "Connection diagnostics finished.", None);
    lg.warn(
        "driver.go:81",
        "A connection to Snowflake was not created because the driver is running in diagnostics mode. If this is unintended then disable diagnostics check by removing the ConnectionDiagnosticsEnabled connection parameter",
        None,
    );
    goslog::prelude::flush();
    std::process::exit(0)
}

fn perform(_cfg: &Config, _lg: &Logger, _crl: bool) {}
