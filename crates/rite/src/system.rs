//! `rite system`: what the platform, network and security-feature probes
//! report on this machine, for checking them on a new system.

#[cfg(feature = "verification")]
pub fn run() {
    let build = crate::system_info::build_info();
    outln!(
        "rite {} commit {} target {}",
        build.version,
        build.commit,
        build.target
    );
    for line in rite_stdlib::probe_report().lines() {
        outln!("{line}");
    }
}

#[cfg(not(feature = "verification"))]
pub fn run() {
    eoutln!("error: this build has no probes (the `verification` feature is off)");
    std::process::exit(1);
}
