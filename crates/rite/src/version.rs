use clap::Args as ClapArgs;

use crate::system_info::gather_system;

#[derive(ClapArgs, Debug)]
pub struct Args {
    /// Print build and environment details
    #[arg(long)]
    pub verbose: bool,
}

pub fn run(args: &Args) {
    let info = gather_system();
    outln!("rite {}", info.build.version);
    if args.verbose {
        outln!("target: {}", info.build.target);
        outln!("profile: {}", info.build.profile);
        outln!("features: {}", info.build.features);
        outln!("commit: {}", info.build.commit);
        outln!("commit_date: {}", info.build.commit_date);
        outln!("build_date: {}", info.build.build_date);
        outln!("rustc: {}", info.build.rustc);
        for backend in &info.backends {
            outln!("{}: {}", backend.provider, backend.version);
            if let Some(source) = &backend.source {
                outln!("{}_source: {source}", backend.provider);
            }
        }
        outln!("os: {}", std::env::consts::OS);
        outln!("arch: {}", std::env::consts::ARCH);
    }
}
