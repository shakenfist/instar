//! The `config` subcommand: its arguments, and showing or validating the
//! effective configuration. Reading and merging the files is `crate::config`.

use clap::Args;

use crate::config;

#[derive(Args, Debug)]
pub(crate) struct ConfigArgs {
    /// Show which file each config value came from
    #[arg(long)]
    show_sources: bool,

    /// Validate config files for syntax errors
    #[arg(long)]
    validate: bool,
}

/// Run the config operation (display or validate configuration)
pub(crate) fn run_config(args: ConfigArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.validate {
        // Validate config files
        let errors = config::validate_config_files();
        if errors.is_empty() {
            println!("All configuration files are valid.");
            Ok(())
        } else {
            eprintln!("Configuration errors found:");
            for (path, error) in &errors {
                eprintln!("  {}: {}", path.display(), error);
            }
            Err("configuration validation failed".into())
        }
    } else {
        // Display effective configuration
        let tracked = config::load_config();
        let output = config::format_config(&tracked, args.show_sources);
        print!("{output}");
        Ok(())
    }
}
