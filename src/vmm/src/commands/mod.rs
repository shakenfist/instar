//! One module per subcommand, holding its arguments, launch and output.
//! Code that subcommands share belongs in a module outside this one.
//! Only `main.rs` and `cli.rs` import from here.

pub(crate) mod config;
