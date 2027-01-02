//! One module per subcommand, holding its arguments, launch and output.
//! Code that subcommands share belongs in a module outside this one.
//! Only `main.rs` and `cli.rs` import from here.

pub(crate) mod amend;
pub(crate) mod bitmap;
pub(crate) mod commit;
pub(crate) mod config;
pub(crate) mod rebase;
pub(crate) mod resize;
pub(crate) mod snapshot;

#[cfg(test)]
#[path = "in_place_probe_tests.rs"]
mod in_place_probe_open_tests;
