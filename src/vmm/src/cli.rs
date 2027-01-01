//! The command line as clap parses it: the options every subcommand
//! shares, and the list of subcommands with the help line each one shows.
//!
//! The arguments of a subcommand, and the code that runs it, do not belong
//! here.

use clap::{Parser, Subcommand};

use crate::commands::amend::AmendArgs;
use crate::commands::bitmap::BitmapArgs;
use crate::commands::commit::CommitArgs;
use crate::commands::config::ConfigArgs;
use crate::commands::rebase::RebaseArgs;
use crate::commands::resize::ResizeArgs;
use crate::commands::snapshot::SnapshotArgs;
use crate::{
    BenchArgs, CheckArgs, CompareArgs, ConvertArgs, CopyArgs, CreateArgs, DdArgs, InfoArgs,
    MapArgs, MeasureArgs,
};

#[derive(Parser, Debug)]
#[command(name = "instar")]
#[command(about = "Safe, sandboxed disk image operations")]
pub(crate) struct Cli {
    /// Enable verbose output (debug information about KVM setup, memory, etc.)
    #[arg(short, long, global = true)]
    pub(crate) verbose: bool,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    /// Detect image format and display information
    Info(InfoArgs),
    /// Copy/convert disk images
    Copy(CopyArgs),
    /// Check image structural integrity (partial L2 validation; see docs/quirks/output.md)
    Check(CheckArgs),
    /// Compare two disk images sector by sector
    Compare(CompareArgs),
    /// Convert a disk image to a different format
    Convert(ConvertArgs),
    /// dd-style block copy (qemu-img dd compatible)
    Dd(DdArgs),
    /// Measure the size required to convert an image to a target format
    Measure(MeasureArgs),
    /// Create a new empty disk image of the given format and size
    Create(CreateArgs),
    /// Resize an existing disk image in place
    Resize(ResizeArgs),
    /// Change an overlay's backing-file reference
    Rebase(RebaseArgs),
    /// Commit an overlay's data down into its backing file
    Commit(CommitArgs),
    /// Amend an existing qcow2 image's compat version / lazy refcounts
    Amend(AmendArgs),
    /// Manage qcow2 persistent dirty bitmaps
    Bitmap(BitmapArgs),
    /// Benchmark image I/O (qemu-img bench compatible, read path)
    Bench(BenchArgs),
    /// Emit the allocation map of a disk image
    Map(MapArgs),
    /// List, apply, create, or delete qcow2 internal snapshots
    Snapshot(SnapshotArgs),
    /// Display or validate configuration
    Config(ConfigArgs),
}
