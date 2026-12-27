//! An inert call table for the parser crates' own tests.
//!
//! A `CallTable` literal must name all of its entries, and eight crates
//! each carried a copy that named all of them inertly, so appending one
//! entry meant eight identical edits elsewhere -- which
//! `get_output_config` duly needed (#1027). A test now builds on this
//! base with Rust's functional update syntax, naming only the entries it
//! drives:
//!
//! ```ignore
//! shared::CallTable {
//!     read_input_sector: mock_read_input_sector,
//!     ..shared::test_support::stub_call_table()
//! }
//! ```
//!
//! so a new entry reaches every one of them from here.
//!
//! Gated behind the `test-support` feature, which the crates enable as a
//! dev-dependency, so none of this reaches a guest binary.

/// A `CallTable` whose entries all refuse or do nothing.
///
/// Reads and writes return `false` and `fsync_input` returns `true`,
/// sector sizes are 512, capacities are zero, there is one input device,
/// and every `send_*` discards its argument. The progress interval is
/// 100, which means no progress reporting.
///
/// A test that cares what a read returns overrides `read_input_sector`;
/// one that cares how big the device is overrides `get_input_capacity`.
/// Both default to the refusal so that an entry a test forgot to drive
/// fails it rather than reading someone else's buffer.
pub fn stub_call_table() -> crate::CallTable {
    unsafe extern "C" fn s_dev_count() -> u32 {
        1
    }
    unsafe extern "C" fn s_read_in(_: u32, _: u64, _: *mut u8, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn s_in_cap(_: u32) -> u64 {
        0
    }
    unsafe extern "C" fn s_in_secsz(_: u32) -> usize {
        512
    }
    unsafe extern "C" fn s_write_out(_: u64, _: *const u8, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn s_out_cap() -> u64 {
        0
    }
    unsafe extern "C" fn s_out_secsz() -> usize {
        512
    }
    unsafe extern "C" fn s_prog_int() -> u32 {
        100
    }
    unsafe extern "C" fn s_send_prog(_: *const u8, _: u64, _: u64, _: u32) {}
    unsafe extern "C" fn s_send_err(_: *const u8, _: *const u8, _: u64, _: u32) {}
    unsafe extern "C" fn s_send_complete(_: *const u8, _: u64, _: bool) {}
    unsafe extern "C" fn s_dbg(_: *const u8) {}
    unsafe extern "C" fn s_verb(_: *const u8) {}
    unsafe extern "C" fn s_get_op_cfg() -> crate::ConfigResult {
        crate::ConfigResult {
            ptr: core::ptr::null(),
            len: 0,
        }
    }
    unsafe extern "C" fn s_get_chain_cfg() -> crate::ConfigResult {
        crate::ConfigResult {
            ptr: core::ptr::null(),
            len: 0,
        }
    }
    unsafe extern "C" fn s_get_output_cfg() -> crate::ConfigResult {
        crate::ConfigResult {
            ptr: core::ptr::null(),
            len: 0,
        }
    }
    unsafe extern "C" fn s_send_info(
        _: *const u8,
        _: u32,
        _: u64,
        _: u64,
        _: u32,
        _: u32,
        _: *const u8,
        _: *const u8,
    ) {
    }
    unsafe extern "C" fn s_send_info_q(
        _: *const u8,
        _: u32,
        _: u64,
        _: u64,
        _: u32,
        _: u32,
        _: *const u8,
        _: *const u8,
        _: *const crate::Qcow2Info,
    ) {
    }
    unsafe extern "C" fn s_send_info_v(
        _: *const u8,
        _: u32,
        _: u64,
        _: u64,
        _: u32,
        _: u32,
        _: *const u8,
        _: *const u8,
        _: *const crate::VmdkInfo,
    ) {
    }
    unsafe extern "C" fn s_send_info_vdi(
        _: *const u8,
        _: u32,
        _: u64,
        _: u64,
        _: u32,
        _: u32,
        _: *const u8,
        _: *const u8,
        _: *const crate::VdiInfo,
    ) {
    }
    unsafe extern "C" fn s_send_info_l(
        _: *const u8,
        _: u32,
        _: u64,
        _: u64,
        _: u32,
        _: u32,
        _: *const u8,
        _: *const u8,
        _: *const crate::LuksInfo,
    ) {
    }
    unsafe extern "C" fn s_send_check(_: *const crate::CheckResult) {}
    unsafe extern "C" fn s_send_compare(_: *const crate::CompareResult) {}
    unsafe extern "C" fn s_send_measure(_: *const crate::MeasureResult) {}
    unsafe extern "C" fn s_send_create(_: *const crate::CreateResult) {}
    unsafe extern "C" fn s_read_out(_: u64, _: *mut u8, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn s_send_resize(_: *const crate::ResizeResult) {}
    unsafe extern "C" fn s_send_rebase(_: *const crate::RebaseResult) {}
    unsafe extern "C" fn s_send_commit(_: *const crate::CommitResult) {}
    unsafe extern "C" fn s_write_in(_: u32, _: u64, _: *const u8, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn s_send_map_ex(_: *const crate::MapExtentRecord) {}
    unsafe extern "C" fn s_send_map_res(_: *const crate::MapResult) {}
    unsafe extern "C" fn s_send_snap_ent(_: *const crate::SnapshotEntryRecord) {}
    unsafe extern "C" fn s_send_snap_res(_: *const crate::SnapshotResult) {}
    unsafe extern "C" fn s_fsync_in(_: u32) -> bool {
        true
    }
    unsafe extern "C" fn s_send_amend(_: *const crate::AmendResult) {}
    unsafe extern "C" fn s_send_bitmap(_: *const crate::BitmapResult) {}
    unsafe extern "C" fn s_send_bench_start() {}
    unsafe extern "C" fn s_send_bench_result(_: *const crate::BenchResult) {}
    crate::CallTable {
        magic: crate::CallTable::MAGIC,
        version: crate::CallTable::VERSION,
        get_input_device_count: s_dev_count,
        read_input_sector: s_read_in,
        get_input_capacity: s_in_cap,
        get_input_sector_size: s_in_secsz,
        write_output_sector: s_write_out,
        get_output_capacity: s_out_cap,
        get_output_sector_size: s_out_secsz,
        get_progress_interval: s_prog_int,
        send_progress: s_send_prog,
        send_error: s_send_err,
        send_complete: s_send_complete,
        debug_print: s_dbg,
        verbose_print: s_verb,
        get_operation_config: s_get_op_cfg,
        get_chain_config: s_get_chain_cfg,
        get_output_config: s_get_output_cfg,
        send_info_result: s_send_info,
        send_info_result_qcow2: s_send_info_q,
        send_info_result_vmdk: s_send_info_v,
        send_info_result_vdi: s_send_info_vdi,
        send_info_result_luks: s_send_info_l,
        send_check_result: s_send_check,
        send_compare_result: s_send_compare,
        send_measure_result: s_send_measure,
        send_create_result: s_send_create,
        read_output_sector: s_read_out,
        send_resize_result: s_send_resize,
        send_rebase_result: s_send_rebase,
        send_commit_result: s_send_commit,
        write_input_sector: s_write_in,
        send_map_extent: s_send_map_ex,
        send_map_result: s_send_map_res,
        send_snapshot_entry: s_send_snap_ent,
        send_snapshot_result: s_send_snap_res,
        fsync_input: s_fsync_in,
        send_amend_result: s_send_amend,
        send_bitmap_result: s_send_bitmap,
        send_bench_start: s_send_bench_start,
        send_bench_result: s_send_bench_result,
    }
}

#[cfg(test)]
mod tests {
    use super::stub_call_table;

    /// The eight crates that build on this base inherit every entry
    /// they do not name, so what the base returns is their behaviour
    /// and not an implementation detail. A test that drives an entry
    /// overrides it; one that does not must find the refusal here,
    /// because the alternative -- a stub that reports success -- turns
    /// a test that never wired up its I/O into a test that passes.
    #[test]
    fn every_io_entry_refuses() {
        let table = stub_call_table();
        let mut sector = [0u8; 512];
        let len = sector.len();
        let dst = sector.as_mut_ptr();
        let src = sector.as_ptr();
        unsafe {
            assert!(!(table.read_input_sector)(0, 0, dst, len));
            assert!(!(table.read_output_sector)(0, dst, len));
            assert!(!(table.write_input_sector)(0, 0, src, len));
            assert!(!(table.write_output_sector)(0, src, len));
        }
    }

    /// `fsync_input` is the exception: it succeeds, because a write
    /// path that flushes is not thereby claiming a write worked, and a
    /// refusal here would fail tests that do not write at all.
    #[test]
    fn fsync_is_the_one_entry_that_succeeds() {
        let table = stub_call_table();
        assert!(unsafe { (table.fsync_input)(0) });
    }

    /// One device of no sectors, addressed 512 bytes at a time. A test
    /// that needs a device with bytes in it overrides the capacity, so
    /// a non-zero default would let such a test read past its own
    /// buffer and pass.
    #[test]
    fn the_device_is_present_and_empty() {
        let table = stub_call_table();
        unsafe {
            assert_eq!(1, (table.get_input_device_count)());
            assert_eq!(0, (table.get_input_capacity)(0));
            assert_eq!(512, (table.get_input_sector_size)(0));
            assert_eq!(0, (table.get_output_capacity)());
            assert_eq!(512, (table.get_output_sector_size)());
        }
    }

    /// 100 means no progress reporting, and the three config entries
    /// report no configuration rather than a dangling pointer.
    #[test]
    fn nothing_is_reported_and_nothing_is_configured() {
        let table = stub_call_table();
        unsafe {
            assert_eq!(100, (table.get_progress_interval)());
            for config in [
                (table.get_operation_config)(),
                (table.get_chain_config)(),
                (table.get_output_config)(),
            ] {
                assert_eq!(0, config.len);
                assert!(config.ptr.is_null());
            }
        }
    }

    /// The magic and version are the core's, not this module's: a stub
    /// that disagreed with them would be rejected by the very check
    /// every operation makes on entry.
    #[test]
    fn the_abi_fields_are_the_real_ones() {
        let table = stub_call_table();
        assert_eq!(crate::CallTable::MAGIC, table.magic);
        assert_eq!(crate::CallTable::VERSION, table.version);
    }
}
