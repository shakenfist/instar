#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Basic header (44 bytes)
    let _ = vmdk::Vmdk4Header::parse(data);

    // Full header with grain directory fields (79+ bytes)
    if let Some(full) = vmdk::Vmdk4HeaderFull::parse(data) {
        let _ = full.num_gd_entries();
    }

    // Text descriptor parsing (handles key=value pairs, extent lines).
    // The parent hint buffer is deliberately shorter than a path can be,
    // so the fuzzer reaches the length refusal as well as the copy.
    let mut vmdk_info = shared::VmdkInfo::default();
    let mut parent_hint = [0u8; 64];
    vmdk::parse_descriptor(data, data.len(), &mut vmdk_info, Some(&mut parent_hint));

    // Hex value parsing (used for CID fields in descriptors)
    let _ = vmdk::parse_hex_value(data);
});
