#![no_main]

use edi_local::p4_protocol::{format_x12_850, parse_x12_850};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(order) = parse_x12_850(data) {
        let formatted = format_x12_850("FUZZ_SENDER", "FUZZ_RECEIVER", "000000901", &order, None)
            .expect("valid parsed X12 850 order must format deterministically");
        let reparsed = parse_x12_850(&formatted)
            .expect("formatted X12 850 order must roundtrip through parse_x12_850");
        assert_eq!(order, reparsed);
    }
});
