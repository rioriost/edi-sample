#![no_main]

use edi_local::p4_protocol::{format_edifact_orders, parse_edifact_orders};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(order) = parse_edifact_orders(data) {
        let formatted = format_edifact_orders("FUZZ_SENDER", "FUZZ_RECEIVER", "FUZZ_REF_01", &order, None)
            .expect("valid parsed EDIFACT order must format deterministically");
        let reparsed = parse_edifact_orders(&formatted)
            .expect("formatted EDIFACT order must roundtrip through parse_edifact_orders");
        assert_eq!(order, reparsed);
    }
});
