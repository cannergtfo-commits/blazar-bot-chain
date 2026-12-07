//! node-ops-r3 R4 (escape by category), security review of 5ea783a: for any string the
//! logger emits one line in which every non-ASCII character is alphanumeric (std tables)
//! and none is a Unicode default-ignorable, bidi/format, separator or blank filler;
//! JSON lines still parse. Complements the exhaustive `r4_every_invisible_and_separator_is_escaped`.
#![no_main]
use bbc_node::logging::{Filter, Format, Logger};
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn default_ignorable(c: u32) -> bool {
    matches!(
        c,
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFF8 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF | 0x2028..=0x2029 | 0x2800
    )
}

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    for fmt in [Format::Text, Format::Json] {
        let buf = Buf::default();
        let lg = Logger::new(Filter::parse("trace").unwrap(), fmt, buf.clone());
        tracing::subscriber::with_default(lg, || {
            tracing::warn!(target: "bbc_node::net", v = %s, "m");
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line = out.strip_suffix('\n').expect("one line");
        assert!(!line.chars().any(char::is_control), "control char");
        // U+2026 is the logger's own truncation marker (logging.rs `clean`).
        for ch in line.chars().filter(|c| !c.is_ascii() && *c != '\u{2026}') {
            assert!(ch.is_alphanumeric(), "non-alphanumeric raw: {:x}", u32::from(ch));
            assert!(!default_ignorable(u32::from(ch)), "ignorable raw: {:x}", u32::from(ch));
        }
        if fmt == Format::Json {
            let _: serde_json::Value = serde_json::from_str(line).expect("json");
        }
    }
});
