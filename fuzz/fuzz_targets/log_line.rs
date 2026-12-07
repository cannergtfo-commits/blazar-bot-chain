//! In-repo logger (bbc-node logging.rs): any string value or message yields exactly one
//! line with no raw C0/C1 control characters, in both formats; JSON lines parse and keep
//! the reserved keys.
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

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let (a, b) = s.split_at(s.char_indices().nth(s.chars().count() / 2).map_or(s.len(), |x| x.0));
    for fmt in [Format::Text, Format::Json] {
        let buf = Buf::default();
        let lg = Logger::new(Filter::parse("trace").unwrap(), fmt, buf.clone());
        tracing::subscriber::with_default(lg, || {
            tracing::warn!(target: "bbc_node::net", msg = a, level = b, ts = a, d = ?b, "{}", a);
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.ends_with('\n'));
        let line = &out[..out.len() - 1];
        assert!(!line.chars().any(char::is_control), "raw control char in {line:?}");
        if fmt == Format::Json {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["level"], "WARN");
            assert_eq!(v["target"], "bbc_node::net");
        }
    }
});
