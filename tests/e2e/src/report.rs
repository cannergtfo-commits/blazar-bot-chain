//! PASS / FAIL / NOT-IMPLEMENTED / SKIP table.

use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum St {
    Pass,
    Fail,
    NotImpl,
    Skip,
}

impl St {
    pub fn label(self) -> &'static str {
        match self {
            St::Pass => "PASS",
            St::Fail => "FAIL",
            St::NotImpl => "NOT-IMPLEMENTED",
            St::Skip => "SKIP",
        }
    }
}

/// What a check returns.
pub enum Outcome {
    Pass(String),
    Fail(String),
    /// A feature the check needs is missing (none at the moment).
    #[allow(dead_code)]
    NotImpl(String),
    Skip(String),
}

/// `NotImpl` stays available for checks whose feature is still missing.
#[allow(unused_imports)]
pub use Outcome::{Fail, NotImpl, Pass, Skip};

impl From<Result<String, String>> for Outcome {
    fn from(r: Result<String, String>) -> Self {
        match r {
            Ok(s) => Outcome::Pass(s),
            Err(e) => Outcome::Fail(e),
        }
    }
}

pub struct Row {
    pub id: String,
    pub area: String,
    pub name: String,
    pub st: St,
    pub detail: String,
    pub secs: f64,
    /// Known bug id when a FAIL is an already-reported bug.
    pub known: Option<&'static str>,
}

#[derive(Default)]
pub struct Report {
    pub rows: Vec<Row>,
    pub only: Option<Vec<String>>,
}

/// Checks that currently fail because of a bug listed in the report (BUG-n).
pub const KNOWN_BUGS: &[(&str, &str)] = &[("A7", "BUG-6")];

impl Report {
    pub fn wants(&self, area: &str) -> bool {
        self.only
            .as_ref()
            .is_none_or(|o| o.iter().any(|a| a.eq_ignore_ascii_case(area)))
    }

    pub fn run(&mut self, id: &str, area: &str, name: &str, f: impl FnOnce() -> Outcome) {
        if !self.wants(area) {
            return;
        }
        let t = Instant::now();
        eprintln!("[e2e] {id} {name} ...");
        let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(o) => o,
            Err(p) => {
                let msg = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "panic".into());
                Outcome::Fail(format!("panicked: {msg}"))
            }
        };
        let (st, detail) = match out {
            Outcome::Pass(d) => (St::Pass, d),
            Outcome::Fail(d) => (St::Fail, d),
            Outcome::NotImpl(d) => (St::NotImpl, d),
            Outcome::Skip(d) => (St::Skip, d),
        };
        let known = if st == St::Fail {
            KNOWN_BUGS.iter().find(|(k, _)| *k == id).map(|(_, b)| *b)
        } else {
            None
        };
        let secs = t.elapsed().as_secs_f64();
        eprintln!(
            "[e2e] {id} {} ({secs:.1}s) {}",
            st.label(),
            crate::http::trunc(&detail)
        );
        self.rows.push(Row {
            id: id.into(),
            area: area.into(),
            name: name.into(),
            st,
            detail,
            secs,
            known,
        });
    }

    pub fn count(&self, st: St) -> usize {
        self.rows.iter().filter(|r| r.st == st).count()
    }

    pub fn unexpected_failures(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.st == St::Fail && r.known.is_none())
            .count()
    }

    pub fn table(&self) -> String {
        let mut s = String::new();
        s.push_str("| ID | Area | Check | Result | Time | Detail |\n|---|---|---|---|---:|---|\n");
        for r in &self.rows {
            let res = match r.known {
                Some(b) => format!("FAIL ({b})"),
                None => r.st.label().to_string(),
            };
            let d = r.detail.replace('|', "\\|").replace('\n', " ");
            let d = if d.len() > 400 {
                format!("{}...", &d[..400])
            } else {
                d
            };
            s.push_str(&format!(
                "| {} | {} | {} | {} | {:.1}s | {} |\n",
                r.id, r.area, r.name, res, r.secs, d
            ));
        }
        s.push_str(&format!(
            "\nTotals: {} PASS, {} FAIL ({} known bug), {} NOT-IMPLEMENTED, {} SKIP\n",
            self.count(St::Pass),
            self.count(St::Fail),
            self.count(St::Fail) - self.unexpected_failures(),
            self.count(St::NotImpl),
            self.count(St::Skip)
        ));
        s
    }

    pub fn print_plain(&self) {
        println!(
            "\n{:<5} {:<10} {:<58} {:<16} {:>7}",
            "ID", "AREA", "CHECK", "RESULT", "TIME"
        );
        println!("{}", "-".repeat(100));
        for r in &self.rows {
            let res = match r.known {
                Some(b) => format!("FAIL({b})"),
                None => r.st.label().to_string(),
            };
            let name: String = r.name.chars().take(58).collect();
            println!(
                "{:<5} {:<10} {:<58} {:<16} {:>6.1}s",
                r.id, r.area, name, res, r.secs
            );
        }
        println!("{}", "-".repeat(100));
        println!(
            "{} PASS, {} FAIL ({} known), {} NOT-IMPLEMENTED, {} SKIP",
            self.count(St::Pass),
            self.count(St::Fail),
            self.count(St::Fail) - self.unexpected_failures(),
            self.count(St::NotImpl),
            self.count(St::Skip)
        );
    }
}
