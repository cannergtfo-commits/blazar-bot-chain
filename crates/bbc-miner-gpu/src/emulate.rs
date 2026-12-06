//! CPU emulator for the generated per-period kernel loop.
//!
//! The kernel-vs-verifier gate (TRACKS T6) needs a GPU. This module gives CI a check that
//! does not: it **parses the generated C text** of `bbc_progpow_loop` (only the small
//! subset the generator emits: assignments, `mix[N]`, `c_dag[...]`, `d0..d3`, unsigned
//! literals, `* % + & ^ |`, and the `pp_*` helpers) and evaluates it with C `uint32`
//! semantics, independently of `bbc-pow`'s `merge`/`math`. [`emulate_hash`] then runs the
//! kernel's lane/loop skeleton around it, so a test can require byte-identical
//! `mix_hash`/`final_hash` versus `bbc_pow::progpow::hash`.
//!
//! The fixed C helpers (Keccak, KISS99, fill_mix, DAG items) are checked separately by
//! compiling them for the host (`tests/host_c.rs`).

use crate::kernel::{LOOP_BEGIN, LOOP_END};
use bbc_pow::progpow::{
    CACHE_WORDS, DAG_LOADS, EpochContext, LANES, REGS, fill_mix, fnv1a, keccak_f800_progpow,
};

/// Parse or evaluation failure (the generated source is outside the supported subset or
/// does something the kernel must never do, such as read `c_dag` out of bounds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmuError(pub String);

impl core::fmt::Display for EmuError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(m: impl Into<String>) -> Result<T, EmuError> {
    Err(EmuError(m.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Func {
    Rotl,
    Rotr,
    Min,
    MulHi,
    Clz,
    Popcount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Mul,
    Rem,
    Add,
    And,
    Xor,
    Or,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Num(u32),
    Data,
    Offset,
    Dag(usize),
    Mix(usize),
    CDag(Box<Expr>),
    Call(Func, Vec<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Mix(usize),
    Data,
    Offset,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stmt {
    target: Target,
    expr: Expr,
}

/// A parsed `bbc_progpow_loop`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopProgram {
    stmts: Vec<Stmt>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Num(u32),
    P(char),
}

fn lex(s: &str) -> Result<Vec<Tok>, EmuError> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(&c) = it.peek() {
        if c.is_ascii_whitespace() {
            it.next();
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut id = String::new();
            while let Some(&c) = it.peek() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    id.push(c);
                    it.next();
                } else {
                    break;
                }
            }
            out.push(Tok::Ident(id));
        } else if c.is_ascii_digit() {
            let mut lit = String::new();
            while let Some(&c) = it.peek() {
                if c.is_ascii_alphanumeric() {
                    lit.push(c);
                    it.next();
                } else {
                    break;
                }
            }
            let body = lit.strip_suffix('u').unwrap_or(&lit);
            let v = if let Some(h) = body.strip_prefix("0x") {
                u32::from_str_radix(h, 16)
            } else {
                body.parse::<u32>()
            };
            match v {
                Ok(v) => out.push(Tok::Num(v)),
                Err(_) => return err(format!("bad literal {lit}")),
            }
        } else if "[](),*%+&^|=;".contains(c) {
            out.push(Tok::P(c));
            it.next();
        } else {
            return err(format!("unsupported character {c:?}"));
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos = self.pos.saturating_add(1);
        t
    }
    fn expect(&mut self, c: char) -> Result<(), EmuError> {
        match self.next() {
            Some(Tok::P(x)) if x == c => Ok(()),
            t => err(format!("expected {c:?}, got {t:?}")),
        }
    }
    fn reg_index(&mut self) -> Result<usize, EmuError> {
        self.expect('[')?;
        let n = match self.next() {
            Some(Tok::Num(n)) => usize::try_from(n).map_err(|_| EmuError("index".into()))?,
            t => return err(format!("expected register index, got {t:?}")),
        };
        self.expect(']')?;
        if n >= REGS {
            return err(format!("register {n} out of range"));
        }
        Ok(n)
    }
    fn primary(&mut self) -> Result<Expr, EmuError> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(Expr::Num(n)),
            Some(Tok::P('(')) => {
                let e = self.expr(0)?;
                self.expect(')')?;
                Ok(e)
            }
            Some(Tok::Ident(id)) => match id.as_str() {
                "data" => Ok(Expr::Data),
                "offset" => Ok(Expr::Offset),
                "d0" => Ok(Expr::Dag(0)),
                "d1" => Ok(Expr::Dag(1)),
                "d2" => Ok(Expr::Dag(2)),
                "d3" => Ok(Expr::Dag(3)),
                "mix" => Ok(Expr::Mix(self.reg_index()?)),
                "c_dag" => {
                    self.expect('[')?;
                    let e = self.expr(0)?;
                    self.expect(']')?;
                    Ok(Expr::CDag(Box::new(e)))
                }
                f => {
                    let (func, arity) = match f {
                        "pp_rotl" => (Func::Rotl, 2),
                        "pp_rotr" => (Func::Rotr, 2),
                        "pp_min" => (Func::Min, 2),
                        "pp_mul_hi" => (Func::MulHi, 2),
                        "pp_clz" => (Func::Clz, 1),
                        "pp_popcount" => (Func::Popcount, 1),
                        _ => return err(format!("unknown identifier {f}")),
                    };
                    self.expect('(')?;
                    let mut args = vec![self.expr(0)?];
                    while self.peek() == Some(&Tok::P(',')) {
                        self.next();
                        args.push(self.expr(0)?);
                    }
                    self.expect(')')?;
                    if args.len() != arity {
                        return err(format!("{f} takes {arity} args"));
                    }
                    Ok(Expr::Call(func, args))
                }
            },
            t => err(format!("unexpected token {t:?}")),
        }
    }
    /// Precedence climbing with C precedence: `* %` > `+` > `&` > `^` > `|`.
    fn expr(&mut self, min_prec: u8) -> Result<Expr, EmuError> {
        let mut lhs = self.primary()?;
        loop {
            let (op, prec) = match self.peek() {
                Some(Tok::P('*')) => (BinOp::Mul, 5),
                Some(Tok::P('%')) => (BinOp::Rem, 5),
                Some(Tok::P('+')) => (BinOp::Add, 4),
                Some(Tok::P('&')) => (BinOp::And, 3),
                Some(Tok::P('^')) => (BinOp::Xor, 2),
                Some(Tok::P('|')) => (BinOp::Or, 1),
                _ => break,
            };
            if prec < min_prec {
                break;
            }
            self.next();
            let rhs = self.expr(prec.saturating_add(1))?;
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }
}

fn parse_stmt(line: &str) -> Result<Stmt, EmuError> {
    let mut p = Parser {
        toks: lex(line)?,
        pos: 0,
    };
    let target = match p.next() {
        Some(Tok::Ident(id)) if id == "mix" => Target::Mix(p.reg_index()?),
        Some(Tok::Ident(id)) if id == "data" => Target::Data,
        Some(Tok::Ident(id)) if id == "offset" => Target::Offset,
        t => return err(format!("bad assignment target {t:?}")),
    };
    p.expect('=')?;
    let expr = p.expr(0)?;
    p.expect(';')?;
    if p.pos != p.toks.len() {
        return err(format!("trailing tokens in {line:?}"));
    }
    Ok(Stmt { target, expr })
}

/// Parse the `bbc_progpow_loop` between the generator's markers in `src`.
pub fn parse_loop(src: &str) -> Result<LoopProgram, EmuError> {
    let start = src
        .find(LOOP_BEGIN)
        .ok_or_else(|| EmuError("no loop begin marker".into()))?;
    let rest = src.get(start..).unwrap_or("");
    let end = rest
        .find(LOOP_END)
        .ok_or_else(|| EmuError("no loop end marker".into()))?;
    let body = rest.get(..end).unwrap_or("");
    let mut stmts = Vec::new();
    for line in body.lines().skip(1) {
        let t = line.trim();
        let is_stmt = t.starts_with("mix[") || t.starts_with("data =") || t.starts_with("offset =");
        if is_stmt {
            stmts.push(parse_stmt(t)?);
        } else if t.contains('=') {
            return err(format!("unrecognised statement {t:?}"));
        }
    }
    if stmts.is_empty() {
        return err("empty loop");
    }
    Ok(LoopProgram { stmts })
}

struct Env<'a> {
    mix: &'a mut [u32; REGS],
    data: u32,
    offset: u32,
    dag: [u32; DAG_LOADS],
    c_dag: &'a [u32],
}

fn arg(args: &[Expr], i: usize, env: &Env<'_>) -> Result<u32, EmuError> {
    match args.get(i) {
        Some(e) => eval(e, env),
        None => err("missing argument"),
    }
}

fn eval(e: &Expr, env: &Env<'_>) -> Result<u32, EmuError> {
    Ok(match e {
        Expr::Num(n) => *n,
        Expr::Data => env.data,
        Expr::Offset => env.offset,
        Expr::Dag(i) => env.dag.get(*i).copied().unwrap_or(0),
        Expr::Mix(i) => env.mix.get(*i).copied().unwrap_or(0),
        Expr::CDag(ix) => {
            let i = usize::try_from(eval(ix, env)?).map_err(|_| EmuError("ix".into()))?;
            match env.c_dag.get(i) {
                Some(v) => *v,
                None => return err(format!("c_dag[{i}] out of bounds")),
            }
        }
        Expr::Call(f, args) => {
            let a = arg(args, 0, env)?;
            match f {
                Func::Rotl => a.rotate_left(arg(args, 1, env)? & 31),
                Func::Rotr => a.rotate_right(arg(args, 1, env)? & 31),
                Func::Min => a.min(arg(args, 1, env)?),
                Func::MulHi => {
                    let p = u64::from(a).wrapping_mul(u64::from(arg(args, 1, env)?));
                    u32::try_from(p >> 32).unwrap_or(0)
                }
                Func::Clz => a.leading_zeros(),
                Func::Popcount => a.count_ones(),
            }
        }
        Expr::Bin(op, l, r) => {
            let (a, b) = (eval(l, env)?, eval(r, env)?);
            match op {
                BinOp::Mul => a.wrapping_mul(b),
                BinOp::Rem => match a.checked_rem(b) {
                    Some(v) => v,
                    None => return err("modulo by zero"),
                },
                BinOp::Add => a.wrapping_add(b),
                BinOp::And => a & b,
                BinOp::Xor => a ^ b,
                BinOp::Or => a | b,
            }
        }
    })
}

impl LoopProgram {
    /// Number of parsed statements.
    pub fn len(&self) -> usize {
        self.stmts.len()
    }

    /// Whether no statements were parsed (never true for a parsed loop).
    pub fn is_empty(&self) -> bool {
        self.stmts.is_empty()
    }

    /// Run the loop for one lane.
    pub fn run(
        &self,
        mix: &mut [u32; REGS],
        c_dag: &[u32],
        dag: [u32; DAG_LOADS],
    ) -> Result<(), EmuError> {
        let mut env = Env {
            mix,
            data: 0,
            offset: 0,
            dag,
            c_dag,
        };
        for s in &self.stmts {
            let v = eval(&s.expr, &env)?;
            match s.target {
                Target::Mix(i) => {
                    if let Some(x) = env.mix.get_mut(i) {
                        *x = v;
                    }
                }
                Target::Data => env.data = v,
                Target::Offset => env.offset = v,
            }
        }
        Ok(())
    }
}

fn words(b: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (x, c) in out.iter_mut().zip(b.as_chunks::<4>().0.iter()) {
        *x = u32::from_le_bytes(*c);
    }
    out
}

fn bytes(w: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<4>().0.iter_mut().zip(w.iter()) {
        *c = x.to_le_bytes();
    }
    out
}

/// Emulated kernel hash: `(mix_hash, final_hash)` for `header`/`nonce` with the parsed
/// loop `prog` (which must be the loop of the height's period) and the epoch's DAG view.
/// Mirrors the kernel skeleton: per-lane `fill_mix`, per loop the leader lane's `mix[0]`
/// picks the 256-byte entry and lane `l` reads words `((l ^ loop) % 16) * 4 ..+4`.
pub fn emulate_hash(
    ctx: &EpochContext,
    prog: &LoopProgram,
    header: &[u8; 32],
    nonce: u64,
) -> Result<([u8; 32], [u8; 32]), EmuError> {
    let c_dag = ctx.l1_words();
    if c_dag.len() != CACHE_WORDS {
        return err("bad L1 size");
    }
    let hw = words(header);
    let mut st = [0u32; 25];
    for (s, h) in st.iter_mut().zip(hw.iter()) {
        *s = *h;
    }
    let nb = nonce.to_le_bytes();
    if let (Some(a), Some(b)) = (nb.first_chunk::<4>(), nb.last_chunk::<4>()) {
        if let Some(s) = st.get_mut(8) {
            *s = u32::from_le_bytes(*a);
        }
        if let Some(s) = st.get_mut(9) {
            *s = u32::from_le_bytes(*b);
        }
    }
    let hinit = keccak_f800_progpow(st);
    let (h0, h1) = (
        hinit.first().copied().unwrap_or(0),
        hinit.get(1).copied().unwrap_or(0),
    );
    let seed = (u64::from(h1) << 32) | u64::from(h0);
    let mut mix = [[0u32; REGS]; LANES];
    for (l, row) in (0u32..).zip(mix.iter_mut()) {
        *row = fill_mix(seed, l);
    }
    let n = ctx.num_entries();
    let cnt_dag = ctx.params().cnt_dag;
    for lp in 0..cnt_dag {
        let leader = usize::try_from(lp).unwrap_or(0) % LANES;
        let leader0 = mix
            .get(leader)
            .and_then(|r| r.first())
            .copied()
            .unwrap_or(0);
        let base = leader0.checked_rem(n).ok_or_else(|| EmuError("n".into()))?;
        let entry = ctx.dag_entry_words(base);
        for (lane, row) in (0u32..).zip(mix.iter_mut()) {
            let slot = usize::try_from((lane ^ lp) % 16).unwrap_or(0);
            let mut d = [0u32; DAG_LOADS];
            for (i, x) in d.iter_mut().enumerate() {
                let idx = slot.wrapping_mul(DAG_LOADS).wrapping_add(i);
                *x = entry.get(idx).copied().unwrap_or(0);
            }
            prog.run(row, c_dag, d)?;
        }
    }
    let fnv_offset = 0x811c_9dc5u32;
    let mut digest = [fnv_offset; 8];
    for (l, row) in mix.iter().enumerate() {
        let lh = row.iter().fold(fnv_offset, |h, v| fnv1a(h, *v));
        if let Some(d) = digest.get_mut(l % 8) {
            *d = fnv1a(*d, lh);
        }
    }
    let mut st = [0u32; 25];
    for (s, v) in st.iter_mut().zip(hinit.iter().chain(digest.iter())) {
        *s = *v;
    }
    let fin = keccak_f800_progpow(st);
    Ok((bytes(&digest), bytes(&fin)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexer_and_parser_handle_the_emitted_forms() {
        let s = parse_stmt("mix[5] = pp_rotl(mix[5], 17u) ^ data;").unwrap();
        assert_eq!(s.target, Target::Mix(5));
        let s = parse_stmt("data = pp_clz(mix[1]) + pp_clz(mix[2]);").unwrap();
        assert_eq!(s.target, Target::Data);
        assert!(parse_stmt("mix[32] = data;").is_err());
        assert!(parse_stmt("mix[1] = foo(data);").is_err());
        assert!(parse_stmt("mix[1] = data").is_err());
        // C precedence: a + b * c, (a ^ b) * c.
        let mut m = [0u32; REGS];
        m[1] = 2;
        m[2] = 3;
        m[3] = 4;
        let p = LoopProgram {
            stmts: vec![
                parse_stmt("mix[0] = mix[1] + mix[2] * mix[3];").unwrap(),
                parse_stmt("mix[4] = (mix[1] ^ mix[2]) * 33u;").unwrap(),
                parse_stmt("mix[5] = mix[1] | mix[2] & mix[3] ^ mix[1];").unwrap(),
                parse_stmt("offset = 0x1001u % 4096u;").unwrap(),
                parse_stmt("mix[6] = c_dag[offset];").unwrap(),
            ],
        };
        let cd: Vec<u32> = (0..4096).collect();
        p.run(&mut m, &cd, [0; 4]).unwrap();
        assert_eq!(m[0], 14);
        assert_eq!(m[4], 33); // (2 ^ 3) * 33
        assert_eq!(m[5], 2); // 2 | ((3 & 4) ^ 2)
        assert_eq!(m[6], 1);
        // Out-of-bounds cache reads are errors, never masked.
        let bad = LoopProgram {
            stmts: vec![parse_stmt("mix[0] = c_dag[5000u];").unwrap()],
        };
        assert!(bad.run(&mut m, &cd, [0; 4]).is_err());
    }
}
