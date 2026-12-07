//! REST mapping derived from the `rest` column of [`crate::METHODS`]:
//! `GET /v1/accounts/{address}/balance` -> `bbc_getBalance { address }`.
//! Query-string parameters (GET) and a JSON object body (POST) supply the rest.

use crate::{METHODS, Method};
use serde_json::{Map, Value};

/// Max path segments considered.
const MAX_SEGMENTS: usize = 8;

/// A resolved REST route.
#[derive(Debug)]
pub struct Route {
    /// Target method.
    pub method: &'static Method,
    /// Parameters taken from the path.
    pub path_params: Map<String, Value>,
}

/// HTTP verb and path pattern of a method (`None` for non-REST entries such as SSE).
pub fn pattern(m: &Method) -> Option<(&'static str, &'static str)> {
    let mut it = m.rest.split(' ');
    let verb = it.next()?;
    let path = it.next()?;
    if it.next().is_some() {
        return None; // annotated (e.g. "(SSE)"): served by a dedicated handler
    }
    Some((verb, path))
}

/// Resolve `verb path` to a method. Admin routes resolve too; the API enforces access.
pub fn resolve(verb: &str, path: &str) -> Option<Route> {
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    if segs.len() > MAX_SEGMENTS {
        return None;
    }
    'methods: for m in METHODS {
        let Some((v, pat)) = pattern(m) else { continue };
        if v != verb {
            continue;
        }
        let psegs: Vec<&str> = pat.split('/').collect();
        if psegs.len() != segs.len() {
            continue;
        }
        let mut path_params = Map::new();
        for (p, s) in psegs.iter().zip(&segs) {
            if let Some(name) = p.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
                if s.is_empty() || s.len() > 128 {
                    continue 'methods;
                }
                path_params.insert(name.to_string(), Value::String((*s).to_string()));
            } else if p != s {
                continue 'methods;
            }
        }
        return Some(Route {
            method: m,
            path_params,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rest_pattern_resolves_to_its_method() {
        for m in METHODS {
            let Some((verb, pat)) = pattern(m) else {
                continue;
            };
            let path = pat
                .replace("{id_or_height}", "5")
                .replace("{txid}", "ab")
                .replace("{address}", "x")
                .replace("{id}", "ab");
            let r = resolve(verb, &path).expect(m.name);
            assert_eq!(r.method.name, m.name);
        }
        assert!(resolve("GET", "/v1/nope").is_none());
        assert!(resolve("DELETE", "/v1/chain").is_none());
    }
}
