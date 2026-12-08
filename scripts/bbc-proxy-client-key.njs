// Canonical per-client key for nginx njs in front of bbc-node.
// Same rules as scripts/bbc-proxy-client-key.py (the CI-tested reference):
// IPv4 as written; IPv6 masked to /64 as four zero-padded hextets; IPv4-mapped
// IPv6 keyed as IPv4. IPv4-compatible ::a.b.c.d keys as 0000:0000:0000:0000
// (treat leftover ":" as "::" after the dotted split; HoS E6-a). Do not regex
// $remote_addr (HoS E5-a). On parse failure return the shared fallback
// "unparsable" — never the raw string (HoS E6-a), for IPv4 too (HoS E6-b).
// The fallback is an ordinary shared nginx key: every unparsable client shares
// ONE per-client limit_req rate (not the node's overflow budget).
//
// nginx (load_module is main-context; js_import / js_set are http-context):
//   load_module modules/ngx_http_js_module.so;
//   js_import bbc from /path/to/bbc-proxy-client-key.njs;
//   js_set $bbc_client bbc.key;
//
// Self-test (njs is not required). Node cannot import a .njs extension, so copy
// to a temporary .mjs first:
//   tmp=$(mktemp -d) && cp scripts/bbc-proxy-client-key.njs "$tmp/k.mjs" \
//     && node --input-type=module -e \"import bbc from 'file://$tmp/k.mjs'; process.exit(bbc.self_test())\"

var FALLBACK_KEY = "unparsable";

function key(r) {
    return client_key(r.variables.remote_addr);
}

function client_key(addr) {
    var s = (addr || "").trim();
    if (s.charAt(0) === "[") {
        var end = s.indexOf("]");
        if (end > 0) {
            s = s.substring(1, end);
        }
    }
    var pct = s.indexOf("%");
    if (pct >= 0) {
        s = s.substring(0, pct);
    }
    if (s === "") {
        return FALLBACK_KEY;
    }
    if (s.indexOf(":") < 0) {
        // IPv4: validated like Python's ipaddress (four decimal octets 0..255, no
        // leading zeros), so every parse failure uses the shared key (HoS E6-b).
        return valid_ipv4(s) ? s : FALLBACK_KEY;
    }
    var words = expand_ipv6(s);
    if (words === null) {
        return FALLBACK_KEY;
    }
    // IPv4-mapped: ::ffff:x.x.x.x → words 0:0:0:0:0:ffff:hi:lo
    if (
        words[0] === 0 && words[1] === 0 && words[2] === 0 &&
        words[3] === 0 && words[4] === 0 && words[5] === 0xffff
    ) {
        var hi = words[6], lo = words[7];
        return ((hi >> 8) & 0xff) + "." + (hi & 0xff) + "." +
            ((lo >> 8) & 0xff) + "." + (lo & 0xff);
    }
    return pad4(words[0]) + ":" + pad4(words[1]) + ":" +
        pad4(words[2]) + ":" + pad4(words[3]);
}

function valid_ipv4(s) {
    var d = s.split(".");
    if (d.length !== 4) {
        return false;
    }
    for (var i = 0; i < 4; i++) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(d[i]) || Number(d[i]) > 255) {
            return false;
        }
    }
    return true;
}

function pad4(w) {
    var h = w.toString(16);
    while (h.length < 4) {
        h = "0" + h;
    }
    return h;
}

function expand_ipv6(s) {
    var dotted = s.lastIndexOf(".");
    var tail = [];
    if (dotted >= 0) {
        var cut = s.lastIndexOf(":");
        if (cut < 0) {
            return null;
        }
        var dec = s.substring(cut + 1).split(".");
        if (dec.length !== 4) {
            return null;
        }
        var a = [0, 0, 0, 0];
        for (var i = 0; i < 4; i++) {
            // Reject empty and non-decimal tokens (Number("01") === 1).
            if (!/^(0|[1-9][0-9]*)$/.test(dec[i])) {
                return null;
            }
            var n = Number(dec[i]);
            if (n !== n || n < 0 || n > 255) {
                return null;
            }
            a[i] = n;
        }
        tail = [(a[0] << 8) | a[1], (a[2] << 8) | a[3]];
        s = s.substring(0, cut);
        // E6-a: ngx_inet6_ntop emits ::a.b.c.d (zero run of length 6). The
        // dotted cut consumes the second colon of "::", leaving a single ":".
        // Treat that leftover ":" (or an empty prefix) as "::". A trailing
        // or leading colon without "::" is the same truncated compression
        // (`2001:192.0.2.1` is not this case; `2001::192.0.2.1` already has
        // "::"; `2001:` + dotted becomes `2001:`).
        if (s.indexOf("::") < 0) {
            if (s === ":" || s === "") {
                s = "::";
            } else if (s.charAt(s.length - 1) === ":") {
                s = s + ":";
            } else if (s.charAt(0) === ":") {
                s = ":" + s;
            }
        }
    }
    var parts;
    var z = s.indexOf("::");
    if (z >= 0) {
        if (s.indexOf("::", z + 2) >= 0) {
            return null;
        }
        var left = s.substring(0, z);
        var right = s.substring(z + 2);
        var l = left === "" ? [] : left.split(":");
        var r = right === "" ? [] : right.split(":");
        var need = 8 - tail.length - l.length - r.length;
        if (need < 0) {
            return null;
        }
        parts = l.concat(zeros(need), r);
    } else {
        parts = s === "" ? [] : s.split(":");
    }
    parts = parts.concat(tail.map(function (w) { return w.toString(16); }));
    if (parts.length !== 8) {
        return null;
    }
    var words = [];
    for (var j = 0; j < 8; j++) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(parts[j])) {
            return null;
        }
        words.push(parseInt(parts[j], 16));
    }
    return words;
}

function zeros(n) {
    var a = [];
    for (var i = 0; i < n; i++) {
        a.push("0");
    }
    return a;
}

function self_test() {
    var cases = {
        "192.0.2.1": "192.0.2.1",
        "10.0.0.1": "10.0.0.1",
        "2001:db8::1": "2001:0db8:0000:0000",
        "2001:db8:0:0:1::2": "2001:0db8:0000:0000",
        "2001:db8:1::2": "2001:0db8:0001:0000",
        "2001:db8:1:2:3:4:5:6": "2001:0db8:0001:0002",
        "2001:db8:1:2::3": "2001:0db8:0001:0002",
        "2001::1:2:3:4:5": "2001:0000:0000:0001",
        "2600:1f18::1": "2600:1f18:0000:0000",
        "2a00:1450::1": "2a00:1450:0000:0000",
        "::1": "0000:0000:0000:0000",
        "::": "0000:0000:0000:0000",
        "fe80::1": "fe80:0000:0000:0000",
        "[2001:db8::1]": "2001:0db8:0000:0000",
        "2001:DB8::1": "2001:0db8:0000:0000",
        "fe80::1%eth0": "fe80:0000:0000:0000",
        "[fe80::1%eth0]": "fe80:0000:0000:0000",
        "::ffff:192.0.2.1": "192.0.2.1",
        "::ffff:c000:201": "192.0.2.1",
        "::FFFF:192.0.2.1": "192.0.2.1",
        "2600:1700:1c0:abc0::1": "2600:1700:01c0:abc0",
        // E6-a: IPv4-compatible (ngx_inet6_ntop may emit this).
        "::192.0.2.1": "0000:0000:0000:0000",
        "0:0:0:0:0:0:192.0.2.1": "0000:0000:0000:0000",
        "::127.0.0.1": "0000:0000:0000:0000",
        "2001::192.0.2.1": "2001:0000:0000:0000"
    };
    var failed = 0;
    var addr;
    for (addr in cases) {
        var got = client_key(addr);
        if (got !== cases[addr]) {
            // eslint-disable-next-line no-console
            console.error("FAIL " + addr + ": got " + got + ", want " + cases[addr]);
            failed++;
        }
    }
    var bad = [
        "not-an-ip-but-has:colon",
        "2001:db8::1::2",
        "gggg::1",
        "2001:db80000::1",
        "2001:db8:1:2:3:4:5:6:7",
        "2001:db8::1/64",
        "::192.0.2.01",
        "",
        // E6-b: colon-less junk and malformed IPv4 use the shared key too.
        "not-an-ip",
        "192.0.2.01",
        "192.0.2.256",
        "192.0.2",
        "192.0.2.1.5",
        "1e3.0.0.1",
        "192.0.2.-1"
    ];
    var i;
    for (i = 0; i < bad.length; i++) {
        var fb = client_key(bad[i]);
        if (fb !== FALLBACK_KEY) {
            // eslint-disable-next-line no-console
            console.error("FAIL fallback " + JSON.stringify(bad[i]) + ": got " + fb);
            failed++;
        }
    }
    // Must not echo the raw string on failure (the pre-fix behaviour).
    if (client_key("::not-an-ip") === "::not-an-ip") {
        // eslint-disable-next-line no-console
        console.error("FAIL echoed raw string");
        failed++;
    }
    if (failed) {
        return 1;
    }
    // eslint-disable-next-line no-console
    console.log("ok (" + Object.keys(cases).length + " cases + fallback)");
    return 0;
}

export default { key, client_key, self_test, FALLBACK_KEY };
