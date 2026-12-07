// Canonical per-client key for nginx njs in front of bbc-node.
// Same rules as scripts/bbc-proxy-client-key.py (the CI-tested reference):
// IPv4 as written; IPv6 masked to /64 as four zero-padded hextets; IPv4-mapped
// IPv6 keyed as IPv4. Do not regex $remote_addr (HoS E5-a).
//
// nginx:
//   js_import bbc from /path/to/bbc-proxy-client-key.njs;
//   js_set $bbc_client bbc.key;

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
    if (s.indexOf(":") < 0) {
        return s; // IPv4
    }
    var words = expand_ipv6(s);
    if (words === null) {
        return s;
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
            var n = Number(dec[i]);
            if (n !== n || n < 0 || n > 255) {
                return null;
            }
            a[i] = n;
        }
        tail = [(a[0] << 8) | a[1], (a[2] << 8) | a[3]];
        s = s.substring(0, cut);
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

export default { key, client_key };
