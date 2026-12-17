// Nostr events and filters (NIP-01), read straight off a parsed JSON tree.
import std;
import json;
import crypto;

// An event's fields, as views into the JSON document they were parsed from.
struct Event {
    id: const u8[:],
    pubkey: const u8[:],
    created_at: i64,
    kind: i64,
    tags: json::Node?,
    content: const u8[:],
    sig: const u8[:],
}

fn is_arr(n: json::Node&) -> bool { match n.val { Arr => true, _ => false } }
fn is_obj(n: json::Node&) -> bool { match n.val { Obj => true, _ => false } }
fn is_str(n: json::Node&) -> bool { match n.val { Str => true, _ => false } }
fn is_int(n: json::Node&) -> bool { match n.val { Int => true, _ => false } }

fn child_count(n: json::Node&) -> i64 {
    match n.val { Arr a => a.count, Obj o => o.count, _ => 0 }
}

// The i-th element of an array (null past the end).
fn nth(n: json::Node&, i: i64) -> json::Node? {
    var c = n.first;
    var k = 0;
    while c {
        if k == i { return c; }
        k++;
        c .= c.next;
    }
    return null;
}

fn str_of(n: json::Node?) -> const u8[:] {
    let s, ok = json::as_string(n);
    return if ok { s } else { "" };
}

// The ways an event id is computed in the wild differ only in which control
// characters a string escapes:
//   0: NIP-01's text: \b \f \n \r \t escaped, other control characters raw;
//   1: JSON.stringify (and the old go-nostr): also \u00XX for the rest;
//   2: current go-nostr and nak: only \n \r \t.
// Mode 1 is the one that always gives valid JSON, so it is used for output.
let ESC_NIP01 = 0;
let ESC_JSON = 1;
let ESC_MINIMAL = 2;

fn format_escaped(out: u8[>..]&, s: u8[:], mode: i64) {
    let digits = "0123456789abcdef";
    out.push('"');
    for c in s {
        if c == '"' { out.append("\\\""); }
        else if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == 0x08 && mode != ESC_MINIMAL { out.append("\\b"); }
        else if c == 0x0c && mode != ESC_MINIMAL { out.append("\\f"); }
        else if c < 0x20 && mode == ESC_JSON {
            out.append("\\u00");
            out.push(digits[(c >> 4) as i64]);
            out.push(digits[(c & 15) as i64]);
        }
        else { out.push(c); }
    }
    out.push('"');
}

fn format_tags(out: u8[>..]&, tags: json::Node?, mode: i64) {
    out.push('[');
    if tags {
        var first = true;
        json::each(tags) { tag =>
            if !first { out.push(','); }
            first = false;
            out.push('[');
            var f2 = true;
            json::each(tag) { v =>
                if !f2 { out.push(','); }
                f2 = false;
                format_escaped(out, str_of(v), mode);
            };
            out.push(']');
        };
    }
    out.push(']');
}

// [0,pubkey,created_at,kind,tags,content]: the text an event id hashes.
fn format_commitment(out: u8[>..]&, ev: Event, mode: i64) {
    out.append("[0,");
    format_escaped(out, ev.pubkey, mode);
    format(out, ",", ev.created_at, ",", ev.kind, ",");
    format_tags(out, ev.tags, mode);
    out.push(',');
    format_escaped(out, ev.content, mode);
    out.push(']');
}

// The event as stored and sent: a canonical object with valid JSON escapes.
fn format_event(out: u8[>..]&, ev: Event) {
    out.append("{\"id\":");
    format_escaped(out, ev.id, ESC_JSON);
    out.append(",\"pubkey\":");
    format_escaped(out, ev.pubkey, ESC_JSON);
    format(out, ",\"created_at\":", ev.created_at, ",\"kind\":", ev.kind, ",\"tags\":");
    format_tags(out, ev.tags, ESC_JSON);
    out.append(",\"content\":");
    format_escaped(out, ev.content, ESC_JSON);
    out.append(",\"sig\":");
    format_escaped(out, ev.sig, ESC_JSON);
    out.push('}');
}

// Read an event object. On failure the message says why.
fn parse_event(n: json::Node&) -> Event, const u8[:] {
    var ev = Event { id: "", pubkey: "", created_at: 0, kind: 0, tags: null, content: "", sig: "" };
    guard is_obj(n) else { return ev, "invalid: event must be an object"; }
    let id = json::member(n, "id");
    let pk = json::member(n, "pubkey");
    let ca = json::member(n, "created_at");
    let kd = json::member(n, "kind");
    let tg = json::member(n, "tags");
    let ct = json::member(n, "content");
    let sg = json::member(n, "sig");
    guard id && is_str(id) else { return ev, "invalid: missing or malformed id"; }
    ev.id = str_of(id);
    guard pk && is_str(pk) else { return ev, "invalid: missing or malformed pubkey"; }
    ev.pubkey = str_of(pk);
    guard sg && is_str(sg) else { return ev, "invalid: missing or malformed sig"; }
    ev.sig = str_of(sg);
    guard ct && is_str(ct) else { return ev, "invalid: missing or malformed content"; }
    ev.content = str_of(ct);
    guard ca && is_int(ca) else { return ev, "invalid: created_at must be an integer"; }
    let created, _c = json::as_i64(ca);
    ev.created_at = created;
    guard kd && is_int(kd) else { return ev, "invalid: kind must be an integer"; }
    let kind, _k = json::as_i64(kd);
    guard kind >= 0 && kind <= 65535 else { return ev, "invalid: kind out of range"; }
    ev.kind = kind;
    guard tg && is_arr(tg) else { return ev, "invalid: tags must be an array"; }
    var tags_ok = true;
    json::each(tg) { t =>
        if !is_arr(t) { tags_ok = false; }
        else { json::each(t) { v => if !is_str(v) { tags_ok = false; } }; }
    };
    guard tags_ok else { return ev, "invalid: tags must be arrays of strings"; }
    ev.tags .= tg;
    guard is_lower_hex(ev.id, 32) else { return ev, "invalid: id must be 64 lowercase hex characters"; }
    guard is_lower_hex(ev.pubkey, 32) else { return ev, "invalid: pubkey must be 64 lowercase hex characters"; }
    guard is_lower_hex(ev.sig, 64) else { return ev, "invalid: sig must be 128 lowercase hex characters"; }
    return ev, "";
}

extern fn gn_schnorr_verify(sig: const u8[:], msg: const u8[:], pubkey: const u8[:]) -> bool;

// The id must be the hash of the commitment (in any of the escape modes),
// and the signature must verify against it.
fn verify_event(ev: Event) -> const u8[:] {
    var want: u8[32] = [0; 32];
    decode_hex(ev.id, want);
    var id_ok = false;
    for mode in 3 {
        if !id_ok {
            var text: u8[>..] = [];
            format_commitment(text, ev, mode);
            if sha256(text) == want { id_ok = true; }
        }
    }
    guard id_ok else { return "invalid: event id does not match"; }
    var sig: u8[64] = [0; 64];
    var pub: u8[32] = [0; 32];
    decode_hex(ev.sig, sig);
    decode_hex(ev.pubkey, pub);
    guard gn_schnorr_verify(sig, want, pub) else { return "invalid: signature verification failed"; }
    return "";
}

let KIND_REGULAR = 0;
let KIND_REPLACEABLE = 1;
let KIND_EPHEMERAL = 2;
let KIND_ADDRESSABLE = 3;

fn classify(kind: i64) -> i64 {
    if kind == 0 || kind == 3 || (kind >= 10000 && kind < 20000) { return KIND_REPLACEABLE; }
    if kind >= 20000 && kind < 30000 { return KIND_EPHEMERAL; }
    if kind >= 30000 && kind < 40000 { return KIND_ADDRESSABLE; }
    return KIND_REGULAR;
}

// The value of the first tag named `name`, and whether there is one.
fn tag_value(ev: Event, name: u8[:]) -> const u8[:], bool {
    let tags = ev.tags;
    guard tags else { return "", false; }
    var c = tags.first;
    while c {
        let t .= c;
        if child_count(t) >= 1 && str_of(nth(t, 0)) == name {
            if child_count(t) >= 2 { return str_of(nth(t, 1)), true; }
            return "", true;
        }
        c .= c.next;
    }
    return "", false;
}

fn has_tag(ev: Event, name: u8[:]) -> bool {
    let _v, found = tag_value(ev, name);
    return found;
}

fn d_tag(ev: Event) -> const u8[:] {
    let v, _ok = tag_value(ev, "d");
    return v;
}

// NIP-40: the expiration timestamp, if the event has a valid one.
fn expiration(ev: Event) -> i64, bool {
    let v, found = tag_value(ev, "expiration");
    guard found else { return 0, false; }
    let n, ok = parse_int(v);
    return n, ok;
}

fn has_nul(ev: Event) -> bool {
    if find(ev.content, "\0") >= 0 { return true; }
    let tags = ev.tags;
    guard tags else { return false; }
    var bad = false;
    json::each(tags) { t => json::each(t) { v => if find(str_of(v), "\0") >= 0 { bad = true; } }; };
    return bad;
}

// Each single-letter tag as "name:value", for the tag index.
fn each_indexed_tag<F>(ev: Event) {
    let tags = ev.tags;
    guard tags else { return; }
    json::each(tags) { t =>
        if child_count(t) >= 2 {
            let name = str_of(nth(t, 0));
            if name.len == 1 && ascii::is_alpha(name[0]) { F(name, str_of(nth(t, 1))); }
        }
    };
}

// ---- filters ----

fn str_in(list: json::Node&, s: u8[:]) -> bool {
    var found = false;
    json::each(list) { v => if str_of(v) == s { found = true; } };
    return found;
}

fn int_in(list: json::Node&, x: i64) -> bool {
    var found = false;
    json::each(list) { v =>
        let n, ok = json::as_i64(v);
        if ok && n == x { found = true; }
    };
    return found;
}

fn is_tag_key(key: u8[:]) -> bool {
    key.len == 2 && key[0] == '#' && ascii::is_alpha(key[1])
}

// Check a filter's shape. Unknown members are ignored.
fn check_filter(f: json::Node&) -> const u8[:] {
    guard is_obj(f) else { return "invalid: filter must be an object"; }
    var err: const u8[:] = "";
    json::each(f) { m =>
        if err.len == 0 {
            if m.key == "ids" || m.key == "authors" {
                if !is_arr(m) { err = "invalid: ids and authors must be arrays"; }
                else { json::each(m) { v => if !is_str(v) || !is_lower_hex(str_of(v), 32) { err = "invalid: ids and authors must be 64 lowercase hex characters"; } }; }
            } else if m.key == "kinds" {
                if !is_arr(m) { err = "invalid: kinds must be an array"; }
                else { json::each(m) { v => if !is_int(v) { err = "invalid: kinds must be integers"; } }; }
            } else if m.key == "since" || m.key == "until" || m.key == "limit" {
                if !is_int(m) { err = "invalid: since, until and limit must be integers"; }
            } else if is_tag_key(m.key) {
                if !is_arr(m) { err = "invalid: tag filters must be arrays"; }
                else { json::each(m) { v => if !is_str(v) { err = "invalid: tag filter values must be strings"; } }; }
            }
        }
    };
    return err;
}

fn event_has_tag_value(ev: Event, name: u8, values: json::Node&) -> bool {
    let tags = ev.tags;
    guard tags else { return false; }
    var found = false;
    json::each(tags) { t =>
        if !found && child_count(t) >= 2 {
            let n = str_of(nth(t, 0));
            if n.len == 1 && n[0] == name && str_in(values, str_of(nth(t, 1))) { found = true; }
        }
    };
    return found;
}

fn filter_matches(f: json::Node&, ev: Event) -> bool {
    var ok = true;
    json::each(f) { m =>
        if ok {
            if m.key == "ids" { ok = str_in(m, ev.id); }
            else if m.key == "authors" { ok = str_in(m, ev.pubkey); }
            else if m.key == "kinds" { ok = int_in(m, ev.kind); }
            else if m.key == "since" { let v, _s = json::as_i64(m); ok = ev.created_at >= v; }
            else if m.key == "until" { let v, _u = json::as_i64(m); ok = ev.created_at <= v; }
            else if is_tag_key(m.key) { ok = event_has_tag_value(ev, m.key[1], m); }
        }
    };
    return ok;
}

fn filter_limit(f: json::Node&, default_limit: i64, max_limit: i64) -> i64 {
    let v, ok = json::as_i64(json::member(f, "limit"));
    guard ok else { return default_limit; }
    return clamp(v, 0, max_limit);
}

fn tag_count(ev: Event) -> i64 {
    let tags = ev.tags;
    guard tags else { return 0; }
    return child_count(tags);
}

// ---- gift wraps (NIP-59) and authentication (NIP-42) ----

fn is_gift_wrap_kind(kind: i64) -> bool { kind == 1059 || kind == 21059 }

// Whether a filter could match a gift wrap: it names no kinds, or a gift
// wrap kind among them.
fn filter_may_match_gift_wrap(f: json::Node&) -> bool {
    let kinds = json::member(f, "kinds");
    guard kinds else { return true; }
    return int_in(kinds, 1059) || int_in(kinds, 21059);
}

// Whether pk is one of the 64-character pubkeys packed back to back in list.
fn pubkey_in(list: u8[:], pk: u8[:]) -> bool {
    guard pk.len == 64 else { return false; }
    var i = 0;
    while i + 64 <= list.len {
        if list[i..i + 64] == pk { return true; }
        i += 64;
    }
    return false;
}

// Gift wraps go only to a connection authenticated as one of their recipients
// (`authed` packs its pubkeys); every other event goes to anyone.
fn gift_wrap_visible(ev: Event, authed: u8[:]) -> bool {
    guard is_gift_wrap_kind(ev.kind) else { return true; }
    let tags = ev.tags;
    guard tags else { return false; }
    var ok = false;
    json::each(tags) { t =>
        if !ok && child_count(t) >= 2 && str_of(nth(t, 0)) == "p" && pubkey_in(authed, str_of(nth(t, 1))) { ok = true; }
    };
    return ok;
}

// The host of a URL or Host header, lowercased, without scheme, port or path.
fn host_of(out: u8[>..]&, s: u8[:]) {
    var i = 0;
    let p = find(s, "://");
    if p >= 0 { i = p + 3; }
    var end = i;
    if end < s.len && s[end] == '[' {
        while end < s.len && s[end] != ']' { end++; }
        if end < s.len { end++; }
    } else {
        while end < s.len && s[end] != '/' && s[end] != '?' && s[end] != '#' && s[end] != ':' { end++; }
    }
    out.append(s[i..end]);
    to_lower(out);
}

// A `relay` tag names this relay when its host is the expected one (from
// RELAY_URL or the Host header); scheme, port and path are not compared.
fn relay_url_matches(url: u8[:], expected: u8[:]) -> bool {
    var a: u8[>..] = [];
    var b: u8[>..] = [];
    host_of(a, url);
    host_of(b, expected);
    return a.len > 0 && a == b;
}

let AUTH_WINDOW = 600;

// NIP-42: check a kind 22242 event against the connection's challenge.
fn check_auth_event(ev: Event, challenge: u8[:], expected_relay: u8[:], now: i64) -> const u8[:] {
    guard ev.kind == 22242 else { return "invalid: auth event must be kind 22242"; }
    guard ev.created_at >= now - AUTH_WINDOW && ev.created_at <= now + AUTH_WINDOW else {
        return "invalid: auth event created_at is out of range";
    }
    var challenge_ok = false;
    var relay_ok = false;
    let tags = ev.tags;
    if tags {
        json::each(tags) { t =>
            if child_count(t) >= 2 {
                let name = str_of(nth(t, 0));
                let value = str_of(nth(t, 1));
                if name == "challenge" && challenge.len > 0 && value == challenge { challenge_ok = true; }
                if name == "relay" && relay_url_matches(value, expected_relay) { relay_ok = true; }
            }
        };
    }
    guard challenge_ok else { return "invalid: auth challenge does not match"; }
    guard relay_ok else { return "invalid: auth relay does not match"; }
    return verify_event(ev);
}

// ---- HTTP headers and logging ----

// The value of a header in a request head; `name` must be lowercase.
fn header_value(head: u8[:], name: u8[:]) -> const u8[:] {
    var result: const u8[:] = "";
    each_split(head, "\r\n") { line =>
        let k, v, ok = split_once(line, ':');
        if ok && k.len == name.len {
            var same = true;
            for c, i in k {
                var a = c;
                if a >= 'A' && a <= 'Z' { a += 32; }
                if a != name[i] { same = false; }
            }
            if same { result = trim(v); }
        }
    };
    return result;
}

// The client's address behind proxies: CF-Connecting-IP, else the first
// entry of X-Forwarded-For, else X-Real-IP, else the socket peer.
fn client_ip(head: u8[:], peer: u8[:]) -> const u8[:] {
    let cf = header_value(head, "cf-connecting-ip");
    if cf.len > 0 { return cf; }
    let xff = header_value(head, "x-forwarded-for");
    if xff.len > 0 {
        let comma = find(xff, ",");
        let ip = trim(if comma >= 0 { xff[..comma] } else { xff });
        if ip.len > 0 { return ip; }
    }
    let real = header_value(head, "x-real-ip");
    if real.len > 0 { return real; }
    return peer;
}

// At most `limit` bytes of `text` for a log line, not splitting a UTF-8
// character; the bool says whether anything was cut off.
fn clip_for_log(text: u8[:], limit: i64) -> const u8[:], bool {
    if text.len <= limit { return text, false; }
    var n = limit;
    while n > 0 && (text[n] & 0xc0) == 0x80 { n--; }
    return text[..n], true;
}
