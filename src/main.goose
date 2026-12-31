// goose-nostr-relay: a Nostr relay in Goose.
//
// One thread runs a poll() loop over every connection. Connection state lives
// in a fixed table of inline buffers; each subscription keeps its REQ message
// in a slice pool and re-reads its filters when an event arrives.
import std;
import os;
import json;
import base64;
import slice_pool;
import dictionary;
import crypto;
import nostr;
import store;

let VERSION = "0.1.0";
let SOFTWARE = "https://github.com/mattn/goose-nostr-relay";

let MAX_CONN = 256;
let MAX_MESSAGE = 262144;
let MAX_SUBSCRIPTIONS = 20;
let MAX_FILTERS = 32;
let MAX_LIMIT = 500;
let DEFAULT_LIMIT = 500;
let MAX_EVENT_TAGS = 2000;
let MAX_CONTENT_LENGTH = 102400;
let CREATED_AT_UPPER_LIMIT = 900;
let MAX_SUBID_LENGTH = 64;
let MAX_HTTP_HEADER = 16384;
let MAX_LOG_MESSAGE = 1024;
let PAGE_STALL_SECONDS = 15;

extern fn gn_listen(port: i32) -> i32;
extern fn gn_accept(lfd: i32) -> i32;
extern fn gn_poll(fds: PollFd[:], timeout_ms: i32) -> i32;
extern fn gn_recv(fd: i32, buf: u8[:]) -> i64;
extern fn gn_send(fd: i32, data: const u8[:]) -> bool;
extern fn gn_send_some(fd: i32, data: const u8[:]) -> i64;
extern fn gn_close(fd: i32);
extern fn gn_random(buf: u8[:]) -> bool;
extern fn gn_peer(fd: i32, buf: u8[:]) -> i64;

struct PollFd { fd: i32, events: i16, revents: i16 }
let POLLIN: i16 = 1;
let POLLOUT: i16 = 4;

// A run of bytes in `bufs`: where it starts, how much is used, how much is
// reserved. Buffers grow on demand, so an idle connection holds almost nothing.
struct Buf { at: i64, len: i64, cap: i64 }

struct Conn {
    used: bool,
    fd: i32,
    ws: bool,            // past the HTTP upgrade
    dead: bool,          // to be closed at the end of this loop turn
    page: i64,           // the file of `pages` being sent, or -1
    sent: i64,           // how much of it went out
    sent_at: i64,        // when some of it last did
    frag_op: u8,         // opcode of the fragmented message being assembled
    inb: Buf,            // bytes read but not yet handled
    frg: Buf,            // a fragmented message so far
    challenge: u8[..32], // NIP-42
    host: u8[..256],     // the Host header, for the AUTH relay tag
    ip: u8[..64],        // the client's address, for the log
    authed: u8[..512],   // authenticated pubkeys, 64 hex characters each
}

struct Sub {
    used: bool,
    conn: i64,
    id: u8[..64],
    at: i64,             // the REQ message, in `reqs`
    len: i64,
}

// A file of the web page: where its complete HTTP response is in `page_data`.
// These are too large to wait for, so they go out piecemeal from the main loop.
struct Page { path: u8[..32], at: i64, len: i64 }

var pages: Page[>..] = [];
var page_data: u8[>..] = [];
var conns: Conn[256];
var subs: Sub[5120];
var reqs = slice_pool<u8> {};
var bufs = slice_pool<u8> {};
var relay_info: u8[>..] = [];
var relay_url: u8[>..] = [];

let BUF_MIN = 4096;
let BUF_IDLE_MAX = 65536;

fn view(b: Buf&) -> u8[:] { bufs.items[b.at..b.at + b.len] }

fn buf_reserve(b: Buf&, need: i64, limit: i64) -> bool {
    if need <= b.cap { return true; }
    if need > limit { return false; }
    var cap = max(b.cap * 2, BUF_MIN);
    while cap < need { cap *= 2; }
    cap = min(cap, limit);
    let run = if b.cap == 0 { bufs.alloc_slice(cap) } else { bufs.realloc_slice(bufs.items[b.at..b.at + b.cap], cap) };
    b.at = bufs.items.range_index(run);
    b.cap = cap;
    return true;
}

fn buf_append(b: Buf&, data: u8[:], limit: i64) -> bool {
    guard buf_reserve(b, b.len + data.len, limit) else { return false; }
    bufs.items[b.at + b.len..b.at + b.len + data.len].move_from(data);
    b.len += data.len;
    return true;
}

fn buf_free(b: Buf&) {
    if b.cap > 0 { bufs.free_slice(bufs.items[b.at..b.at + b.cap]); }
    b.at = 0;
    b.len = 0;
    b.cap = 0;
}

// Give back a large buffer once it is empty again.
fn buf_settle(b: Buf&) {
    if b.len == 0 && b.cap > BUF_IDLE_MAX { buf_free(b); }
}

fn now() -> i64 { time() as i64 }

fn log(msg: u8[:]) { print(msg); }

// Log what was sent back when it turns the client down.
fn log_sent(ci: i64, msg: u8[:]) { print("[", conns[ci].ip, "] Sent: ", msg); }

// ---- WebSocket output ----

fn ws_send(ci: i64, opcode: u8, payload: u8[:]) {
    let c .= conns[ci];
    if c.dead { return; }
    var frame: u8[>..] = [];
    frame.push(0x80 | opcode);
    if payload.len < 126 {
        frame.push(payload.len as! u8);
    } else if payload.len < 65536 {
        frame.push(126);
        frame.push((payload.len >> 8) as! u8);
        frame.push((payload.len & 0xff) as! u8);
    } else {
        frame.push(127);
        for i in 8 { frame.push(((payload.len >> ((7 - i) * 8)) & 0xff) as! u8); }
    }
    frame.append(payload);
    if !gn_send(c.fd, frame) { c.dead = true; }
}

fn send_text(ci: i64, text: u8[:]) { ws_send(ci, 1, text); }

fn send_notice(ci: i64, msg: u8[:]) {
    var out: u8[>..] = [];
    out.append("[\"NOTICE\",");
    format_escaped(out, msg, ESC_JSON);
    out.push(']');
    log_sent(ci, out);
    send_text(ci, out);
}

fn send_ok(ci: i64, id: u8[:], accepted: bool, msg: u8[:]) {
    var out: u8[>..] = [];
    out.append("[\"OK\",");
    format_escaped(out, id, ESC_JSON);
    out.append(if accepted { ",true," } else { ",false," });
    format_escaped(out, msg, ESC_JSON);
    out.push(']');
    if !accepted { log_sent(ci, out); }
    send_text(ci, out);
}

fn send_closed(ci: i64, sub_id: u8[:], msg: u8[:]) {
    var out: u8[>..] = [];
    out.append("[\"CLOSED\",");
    format_escaped(out, sub_id, ESC_JSON);
    out.push(',');
    format_escaped(out, msg, ESC_JSON);
    out.push(']');
    log_sent(ci, out);
    send_text(ci, out);
}

fn send_event(ci: i64, sub_id: u8[:], raw: u8[:]) {
    var out: u8[>..] = [];
    out.append("[\"EVENT\",");
    format_escaped(out, sub_id, ESC_JSON);
    out.push(',');
    out.append(raw);
    out.push(']');
    send_text(ci, out);
}

// ---- subscriptions ----

fn find_sub(ci: i64, id: u8[:]) -> i64 {
    for s, i in subs {
        if s.used && s.conn == ci && s.id == id { return i; }
    }
    return -1;
}

fn sub_count(ci: i64) -> i64 {
    var n = 0;
    for s in subs { if s.used && s.conn == ci { n++; } }
    return n;
}

fn remove_sub(i: i64) {
    let s .= subs[i];
    reqs.free_slice(reqs.items[s.at..s.at + s.len]);
    s.used = false;
    s.id.clear();
}

fn add_sub(ci: i64, id: u8[:], text: u8[:]) -> bool {
    var slot = -1;
    for s, i in subs { if slot < 0 && !s.used { slot = i; } }
    guard slot >= 0 else { return false; }
    let run = reqs.alloc_copy(text);
    let s .= subs[slot];
    s.used = true;
    s.conn = ci;
    s.id.clear();
    s.id.append(id);
    s.at = reqs.items.range_index(run);
    s.len = run.len;
    return true;
}

// Deliver an accepted event to every live subscription that matches it.
fn broadcast(ev: Event, raw: u8[:]) {
    for s, i in subs {
        if s.used && !conns[s.conn].dead && gift_wrap_visible(ev, conns[s.conn].authed) {
            var doc: json::Node[>..] = [];
            var decoded: u8[>..] = [];
            let root, _err = json::parse(reqs.items[s.at..s.at + s.len], doc, decoded);
            if root {
                var k = 0;
                var hit = false;
                json::each(root) { f =>
                    if k >= 2 && !hit && filter_matches(f, ev) { hit = true; }
                    k++;
                };
                if hit { send_event(s.conn, s.id, raw); }
            }
        }
    }
}

// ---- Nostr messages ----

fn sub_id_ok(ci: i64, n: json::Node?) -> bool {
    guard n && is_str(n) else {
        send_notice(ci, "error: subscription id must be a string");
        return false;
    }
    let id = str_of(n);
    guard id.len > 0 && id.len <= MAX_SUBID_LENGTH else {
        send_closed(ci, id, "error: invalid subscription id");
        return false;
    }
    return true;
}

// Check the filters of a REQ or COUNT (elements 2 and on).
fn check_filters(msg: json::Node&) -> const u8[:] {
    let n = child_count(msg) - 2;
    guard n >= 1 else { return "error: at least one filter is required"; }
    guard n <= MAX_FILTERS else { return "error: too many filters"; }
    var err: const u8[:] = "";
    var k = 0;
    json::each(msg) { f =>
        if k >= 2 && err.len == 0 { err = check_filter(f); }
        k++;
    };
    return err;
}

fn handle_req(ci: i64, msg: json::Node&, text: u8[:]) {
    let id = str_of(nth(msg, 1));
    let existing = find_sub(ci, id);
    if existing < 0 && sub_count(ci) >= MAX_SUBSCRIPTIONS {
        send_closed(ci, id, "error: too many subscriptions");
        return;
    }
    let err = check_filters(msg);
    if err.len > 0 {
        if existing >= 0 { remove_sub(existing); }
        send_closed(ci, id, err);
        return;
    }
    let ts = now();
    var seen = dictionary<u8[..64], bool> {};
    var failed: u8[>..] = [];
    var k = 0;
    json::each(msg) { f =>
        if k >= 2 && failed.len == 0 {
            let limit = filter_limit(f, DEFAULT_LIMIT, MAX_LIMIT);
            if limit > 0 {
                let e = db_query(f, ts, limit, conns[ci].authed) { raw =>
                    // Stored events start with {"id":"<64 hex>".
                    var key: u8[..64] = [];
                    if raw.len > 71 { key.append(raw[7..71]); }
                    if seen.insert(key, true) { send_event(ci, id, raw); }
                };
                failed.append(e);
            }
        }
        k++;
    };
    if failed.len > 0 {
        if existing >= 0 { remove_sub(existing); }
        send_closed(ci, id, failed);
        return;
    }
    var eose: u8[>..] = [];
    eose.append("[\"EOSE\",");
    format_escaped(eose, id, ESC_JSON);
    eose.push(']');
    send_text(ci, eose);
    if existing >= 0 { remove_sub(existing); }
    if !add_sub(ci, id, text) { send_closed(ci, id, "error: the relay has too many subscriptions"); }
}

fn handle_count(ci: i64, msg: json::Node&) {
    let id = str_of(nth(msg, 1));
    let err = check_filters(msg);
    if err.len > 0 { send_closed(ci, id, err); return; }
    let n, e = db_count(msg, 2, now(), conns[ci].authed);
    if e.len > 0 { send_closed(ci, id, e); return; }
    var out: u8[>..] = [];
    out.append("[\"COUNT\",");
    format_escaped(out, id, ESC_JSON);
    format(out, ",{\"count\":", n, "}]");
    send_text(ci, out);
}

// Decide on an event; returns the OK message and whether it was accepted.
fn accept_event(ci: i64, ev: Event) -> u8[>..], bool {
    let ts = now();
    if tag_count(ev) > MAX_EVENT_TAGS { return str("invalid: too many tags"), false; }
    if ev.content.len > MAX_CONTENT_LENGTH { return str("invalid: content too long"), false; }
    if ev.created_at > ts + CREATED_AT_UPPER_LIMIT {
        return str("invalid: created_at is too far in the future"), false;
    }
    let verr = verify_event(ev);
    if verr.len > 0 { return str(verr), false; }
    let exp, has_exp = expiration(ev);
    if has_exp && exp <= ts { return str("invalid: event has expired"), false; }
    // NIP-70: only the author, authenticated with NIP-42, may publish it.
    if has_tag(ev, "-") && !pubkey_in(conns[ci].authed, ev.pubkey) {
        return str("auth-required: this event may only be published by its author"), false;
    }
    var raw: u8[>..] = [];
    format_event(raw, ev);
    if classify(ev.kind) == KIND_EPHEMERAL {
        broadcast(ev, raw);
        return [], true;
    }
    // PostgreSQL text cannot hold NUL.
    if has_nul(ev) { return str("invalid: event must not contain NUL characters"), false; }
    let result, err = db_save(ev, raw);
    if err.len > 0 { return copy(err), false; }
    if result == DUPLICATE { return str("duplicate: already have this event"), true; }
    if result == HAVE_NEWER { return str("duplicate: have a newer event"), false; }
    if result == ALREADY_DELETED { return str("blocked: event was deleted by its author"), false; }
    if ev.kind == 5 {
        let derr = db_apply_deletion(ev);
        if derr.len > 0 { return copy(derr), false; }
    }
    broadcast(ev, raw);
    return [], true;
}

fn handle_event(ci: i64, n: json::Node&) {
    let ev, err = parse_event(n);
    if err.len > 0 {
        send_ok(ci, str_of(json::member(n, "id")), false, err);
        return;
    }
    let msg, accepted = accept_event(ci, ev);
    send_ok(ci, ev.id, accepted, msg);
}

// NIP-42: an AUTH event adds its pubkey to the connection's.
fn handle_auth(ci: i64, n: json::Node&) {
    let ev, err = parse_event(n);
    if err.len > 0 {
        send_ok(ci, str_of(json::member(n, "id")), false, err);
        return;
    }
    let c .= conns[ci];
    let expected: u8[:] = if relay_url.len > 0 { relay_url } else { c.host };
    let aerr = check_auth_event(ev, c.challenge, expected, now());
    if aerr.len > 0 { send_ok(ci, ev.id, false, aerr); return; }
    if !pubkey_in(c.authed, ev.pubkey) {
        if c.authed.len + 64 > 512 {
            // Full: forget the oldest.
            var keep: u8[>..] = [];
            keep.append(c.authed[64..]);
            c.authed.clear();
            c.authed.append(keep);
        }
        c.authed.append(ev.pubkey);
    }
    send_ok(ci, ev.id, true, "");
}

fn handle_message(ci: i64, text: u8[:]) {
    let shown, cut = clip_for_log(text, MAX_LOG_MESSAGE);
    print("[", conns[ci].ip, "] Received: ", shown, if cut { "..." } else { "" });
    guard text.len <= MAX_MESSAGE else { send_notice(ci, "error: message too large"); return; }
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, _err = json::parse(text, doc, decoded);
    guard root && is_arr(root) else {
        send_notice(ci, "error: invalid message, expected a JSON array");
        return;
    }
    let argc = child_count(root) - 1;
    guard argc >= 0 else { send_notice(ci, "error: empty message"); return; }
    let cmd = str_of(nth(root, 0));
    let arg = nth(root, 1);
    if cmd == "EVENT" && argc == 1 && arg {
        handle_event(ci, arg);
    } else if cmd == "AUTH" && argc == 1 && arg {
        handle_auth(ci, arg);
    } else if cmd == "REQ" && argc >= 1 {
        if sub_id_ok(ci, arg) { handle_req(ci, root, text); }
    } else if cmd == "COUNT" && argc >= 1 {
        if sub_id_ok(ci, arg) { handle_count(ci, root); }
    } else if cmd == "CLOSE" && argc == 1 {
        if sub_id_ok(ci, arg) {
            let i = find_sub(ci, str_of(arg));
            if i >= 0 { remove_sub(i); }
        }
    } else {
        send_notice(ci, str("error: unknown or malformed command: ", cmd));
    }
}

// ---- HTTP ----

fn contains_ci(s: u8[:], word: u8[:]) -> bool {
    var low: u8[>..] = [];
    low.append(s);
    to_lower(low);
    return find(low, word) >= 0;
}

fn load_page(root: const u8[:], path: const u8[:], file: const u8[:], content_type: const u8[:]) {
    var body: u8[>..] = [];
    if !read_file(str(root, "/", file), body) { print("cannot read ", root, "/", file); return; }
    let at = page_data.len;
    format(page_data, "HTTP/1.1 200 OK\r\nContent-Type: ", content_type, "\r\nContent-Length: ", body.len, "\r\nConnection: close\r\n\r\n");
    page_data.append(body);
    var name: u8[..32] = [];
    name.append(path);
    pages.push(Page { path: name, at: at, len: page_data.len - at });
}

fn load_pages() {
    let root = env_or("WEB_ROOT", "public");
    load_page(root, "/", "index.html", "text/html; charset=utf-8");
    load_page(root, "/app.js", "app.js", "text/javascript; charset=utf-8");
    load_page(root, "/logo.png", "logo.png", "image/png");
}

fn find_page(target: const u8[:]) -> i64 {
    let q = find(target, "?");
    let path = if q >= 0 { target[..q] } else { target };
    for p, i in pages { if p.path == path { return i; } }
    return -1;
}

// Send the next piece of a page; the connection closes after the last one.
fn send_page(ci: i64) {
    let c .= conns[ci];
    let p .= pages[c.page];
    let n = gn_send_some(c.fd, page_data[p.at + c.sent..p.at + p.len]);
    if n < 0 { c.dead = true; return; }
    if n > 0 { c.sent += n; c.sent_at = now(); }
    if c.sent == p.len { c.dead = true; }
}

// Respond to a complete request head. Returns false to close afterwards, which
// for a page is when all of it is sent.
fn handle_http(ci: i64, head: u8[:]) -> bool {
    let c .= conns[ci];
    let line_end = find(head, "\r\n");
    let request_line = if line_end >= 0 { head[..line_end] } else { head };
    let parts = words(request_line);
    let method = if parts.len > 0 { parts[0] } else { "" };
    let key = header_value(head, "sec-websocket-key");
    if contains_ci(header_value(head, "upgrade"), "websocket") && key.len > 0 {
        var accept_src: u8[>..] = [];
        accept_src.append(key);
        accept_src.append("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        var accept: u8[>..] = [];
        base64::encode(accept, sha1(accept_src));
        var resp: u8[>..] = [];
        resp.append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
        resp.append(accept);
        resp.append("\r\n\r\n");
        c.ws = true;
        c.host.clear();
        let host = header_value(head, "host");
        if host.len <= 256 { c.host.append(host); }
        let ip = client_ip(head, c.ip);
        if ip.len <= 64 && ip != c.ip {
            var addr: u8[>..] = [];
            addr.append(ip);
            c.ip.clear();
            c.ip.append(addr);
        }
        print("[", c.ip, "] connected");
        guard gn_send(c.fd, resp) else { return false; }
        var auth: u8[>..] = [];
        auth.append("[\"AUTH\",");
        format_escaped(auth, c.challenge, ESC_JSON);
        auth.push(']');
        send_text(ci, auth);
        return true;
    }
    var resp: u8[>..] = [];
    if method == "OPTIONS" {
        resp.append("HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    } else if contains_ci(header_value(head, "accept"), "application/nostr+json") {
        format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nContent-Length: ", relay_info.len, "\r\nConnection: close\r\n\r\n");
        resp.append(relay_info);
    } else {
        c.page = find_page(if parts.len > 1 { parts[1] } else { "" });
        if c.page >= 0 {
            c.sent = 0;
            c.sent_at = now();
            return true;
        }
        resp.append("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found");
    }
    gn_send(c.fd, resp);
    return false;
}

// ---- connections ----

fn close_conn(ci: i64) {
    let c .= conns[ci];
    if c.ws { print("[", c.ip, "] disconnected"); }
    gn_close(c.fd);
    for s, i in subs { if s.used && s.conn == ci { remove_sub(i); } }
    c.used = false;
    c.ws = false;
    c.dead = false;
    buf_free(c.inb);
    buf_free(c.frg);
    c.authed.clear();
}

// Drop the first n bytes of a connection's input.
fn consume(ci: i64, n: i64) {
    let c .= conns[ci];
    let rest = c.inb.len - n;
    if rest > 0 { bufs.items[c.inb.at..c.inb.at + rest].move_from(bufs.items[c.inb.at + n..c.inb.at + c.inb.len]); }
    c.inb.len = rest;
    buf_settle(c.inb);
}

fn handle_frame(ci: i64, op: u8, fin: bool, payload: u8[:]) {
    let c .= conns[ci];
    if op == 8 {                            // close
        ws_send(ci, 8, if payload.len >= 2 { payload[..2] } else { payload[..0] });
        c.dead = true;
    } else if op == 9 {                     // ping
        ws_send(ci, 10, payload);
    } else if op == 10 {                    // pong
    } else if op == 0 {                     // continuation
        if c.frag_op == 0 || !buf_append(c.frg, payload, MAX_MESSAGE) { c.dead = true; return; }
        if fin {
            handle_message(ci, view(c.frg));
            c.frg.len = 0;
            buf_settle(c.frg);
            c.frag_op = 0;
        }
    } else if op == 1 || op == 2 {
        if fin { handle_message(ci, payload); }
        else {
            c.frg.len = 0;
            if !buf_append(c.frg, payload, MAX_MESSAGE) { c.dead = true; return; }
            c.frag_op = op;
        }
    } else {
        c.dead = true;
    }
}

// Handle every complete frame in the connection's input.
fn process_ws(ci: i64) {
    let c .= conns[ci];
    loop {
        if c.dead { return; }
        let len = c.inb.len;
        if len < 2 { return; }
        let buf = view(c.inb);
        let b0 = buf[0];
        let b1 = buf[1];
        let fin = (b0 & 0x80) != 0;
        let op = b0 & 0x0f;
        guard (b1 & 0x80) != 0 else { c.dead = true; return; }   // clients must mask
        var plen = (b1 & 0x7f) as i64;
        var hdr = 2;
        if plen == 126 {
            if len < 4 { return; }
            plen = (buf[2] as i64 << 8) | buf[3];
            hdr = 4;
        } else if plen == 127 {
            if len < 10 { return; }
            plen = 0;
            for i in 8 { plen = (plen << 8) | buf[2 + i]; }
            hdr = 10;
        }
        if plen > MAX_MESSAGE || plen < 0 {
            ws_send(ci, 8, "\x03\xf1");     // 1009: message too big
            c.dead = true;
            return;
        }
        if len < hdr + 4 + plen { return; }
        let m0 = hdr;
        let start = hdr + 4;
        for i in plen { buf[start + i] ^= buf[m0 + (i % 4)]; }
        handle_frame(ci, op, fin, buf[start..start + plen]);
        if c.used { consume(ci, start + plen); }
    }
}

fn process_http(ci: i64) {
    let c .= conns[ci];
    let buf = view(c.inb);
    let end = find(buf, "\r\n\r\n");
    if end < 0 {
        if c.inb.len >= MAX_HTTP_HEADER { c.dead = true; }
        return;
    }
    let keep = handle_http(ci, buf[..end]);
    consume(ci, end + 4);
    if !keep { c.dead = true; return; }
    if c.ws && c.inb.len > 0 { process_ws(ci); }
}

fn service(ci: i64) {
    let c .= conns[ci];
    var tmp: u8[65536] = [0; 65536];
    loop {
        let limit = if c.ws { MAX_MESSAGE + 14 } else { MAX_HTTP_HEADER };
        let room = limit - c.inb.len;
        if room <= 0 { c.dead = true; return; }
        let n = gn_recv(c.fd, tmp[..min(room, 65536)]);
        if n == -2 { break; }
        if n <= 0 { c.dead = true; return; }
        if !buf_append(c.inb, tmp[..n], limit) { c.dead = true; return; }
        if c.ws { process_ws(ci); } else { process_http(ci); }
        if c.dead || c.page >= 0 { return; }
    }
}

fn add_conn(fd: i32) {
    for c, i in conns {
        if !c.used {
            let s .= conns[i];
            s.used = true;
            s.fd = fd;
            s.ws = false;
            s.dead = false;
            s.page = -1;
            s.frag_op = 0;
            s.inb = Buf { at: 0, len: 0, cap: 0 };
            s.frg = Buf { at: 0, len: 0, cap: 0 };
            var rnd: u8[16] = [0; 16];
            guard gn_random(rnd) else { s.used = false; gn_close(fd); return; }
            var ch: u8[>..] = [];
            format_hex(ch, rnd);
            s.challenge.clear();
            s.challenge.append(ch);
            s.host.clear();
            s.authed.clear();
            var peer: u8[64] = [0; 64];
            let n = gn_peer(fd, peer);
            s.ip.clear();
            s.ip.append(peer[..n]);
            return;
        }
    }
    gn_close(fd);                           // full
}

// ---- configuration ----

fn env_or(name: const u8[:], fallback: const u8[:]) -> u8[>..] {
    var v: u8[>..] = [];
    if env(name, v) && v.len > 0 { return v; }
    return str(fallback);
}

fn build_relay_info() {
    let name = env_or("RELAY_NAME", "goose-nostr-relay");
    let desc = env_or("RELAY_DESCRIPTION", "A Nostr relay implemented in Goose");
    let pubkey = env_or("RELAY_PUBKEY", "");
    let contact = env_or("RELAY_CONTACT", "");
    let icon = env_or("RELAY_ICON", "");
    let out .= relay_info;
    out.append("{\"name\":");
    format_escaped(out, name, ESC_JSON);
    out.append(",\"description\":");
    format_escaped(out, desc, ESC_JSON);
    if pubkey.len > 0 { out.append(",\"pubkey\":"); format_escaped(out, pubkey, ESC_JSON); }
    if contact.len > 0 { out.append(",\"contact\":"); format_escaped(out, contact, ESC_JSON); }
    if icon.len > 0 { out.append(",\"icon\":"); format_escaped(out, icon, ESC_JSON); }
    out.append(",\"relay_countries\":[");
    var first = true;
    for part in split(env_or("RELAY_COUNTRIES", "JP"), ',') {
        let country = trim(part);
        if country.len == 0 { continue; }
        if !first { out.push(','); }
        first = false;
        format_escaped(out, country, ESC_JSON);
    }
    out.push(']');
    out.append(",\"software\":");
    format_escaped(out, SOFTWARE, ESC_JSON);
    out.append(",\"version\":");
    format_escaped(out, VERSION, ESC_JSON);
    out.append(",\"supported_nips\":[1,9,11,17,40,42,45,59,70]");
    format(out, ",\"limitation\":{\"max_message_length\":", MAX_MESSAGE,
           ",\"max_subscriptions\":", MAX_SUBSCRIPTIONS,
           ",\"max_filters\":", MAX_FILTERS,
           ",\"max_limit\":", MAX_LIMIT,
           ",\"max_subid_length\":", MAX_SUBID_LENGTH,
           ",\"max_event_tags\":", MAX_EVENT_TAGS,
           ",\"max_content_length\":", MAX_CONTENT_LENGTH,
           ",\"created_at_upper_limit\":", CREATED_AT_UPPER_LIMIT,
           ",\"auth_required\":false,\"payment_required\":false,\"restricted_writes\":false}}");
}

fn main() {
    build_relay_info();
    load_pages();
    relay_url = env_or("RELAY_URL", "");
    let port_s = env_or("PORT", "8080");
    let port, port_ok = parse_int(port_s);
    let url = env_or("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/nostr");
    let oerr = db_open(url);
    if oerr.len > 0 { print(oerr); exit(1); }
    let merr = db_migrate();
    if merr.len > 0 { print(merr); exit(1); }
    let lfd = gn_listen(if port_ok { port as i32 } else { 8080 });
    if lfd < 0 { print("cannot listen on port ", port_s); exit(1); }
    print("goose-nostr-relay ", VERSION, " listening on :", port_s);

    loop {
        var fds: PollFd[>..] = [];
        var idx: i64[>..] = [];
        fds.push(PollFd { fd: lfd, events: POLLIN, revents: 0 });
        for c, i in conns {
            if c.used { fds.push(PollFd { fd: c.fd, events: if c.page >= 0 { POLLOUT } else { POLLIN }, revents: 0 }); idx.push(i); }
        }
        if gn_poll(fds, 1000) < 0 { continue; }
        if fds[0].revents != 0 {
            loop {
                let fd = gn_accept(lfd);
                if fd < 0 { break; }
                add_conn(fd);
            }
        }
        for ci, k in idx {
            if fds[k + 1].revents != 0 && conns[ci].used && !conns[ci].dead {
                if conns[ci].page >= 0 { send_page(ci); } else { service(ci); }
            }
        }
        for c, i in conns {
            let stalled = c.used && c.page >= 0 && now() - c.sent_at > PAGE_STALL_SECONDS;
            if c.used && (c.dead || stalled) { close_conn(i); }
        }
    }
}
