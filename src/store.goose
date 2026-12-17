// PostgreSQL event storage through libpq (one connection; the relay runs a
// single event loop, so there is nothing to share it with).
import std;
import json;
import nostr;

extern fn gn_db_open(url: const u8[:], err: u8[>..]&) -> bool;
extern fn gn_db_exec(sql: const u8[:], params: const u8[:], out: u8[>..]&) -> i64;

let SAVED = 0;
let DUPLICATE = 1;
let HAVE_NEWER = 2;          // a newer version of a replaceable event is stored
let ALREADY_DELETED = 3;     // the author deleted it (NIP-09)

// A statement being built: its text, its packed parameters and their count.
struct Query { sql: u8[>..]&, params: u8[>..]&, n: i64 }

fn put_u32(out: u8[>..]&, v: i64) {
    for i in 4 { out.push(((v >> (i * 8)) & 0xff) as! u8); }
}

// Append a parameter's placeholder ($n) to the statement.
fn param(q: Query&, v: u8[:]) {
    q.params.push(1);
    put_u32(q.params, v.len);
    q.params.append(v);
    q.n++;
    format(q.sql, "$", q.n);
}

fn param_int(q: Query&, v: i64) {
    var s: u8[>..] = [];
    format(s, v);
    param(q, s);
}

fn param_null(q: Query&) {
    q.params.push(0);
    put_u32(q.params, 0);
    q.n++;
    format(q.sql, "$", q.n);
}

// A PostgreSQL text[] literal.
fn format_text_elem(out: u8[>..]&, v: u8[:]) {
    out.push('"');
    for c in v {
        if c == '"' || c == '\\' { out.push('\\'); }
        out.push(c);
    }
    out.push('"');
}

fn get_u32(b: u8[:], at: i64) -> i64 {
    b[at] | (b[at + 1] as i64 << 8) | (b[at + 2] as i64 << 16) | (b[at + 3] as i64 << 24)
}

// F(row) for each first-column value gn_db_exec appended.
fn each_row<F>(rows: u8[:]) {
    var i = 0;
    while i + 4 <= rows.len {
        let n = get_u32(rows, i);
        F(rows[i + 4..i + 4 + n]);
        i += 4 + n;
    }
}

fn first_int(rows: u8[:]) -> i64 {
    var v = 0;
    var seen = false;
    each_row(rows) { r =>
        if !seen {
            let n, ok = parse_int(r);
            if ok { v = n; }
            seen = true;
        }
    };
    return v;
}

// Run a statement with no parameters; returns an error message or "".
fn exec_plain(sql: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if gn_db_exec(sql, "", out) < 0 { return str("error: database error: ", out); }
    return [];
}

fn db_open(url: const u8[:]) -> u8[>..] {
    var err: u8[>..] = [];
    if !gn_db_open(url, err) { return str("cannot connect to the database: ", err); }
    return [];
}

fn db_migrate() -> u8[>..] {
    let schema = [
        """
        CREATE TABLE IF NOT EXISTS event (
            id text PRIMARY KEY,
            pubkey text NOT NULL,
            created_at bigint NOT NULL,
            kind integer NOT NULL,
            tagvalues text[] NOT NULL,
            d_tag text,
            expiration bigint,
            raw text NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS event_pubkey_idx ON event (pubkey)",
        "CREATE INDEX IF NOT EXISTS event_created_at_idx ON event (created_at DESC)",
        "CREATE INDEX IF NOT EXISTS event_kind_idx ON event (kind)",
        "CREATE INDEX IF NOT EXISTS event_replace_idx ON event (pubkey, kind, d_tag)",
        "CREATE INDEX IF NOT EXISTS event_tagvalues_idx ON event USING gin (tagvalues)",
        "CREATE INDEX IF NOT EXISTS event_expiration_idx ON event (expiration) WHERE expiration IS NOT NULL",
    ];
    for s in schema {
        let err = exec_plain(s);
        if err.len > 0 { return copy(err); }
    }
    return [];
}

// Run q; rows go to out. Returns the count gn_db_exec gives, and an error.
fn run(q: Query&, out: u8[>..]&) -> i64, u8[>..] {
    let n = gn_db_exec(q.sql, q.params, out);
    if n < 0 { return -1, str("error: database error: ", out); }
    return n, [];
}

// Store an event, with replaceable/addressable semantics and NIP-09.
// Ephemeral events are not passed here.
fn db_save(ev: Event, raw: u8[:]) -> i64, u8[>..] {
    let berr = exec_plain("BEGIN");
    if berr.len > 0 { return SAVED, copy(berr); }
    var result = SAVED;
    var err: u8[>..] = [];
    block {
        // Deleted by its author already?
        {
            var sql: u8[>..] = [];
            var params: u8[>..] = [];
            var q = Query { sql: sql, params: params, n: 0 };
            var tv: u8[>..] = [];
            tv.append("{");
            format_text_elem(tv, str("e:", ev.id));
            tv.append("}");
            sql.append("SELECT count(*) FROM event WHERE kind = 5 AND pubkey = ");
            param(q, ev.pubkey);
            sql.append(" AND tagvalues && ");
            param(q, tv);
            sql.append("::text[]");
            var out: u8[>..] = [];
            let _n, e = run(q, out);
            if e.len > 0 { err.append(e); break; }
            if first_int(out) != 0 { result = ALREADY_DELETED; break; }
        }
        let class = classify(ev.kind);
        let d = if class == KIND_ADDRESSABLE { d_tag(ev) } else { "" };
        if class == KIND_REPLACEABLE || class == KIND_ADDRESSABLE {
            {
                // Serialize writers of the same replaceable slot.
                var sql: u8[>..] = [];
                var params: u8[>..] = [];
                var q = Query { sql: sql, params: params, n: 0 };
                sql.append("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext(");
                param(q, str(ev.pubkey, ":", ev.kind, ":", d));
                sql.append("))) s");
                var out: u8[>..] = [];
                let _n, e = run(q, out);
                if e.len > 0 { err.append(e); break; }
            }
            {
                var sql: u8[>..] = [];
                var params: u8[>..] = [];
                var q = Query { sql: sql, params: params, n: 0 };
                sql.append("SELECT count(*) FROM event WHERE pubkey = ");
                param(q, ev.pubkey);
                sql.append(" AND kind = ");
                param_int(q, ev.kind);
                sql.append("::integer AND coalesce(d_tag, '') = ");
                param(q, d);
                sql.append(" AND (created_at > ");
                param_int(q, ev.created_at);
                sql.append("::bigint OR (created_at = ");
                param_int(q, ev.created_at);
                sql.append("::bigint AND id <= ");
                param(q, ev.id);
                sql.append("))");
                var out: u8[>..] = [];
                let _n, e = run(q, out);
                if e.len > 0 { err.append(e); break; }
                if first_int(out) != 0 { result = HAVE_NEWER; break; }
            }
            {
                var sql: u8[>..] = [];
                var params: u8[>..] = [];
                var q = Query { sql: sql, params: params, n: 0 };
                sql.append("DELETE FROM event WHERE pubkey = ");
                param(q, ev.pubkey);
                sql.append(" AND kind = ");
                param_int(q, ev.kind);
                sql.append("::integer AND coalesce(d_tag, '') = ");
                param(q, d);
                var out: u8[>..] = [];
                let _n, e = run(q, out);
                if e.len > 0 { err.append(e); break; }
            }
        }
        {
            var sql: u8[>..] = [];
            var params: u8[>..] = [];
            var q = Query { sql: sql, params: params, n: 0 };
            var tv: u8[>..] = [];
            tv.push('{');
            var first = true;
            each_indexed_tag(ev) { name, value =>
                if !first { tv.push(','); }
                first = false;
                format_text_elem(tv, str(name, ":", value));
            };
            tv.push('}');
            sql.append("INSERT INTO event (id, pubkey, created_at, kind, tagvalues, d_tag, expiration, raw) VALUES (");
            param(q, ev.id);
            sql.append(", ");
            param(q, ev.pubkey);
            sql.append(", ");
            param_int(q, ev.created_at);
            sql.append("::bigint, ");
            param_int(q, ev.kind);
            sql.append("::integer, ");
            param(q, tv);
            sql.append("::text[], ");
            if class == KIND_ADDRESSABLE { param(q, d); } else { param_null(q); }
            sql.append(", ");
            let exp, has_exp = expiration(ev);
            if has_exp { param_int(q, exp); } else { param_null(q); }
            sql.append("::bigint, ");
            param(q, raw);
            sql.append(") ON CONFLICT (id) DO NOTHING");
            var out: u8[>..] = [];
            let n, e = run(q, out);
            if e.len > 0 { err.append(e); break; }
            result = if n > 0 { SAVED } else { DUPLICATE };
        }
    };
    if err.len > 0 {
        exec_plain("ROLLBACK");
        return SAVED, copy(err);
    }
    let cerr = exec_plain("COMMIT");
    if cerr.len > 0 { return SAVED, copy(cerr); }
    return result, [];
}

// NIP-09: remove the events a deletion request names, if the same author
// published them.
fn db_apply_deletion(ev: Event) -> u8[>..] {
    var ids: u8[>..] = [];
    ids.push('{');
    var nids = 0;
    var err: u8[>..] = [];
    let tags = ev.tags;
    guard tags else { return []; }
    json::each(tags) { t =>
        if err.len == 0 && child_count(t) >= 2 {
            let name = str_of(nth(t, 0));
            let value = str_of(nth(t, 1));
            if name == "e" {
                if nids > 0 { ids.push(','); }
                format_text_elem(ids, value);
                nids++;
            } else if name == "a" {
                let kind_s, rest, ok1 = split_once(value, ':');
                let pub, d, _ok2 = split_once(rest, ':');
                let kind, ok3 = parse_int(kind_s);
                if ok1 && ok3 && pub == ev.pubkey {
                    var sql: u8[>..] = [];
                    var params: u8[>..] = [];
                    var q = Query { sql: sql, params: params, n: 0 };
                    sql.append("DELETE FROM event WHERE pubkey = ");
                    param(q, ev.pubkey);
                    sql.append(" AND kind = ");
                    param_int(q, kind);
                    sql.append("::integer AND coalesce(d_tag, '') = ");
                    param(q, d);
                    sql.append(" AND created_at <= ");
                    param_int(q, ev.created_at);
                    sql.append("::bigint");
                    var out: u8[>..] = [];
                    let _n, e = run(q, out);
                    if e.len > 0 { err.append(e); }
                }
            }
        }
    };
    if err.len > 0 { return copy(err); }
    ids.push('}');
    if nids > 0 {
        var sql: u8[>..] = [];
        var params: u8[>..] = [];
        var q = Query { sql: sql, params: params, n: 0 };
        // NIP-59: the recipient of a gift wrap may delete it too. Others'
        // references are skipped like ids that are not stored.
        var ptv: u8[>..] = [];
        ptv.push('{');
        format_text_elem(ptv, str("p:", ev.pubkey));
        ptv.push('}');
        sql.append("DELETE FROM event WHERE kind <> 5 AND id = ANY(");
        param(q, ids);
        sql.append("::text[]) AND (pubkey = ");
        param(q, ev.pubkey);
        sql.append(" OR (kind = 1059 AND tagvalues && ");
        param(q, ptv);
        sql.append("::text[]))");
        var out: u8[>..] = [];
        let _n, e = run(q, out);
        if e.len > 0 { return copy(e); }
    }
    return [];
}

// The WHERE condition for one filter. `authed` packs the pubkeys the
// connection authenticated as; gift wraps to anyone else are left out here,
// so they take no limit slots and are not counted.
fn where_clause(q: Query&, f: json::Node&, now: i64, authed: u8[:]) {
    q.sql.append("(expiration IS NULL OR expiration > ");
    param_int(q, now);
    q.sql.append("::bigint)");
    if filter_may_match_gift_wrap(f) {
        if authed.len < 64 {
            q.sql.append(" AND kind NOT IN (1059, 21059)");
        } else {
            var arr: u8[>..] = [];
            arr.push('{');
            var i = 0;
            while i + 64 <= authed.len {
                if i > 0 { arr.push(','); }
                format_text_elem(arr, str("p:", authed[i..i + 64]));
                i += 64;
            }
            arr.push('}');
            q.sql.append(" AND (kind NOT IN (1059, 21059) OR tagvalues && ");
            param(q, arr);
            q.sql.append("::text[])");
        }
    }
    json::each(f) { m =>
        if m.key == "ids" || m.key == "authors" {
            var arr: u8[>..] = [];
            arr.push('{');
            var first = true;
            json::each(m) { v =>
                if !first { arr.push(','); }
                first = false;
                format_text_elem(arr, str_of(v));
            };
            arr.push('}');
            q.sql.append(if m.key == "ids" { " AND id = ANY(" } else { " AND pubkey = ANY(" });
            param(q, arr);
            q.sql.append("::text[])");
        } else if m.key == "kinds" {
            var arr: u8[>..] = [];
            arr.push('{');
            var first = true;
            json::each(m) { v =>
                if !first { arr.push(','); }
                first = false;
                let n, _ok = json::as_i64(v);
                format(arr, n);
            };
            arr.push('}');
            q.sql.append(" AND kind = ANY(");
            param(q, arr);
            q.sql.append("::integer[])");
        } else if m.key == "since" || m.key == "until" {
            let v, _ok = json::as_i64(m);
            q.sql.append(if m.key == "since" { " AND created_at >= " } else { " AND created_at <= " });
            param_int(q, v);
            q.sql.append("::bigint");
        } else if is_tag_key(m.key) {
            var arr: u8[>..] = [];
            arr.push('{');
            var first = true;
            json::each(m) { v =>
                if !first { arr.push(','); }
                first = false;
                var tv: u8[>..] = [];
                tv.push(m.key[1]);
                tv.push(':');
                tv.append(str_of(v));
                format_text_elem(arr, tv);
            };
            arr.push('}');
            q.sql.append(" AND tagvalues && ");
            param(q, arr);
            q.sql.append("::text[]");
        }
    };
}

// F(raw) for each stored event matching the filter, newest first.
fn db_query<F>(f: json::Node&, now: i64, limit: i64, authed: u8[:]) -> u8[>..] {
    var sql: u8[>..] = [];
    var params: u8[>..] = [];
    var q = Query { sql: sql, params: params, n: 0 };
    sql.append("SELECT raw FROM event WHERE ");
    where_clause(q, f, now, authed);
    sql.append(" ORDER BY created_at DESC, id ASC LIMIT ");
    param_int(q, limit);
    sql.append("::bigint");
    var out: u8[>..] = [];
    let _n, e = run(q, out);
    if e.len > 0 { return copy(e); }
    each_row(out) { r => F(r); };
    return [];
}

// NIP-45: the number of stored events matching any filter of a REQ-shaped
// message (filters from element `from` on).
fn db_count(msg: json::Node&, from: i64, now: i64, authed: u8[:]) -> i64, u8[>..] {
    var sql: u8[>..] = [];
    var params: u8[>..] = [];
    var q = Query { sql: sql, params: params, n: 0 };
    sql.append("SELECT count(*) FROM event WHERE ");
    var i = 0;
    json::each(msg) { f =>
        if i >= from {
            if i > from { sql.append(" OR "); }
            sql.push('(');
            where_clause(q, f, now, authed);
            sql.push(')');
        }
        i++;
    };
    var out: u8[>..] = [];
    let _n, e = run(q, out);
    if e.len > 0 { return 0, copy(e); }
    return first_int(out), [];
}
