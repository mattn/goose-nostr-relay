import std;
import json;
import nostr;

// Real events signed by nak (with and without control characters in content).
let EV_PLAIN = """
    {"kind":1,"id":"3a2ba3b68a98bc1d0b33a9c8a3ad1e86c0d4e2a4ad0d49e7f9a3da3cf9bbd8f4","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[["t","goose"],["d","x"]],"content":"hello","sig":"00"}
    """;

var failures = 0;

fn expect(name: const u8[:], cond: bool) {
    if cond { print("ok   ", name); } else { print("FAIL ", name); failures++; }
}

fn main() {
    var doc: json::Node[>..] = [];
    var decoded: u8[>..] = [];
    let root, err = json::parse(EV_PLAIN, doc, decoded);
    guard root else { print("parse: ", err); exit(1); }
    let ev, msg = parse_event(root);
    // The sample's sig is deliberately short, so the shape check rejects it.
    expect("short sig rejected", msg == "invalid: sig must be 128 lowercase hex characters");
    expect("kind", ev.kind == 1);
    expect("classify regular", classify(1) == KIND_REGULAR);
    expect("classify replaceable", classify(10002) == KIND_REPLACEABLE && classify(0) == KIND_REPLACEABLE);
    expect("classify ephemeral", classify(20001) == KIND_EPHEMERAL);
    expect("classify addressable", classify(30023) == KIND_ADDRESSABLE);
    expect("d tag", d_tag(ev) == "x");
    expect("has t", has_tag(ev, "t") && !has_tag(ev, "-"));

    var c0: u8[>..] = [];
    format_commitment(c0, ev, ESC_JSON);
    expect("commitment", c0 == "[0,\"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\",1700000000,1,[[\"t\",\"goose\"],[\"d\",\"x\"]],\"hello\"]");

    var e1: u8[>..] = [];
    format_escaped(e1, "a\x01b\nc\x08", ESC_NIP01);
    expect("escape nip01", e1 == "\"a\x01b\\nc\\b\"");
    var e2: u8[>..] = [];
    format_escaped(e2, "a\x01b\nc\x08", ESC_JSON);
    expect("escape json", e2 == "\"a\\u0001b\\nc\\b\"");
    var e3: u8[>..] = [];
    format_escaped(e3, "a\x01b\nc\x08", ESC_MINIMAL);
    expect("escape minimal", e3 == "\"a\x01b\\nc\x08\"");

    var fdoc: json::Node[>..] = [];
    var fdec: u8[>..] = [];
    let f, ferr = json::parse("{\"kinds\":[1,7],\"#t\":[\"goose\"],\"since\":1600000000}", fdoc, fdec);
    guard f else { print("filter parse: ", ferr); exit(1); }
    expect("filter ok", check_filter(f) == "");
    expect("filter matches", filter_matches(f, ev));
    var gdoc: json::Node[>..] = [];
    var gdec: u8[>..] = [];
    let g, _gerr = json::parse("{\"kinds\":[1],\"#t\":[\"rust\"]}", gdoc, gdec);
    guard g else { exit(1); }
    expect("filter tag mismatch", !filter_matches(g, ev));
    var hdoc: json::Node[>..] = [];
    var hdec: u8[>..] = [];
    let h, _herr = json::parse("{\"authors\":[\"abc\"]}", hdoc, hdec);
    guard h else { exit(1); }
    expect("bad author rejected", check_filter(h) != "");

    if failures > 0 { print(failures, " failed"); exit(1); }
    print("all passed");
}
