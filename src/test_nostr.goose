import std;
import json;
import nostr;

// Real events signed by nak (with and without control characters in content).
let EV_PLAIN = """
    {"kind":1,"id":"3a2ba3b68a98bc1d0b33a9c8a3ad1e86c0d4e2a4ad0d49e7f9a3da3cf9bbd8f4","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[["t","goose"],["d","x"]],"content":"hello","sig":"00"}
    """;

// A NIP-42 AUTH event (challenge 0123456789abcdef, created_at 1700000000).
let EV_AUTH = """
    {"kind":22242,"id":"a5d6af0a041a1e2ab1e27f67df35de6c6d220e29fe942b5bddaa8309c686fe24","pubkey":"3b5f47a74c9e823671270f4e6470c4aec0e779fe0ba84734faf4fec17960d8e3","created_at":1700000000,"tags":[["relay","wss://Relay.Example.com/"],["challenge","0123456789abcdef"]],"content":"","sig":"efa414672e40c10a6d8a8fd05fa2724fd61a9e2b0127a112bdcc1786260e93bed01199d820f978cb16f80eac573221f39e1a8631da6f13b3136607998d2fce8f"}
    """;

// A gift wrap to its own author's pubkey.
let EV_WRAP = """
    {"kind":1059,"id":"276b2be45cf4efe9195b7a8c40fcf15767cd5f603bf771c8c15d25ac7b9522ab","pubkey":"3b5f47a74c9e823671270f4e6470c4aec0e779fe0ba84734faf4fec17960d8e3","created_at":1700000000,"tags":[["p","3b5f47a74c9e823671270f4e6470c4aec0e779fe0ba84734faf4fec17960d8e3"]],"content":"x","sig":"7e2a0c07bdc709a467a94e0b505221a8377a2bc6817b8cadf5e0bde0b250b4746d2f5a10839174db1948f117f34aee54a9402d3411a4545940ce0e32926c39ba"}
    """;

let PK_R = "3b5f47a74c9e823671270f4e6470c4aec0e779fe0ba84734faf4fec17960d8e3";
let PK_X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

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

    // Gift wraps (NIP-59).
    expect("gift wrap kinds", is_gift_wrap_kind(1059) && is_gift_wrap_kind(21059) && !is_gift_wrap_kind(1));
    expect("filter may match gift wrap", filter_may_match_gift_wrap(h) && !filter_may_match_gift_wrap(f));
    var kdoc: json::Node[>..] = [];
    var kdec: u8[>..] = [];
    let k, _kerr = json::parse("{\"kinds\":[1,21059]}", kdoc, kdec);
    guard k else { exit(1); }
    expect("filter names gift wrap kind", filter_may_match_gift_wrap(k));
    var both: u8[>..] = [];
    both.append(PK_X);
    both.append(PK_R);
    expect("pubkey in", pubkey_in(both, PK_R) && !pubkey_in(PK_X, PK_R) && !pubkey_in(both, PK_R[..63]));
    var wdoc: json::Node[>..] = [];
    var wdec: u8[>..] = [];
    let w, _werr = json::parse(EV_WRAP, wdoc, wdec);
    guard w else { exit(1); }
    let wrap, wmsg = parse_event(w);
    expect("gift wrap parses", wmsg == "" && verify_event(wrap) == "");
    expect("gift wrap hidden unauthenticated", !gift_wrap_visible(wrap, ""));
    expect("gift wrap hidden from others", !gift_wrap_visible(wrap, PK_X));
    expect("gift wrap shown to recipient", gift_wrap_visible(wrap, both));
    expect("other kinds shown", gift_wrap_visible(ev, ""));

    // Authentication (NIP-42).
    expect("relay host", relay_url_matches("wss://relay.example.com", "RELAY.example.com:443"));
    expect("relay host path", relay_url_matches("ws://relay.example.com:8080/x?y", "wss://relay.example.com/"));
    expect("relay host mismatch", !relay_url_matches("wss://relay.example.org", "relay.example.com"));
    expect("relay host empty", !relay_url_matches("wss://", ""));
    expect("relay host ipv6", relay_url_matches("ws://[::1]:7777", "[::1]:7777") && !relay_url_matches("ws://[::2]", "[::1]"));
    var adoc: json::Node[>..] = [];
    var adec: u8[>..] = [];
    let a, _aerr = json::parse(EV_AUTH, adoc, adec);
    guard a else { exit(1); }
    let auth, amsg = parse_event(a);
    expect("auth parses", amsg == "");
    expect("auth ok", check_auth_event(auth, "0123456789abcdef", "relay.example.com", 1700000300) == "");
    expect("auth wrong challenge", check_auth_event(auth, "0123456789abcdee", "relay.example.com", 1700000000) != "");
    expect("auth no challenge", check_auth_event(auth, "", "relay.example.com", 1700000000) != "");
    expect("auth wrong relay", check_auth_event(auth, "0123456789abcdef", "other.example.com", 1700000000) != "");
    expect("auth too old", check_auth_event(auth, "0123456789abcdef", "relay.example.com", 1700000601) != "");
    expect("auth too new", check_auth_event(auth, "0123456789abcdef", "relay.example.com", 1699999399) != "");
    expect("auth wrong kind", check_auth_event(wrap, "0123456789abcdef", "relay.example.com", 1700000000) != "");

    // Client address and log clipping.
    let h1 = "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.7, 10.0.0.1\r\nCF-Connecting-IP: 2001:db8::1";
    expect("client ip cf", client_ip(h1, "10.0.0.9") == "2001:db8::1");
    let h2 = "GET / HTTP/1.1\r\nx-forwarded-for:  203.0.113.7 , 10.0.0.1\r\nX-Real-IP: 198.51.100.2";
    expect("client ip xff", client_ip(h2, "10.0.0.9") == "203.0.113.7");
    expect("client ip xff single", client_ip("GET / HTTP/1.1\r\nX-Forwarded-For: 203.0.113.8", "10.0.0.9") == "203.0.113.8");
    expect("client ip real", client_ip("GET / HTTP/1.1\r\nX-Real-IP: 198.51.100.2", "10.0.0.9") == "198.51.100.2");
    expect("client ip peer", client_ip("GET / HTTP/1.1\r\nHost: x", "10.0.0.9") == "10.0.0.9");
    let c1, cut1 = clip_for_log("abc", 1024);
    expect("clip short", c1 == "abc" && !cut1);
    let c2, cut2 = clip_for_log("abcdef", 4);
    expect("clip long", c2 == "abcd" && cut2);
    let c3, cut3 = clip_for_log("ab\xe3\x81\x82c", 3);
    expect("clip utf8", c3 == "ab" && cut3);
    let c4, cut4 = clip_for_log("ab\xe3\x81\x82c", 5);
    expect("clip utf8 whole", c4 == "ab\xe3\x81\x82" && cut4);

    if failures > 0 { print(failures, " failed"); exit(1); }
    print("all passed");
}
