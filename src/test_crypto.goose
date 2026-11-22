import std;
import crypto;

fn check(name: const u8[:], got: u8[:], want: const u8[:]) {
    if got != want {
        print("FAIL ", name, ": got ", got, " want ", want);
        exit(1);
    }
    print("ok   ", name);
}

fn hex256(s: u8[:]) -> u8[>..] { var o: u8[>..] = []; format_hex(o, sha256(s)); return o; }
fn hex1(s: u8[:]) -> u8[>..] { var o: u8[>..] = []; format_hex(o, sha1(s)); return o; }

fn main() {
    check("sha256 empty", hex256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check("sha256 abc", hex256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check("sha256 56", hex256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    var big: u8[>..] = [];
    for i in 1000 { big.push('a'); }
    check("sha256 1000a", hex256(big), "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
    check("sha1 abc", hex1("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    check("sha1 ws", hex1("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11"),
          "b37a4f2cc0624f1690f64606cf385945b2bec4ea");
    var raw: u8[3] = [0; 3];
    decode_hex("0aff10", raw);
    var back: u8[>..] = [];
    format_hex(back, raw);
    check("hex round trip", back, "0aff10");
    print("all passed");
}
