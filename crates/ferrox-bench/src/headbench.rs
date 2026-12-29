use std::fmt::Write as _;

use ferrox_core::foxy;

use crate::framing::{Row, timed_row_at};

/// The row's claim: the shipped scan is no slower than the serial word walk it replaced, so a
/// first reading under parity is re-measured before it can fail.
pub(crate) const PARITY: f64 = 1.0;

fn iters_for(len: usize) -> u64 {
    (16 * 1024 * 1024 / len.max(1) as u64).clamp(256, 1_000_000)
}

fn head_with(lines: usize, terminated: bool) -> Vec<u8> {
    let mut head = String::from("HTTP/1.1 200 OK\r\n");
    for line in 0..lines {
        let _ = writeln!(head, "X-Header-{line}: 0123456789abcdef\r");
    }
    if terminated {
        head.push_str("\r\n");
    }
    head.into_bytes()
}

pub(crate) fn gate_head_end() -> Vec<Row> {
    let cases = [
        (
            "short reply",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
        (
            "CONNECT reply",
            b"HTTP/1.1 200 Connection established\r\nProxy-Agent: ferrox\r\nX-Trace: 0123456789abcdef\r\n\r\n"
                .to_vec(),
        ),
        ("8 field lines", head_with(8, true)),
        ("32 field lines", head_with(32, true)),
        ("partial head", head_with(8, false)),
    ];
    let mut rows = Vec::new();
    for (name, head) in cases {
        let shipped = foxy::head_end(&head);
        let serial = foxy::head_end_serial(&head);
        assert_eq!(shipped, serial, "{name}: the same terminator offset");
        let iters = iters_for(head.len());
        rows.push(timed_row_at(
            format!("head_end, {name} ({}B)", head.len()),
            head.len(),
            iters,
            PARITY,
            &mut || foxy::head_end(std::hint::black_box(&head)).map_or(0, |at| at + 1),
            &mut || foxy::head_end_serial(std::hint::black_box(&head)).map_or(0, |at| at + 1),
        ));
    }
    rows
}

pub(crate) fn report(rows: &[Row]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n## Gate 12 — the head terminator scan, new against the serial word walk it replaced\n"
    );
    let _ = writeln!(
        out,
        "Each row runs `foxy::head_end` and the eight-octet SWAR word walk that answers everywhere\n\
         on the same head, in the same process, and asserts the two return the same offset\n\
         before either is timed. The shipped scan uses a 32-octet AVX2 window on x86-64 for\n\
         heads of at least 32 octets and a 16-octet baseline SSE2 window for shorter heads or\n\
         hosts without AVX2, and on aarch64 a 32-octet NEON window stitches two 16-octet pair\n\
         equations before a 16-octet NEON window covers shorter heads and the stride remainder;\n\
         the reference is the serial word walk that was the shipped aarch64 scan and remains the\n\
         fallback below a block. The\n\
         rows cover a short reply, a CONNECT reply, packed and long field blocks, and a\n\
         partial head with no terminator. The gate below requires every row to be no slower\n\
         than its own reference; a row read under parity is re-measured at four times the\n\
         budget first, so one loaded round cannot fail it.\n"
    );
    let _ = writeln!(
        out,
        "| scan | bytes | reference ns/call | ferrox ns/call | speedup |\n\
         | --- | ---: | ---: | ---: | ---: |"
    );
    for row in rows {
        let _ = writeln!(
            out,
            "| `{}` | {} | {:.1} | {:.1} | {:.2}x |",
            row.name,
            row.bytes,
            row.base * 1e9,
            row.ours * 1e9,
            row.ratio()
        );
    }
    out
}
