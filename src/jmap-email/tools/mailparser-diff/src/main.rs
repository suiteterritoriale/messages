//! mailparser-diff FILE...: one JSON line per file with what mail-parser
//! parsed, in the form `jmapdiff.lua` writes for rspamd, so that
//! `../rspamd-diff/compare.py` reads it. A part's `sha` is that of its
//! transfer-decoded body. Also, for `compare.py`'s expected differences:
//! `sha_trimmed`, without the blanks that end lines, which mail-parser
//! deletes from quoted-printable (RFC 2045 §6.7) and Python keeps; and for
//! base64, `sha_first_padding`, mail-parser's reading of the data before
//! the first `=`, which it reads on past, and `first_padding_prefix`,
//! whether what it decodes begins with that.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mail_parser::{Encoding, MessageParser, PartKind};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;

fn b64(bytes: &[u8]) -> Value {
    Value::String(STANDARD.encode(bytes))
}

fn sha(bytes: &[u8]) -> Value {
    Value::String(format!("{:x}", Sha256::digest(bytes)))
}

/// `bytes` without the spaces and tabs before a line break or the end.
fn trimmed(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut blanks = Vec::new();
    for &b in bytes {
        match b {
            b' ' | b'\t' => blanks.push(b),
            b'\r' | b'\n' => {
                blanks.clear();
                out.push(b);
            }
            _ => {
                out.append(&mut blanks);
                out.push(b);
            }
        }
    }
    out
}

fn record(file: &str, raw: &[u8]) -> Value {
    let Some(message) = MessageParser::new().parse(raw) else {
        return json!({ "file": file, "error": true });
    };
    let from: Vec<Value> = message
        .from()
        .map(|list| {
            list.mailboxes()
                .map(|m| {
                    json!({
                        "addr": m.address().map(|a| b64(a.as_bytes())),
                        "name": m.name().map(|n| b64(n.as_bytes())),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut parts = Vec::new();
    for part in message.parts() {
        let ctype = part.content_type();
        let type_ = match &ctype {
            Some(ct) => format!(
                "{}/{}",
                ct.ctype().to_ascii_lowercase(),
                ct.subtype().unwrap_or("").to_ascii_lowercase()
            ),
            None => "text/plain".to_string(),
        };
        let decoded = part.decoded();
        let kind = part.kind();
        let mut entry = json!({
            "type": type_,
            "filename": part.attachment_name().map(|n| b64(n.as_bytes())),
            "attachment": part.is_attachment(),
            "multipart": part.is_multipart(),
            "message": part.is_message(),
            "text": part.is_text(),
            "cte": part.content_transfer_encoding().map(str::to_ascii_lowercase),
            "len": decoded.len(),
            "broken": part.has_problems(),
            "flags": part.flags().names().collect::<Vec<_>>(),
        });
        if !part.is_multipart() {
            entry["sha"] = sha(&decoded);
            entry["sha_trimmed"] = sha(&trimmed(&decoded));
        }
        if part.encoding() == Encoding::Base64 {
            let raw = part.raw_body();
            if let Some(end) = raw.iter().position(|&b| b == b'=') {
                let first = Encoding::Base64.decode(&raw[..end]);
                entry["sha_first_padding"] = sha(&first);
                entry["first_padding_prefix"] = Value::Bool(decoded.starts_with(&first));
            }
        }
        if let Some(text) = part.text() {
            entry["utf"] = b64(text.as_bytes());
            entry["html"] = Value::Bool(matches!(kind, PartKind::Html));
            entry["charset"] = ctype
                .as_ref()
                .and_then(|ct| ct.attribute("charset"))
                .map_or(Value::Null, |c| Value::String(c.to_string()));
        }
        parts.push(entry);
    }
    json!({
        "file": file,
        "subject": message.subject().map(|s| b64(s.as_bytes())),
        "from": from,
        "parts": parts,
    })
}

fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for file in std::env::args().skip(1) {
        let line = match std::fs::read(&file) {
            Ok(raw) => record(&file, &raw),
            Err(_) => json!({ "file": file, "error": true }),
        };
        writeln!(out, "{line}").expect("stdout");
    }
}
