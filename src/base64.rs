//! Minimal base64 (RFC 4648 alphabet + URL-safe, padded or not), matching
//! the Python sibling's `b64decode_any` acceptance rules. Zero deps.

const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18) as usize & 63] as char);
        out.push(TBL[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TBL[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    if s.chars()
        .any(|c| !matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' | '-' | '_' | '='))
    {
        return Err("E002 not base64".into());
    }
    let t: Vec<u8> = s
        .bytes()
        .map(|c| match c {
            b'-' => b'+',
            b'_' => b'/',
            x => x,
        })
        .collect();
    let t = t
        .iter()
        .copied()
        .take_while(|&c| c != b'=')
        .collect::<Vec<u8>>();
    if t.len() % 4 == 1 {
        return Err("E002 not base64".into());
    }
    let mut v = [0u32; 4];
    let mut out = Vec::with_capacity(t.len() / 4 * 3);
    for (i, &c) in t.iter().enumerate() {
        let d = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("E002 not base64".into()),
        };
        v[i % 4] = d as u32;
        if i % 4 == 3 {
            let n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            out.push(n as u8);
        }
    }
    match t.len() % 4 {
        2 => {
            out.push(((v[0] << 2) | (v[1] >> 4)) as u8);
        }
        3 => {
            let n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => {}
    }
    Ok(out)
}
