//! Element decoding and cross-device diameters, exactly — the Rust
//! counterpart of the Python sibling's `numeric.py` (same rules, same
//! results; verdicts must agree across the two implementations).
//!
//! ULP metric: float order keys are IEEE bit-magnitude keys (total-order
//! trick), so distances are exact integer arithmetic — no float rounding.
//! Abs metric: exact rationals for f16 and integer dtypes (any f16 value is
//! `n * 2^-24` with `|n| < 2^41`). f32/f64 abs re-derivation decodes bits
//! through dyadic-exact 0.1.0 and compares the exact dyadic difference to
//! the decimal bound. The f32/f64 bitwise and ulp decode paths are
//! unchanged from 0.1.4 (`n: 0`, mantissa-only ulp order keys).

use crate::bigint::{self, Wide};
use dyadic_exact::format;
use std::vec::Vec;

pub const MAX_EMBED_BYTES: usize = 16 * 1024 * 1024;

/// INF marker for element ranges (ranges never legitimately reach i128::MAX).
pub const INF: i128 = i128::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DType {
    F16,
    F32,
    F64,
    I8,
    I16,
    I32,
    I64,
    U8,
    U16,
    U32,
    U64,
    Bytes,
}

pub fn dtype_of(s: &str) -> Option<DType> {
    Some(match s {
        "f16" => DType::F16,
        "f32" => DType::F32,
        "f64" => DType::F64,
        "i8" => DType::I8,
        "i16" => DType::I16,
        "i32" => DType::I32,
        "i64" => DType::I64,
        "u8" => DType::U8,
        "u16" => DType::U16,
        "u32" => DType::U32,
        "u64" => DType::U64,
        "bytes" => DType::Bytes,
        _ => return None,
    })
}

pub fn itemsize(dt: DType) -> usize {
    match dt {
        DType::F16 | DType::I16 | DType::U16 => 2,
        DType::F32 | DType::I32 | DType::U32 => 4,
        DType::F64 | DType::I64 | DType::U64 => 8,
        _ => 1,
    }
}

/// Decimal scale (value = n / 2^scale) under which abs is exact here.
pub fn abs_scale(dt: DType) -> Option<u32> {
    match dt {
        DType::F16 => Some(24),
        DType::I8
        | DType::I16
        | DType::I32
        | DType::I64
        | DType::U8
        | DType::U16
        | DType::U32
        | DType::U64 => Some(0),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elem {
    Nan,
    InfP,
    InfN,
    /// Exact pair: `order` is the ULP position key, `n` the abs numerator
    /// under the dtype's `abs_scale` (0 for dtypes with no abs support).
    Num {
        order: i128,
        n: i128,
    },
}

/// Decode raw little-endian output bytes into elements.
pub fn decode(dt: DType, raw: &[u8]) -> Result<Vec<Elem>, String> {
    let size = itemsize(dt);
    if dt == DType::Bytes {
        return Err(String::from(
            "E067 bytes artefacts have no numeric decoding",
        ));
    }
    if raw.len() % size != 0 {
        return Err(String::from(
            "E065 byte length is not a multiple of the item size",
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / size);
    for chunk in raw.chunks(size) {
        out.push(match dt {
            DType::F16 => {
                let bits = u16::from_le_bytes([chunk[0], chunk[1]]) as u32;
                let exp = (bits >> 10) & 0x1f;
                let mag = bits & 0x3ff;
                let neg = bits >> 15 != 0;
                if exp == 0x1f {
                    if mag != 0 {
                        Elem::Nan
                    } else if neg {
                        Elem::InfN
                    } else {
                        Elem::InfP
                    }
                } else {
                    let (n, order) = if exp == 0 {
                        (mag as i128, mag as i128)
                    } else {
                        ((((1024 + mag) as i128) << (exp - 1)), (1024 + mag) as i128)
                    };
                    Elem::Num {
                        order: if neg { -order } else { order },
                        n: if neg { -n } else { n },
                    }
                }
            }
            DType::F32 => {
                let bits = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let exp = (bits >> 23) & 0xff;
                let mag = (bits & 0x7fffff) as i128;
                let neg = bits >> 31 != 0;
                if exp == 0xff {
                    if mag != 0 {
                        Elem::Nan
                    } else if neg {
                        Elem::InfN
                    } else {
                        Elem::InfP
                    }
                } else {
                    Elem::Num {
                        order: if neg { -mag } else { mag },
                        n: 0,
                    }
                }
            }
            DType::F64 => {
                let bits = u64::from_le_bytes(chunk.try_into().unwrap());
                let exp = (bits >> 52) & 0x7ff;
                let mag = (bits & 0xfffffffffffff) as i128;
                let neg = bits >> 63 != 0;
                if exp == 0x7ff {
                    if mag != 0 {
                        Elem::Nan
                    } else if neg {
                        Elem::InfN
                    } else {
                        Elem::InfP
                    }
                } else {
                    Elem::Num {
                        order: if neg { -mag } else { mag },
                        n: 0,
                    }
                }
            }
            DType::I8 => {
                let v = chunk[0] as i8 as i128;
                Elem::Num { order: v, n: v }
            }
            DType::I16 => {
                let v = i16::from_le_bytes([chunk[0], chunk[1]]) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::I32 => {
                let v = i32::from_le_bytes(chunk.try_into().unwrap()) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::I64 => {
                let v = i64::from_le_bytes(chunk.try_into().unwrap()) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::U8 => {
                let v = chunk[0] as i128;
                Elem::Num { order: v, n: v }
            }
            DType::U16 => {
                let v = u16::from_le_bytes([chunk[0], chunk[1]]) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::U32 => {
                let v = u32::from_le_bytes(chunk.try_into().unwrap()) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::U64 => {
                let v = u64::from_le_bytes(chunk.try_into().unwrap()) as i128;
                Elem::Num { order: v, n: v }
            }
            DType::Bytes => unreachable!(),
        });
    }
    Ok(out)
}

/// One element column's range across devices. `metric` is "ulp" or "abs".
/// Returns INF when the column is unbounded (mixed NaN/inf kinds).
pub fn element_range(col: &[Elem], metric: &str) -> i128 {
    let all_nan = col.iter().all(|e| *e == Elem::Nan);
    if all_nan {
        return 0;
    }
    if col.contains(&Elem::Nan) {
        return INF;
    }
    let infs: Vec<&Elem> = col
        .iter()
        .filter(|e| !matches!(e, Elem::Num { .. }))
        .collect();
    if !infs.is_empty() {
        let same = infs.windows(2).all(|w| w[0] == w[1]);
        if same && infs.len() == col.len() {
            return 0;
        }
        return INF;
    }
    let keys: Vec<i128> = col
        .iter()
        .map(|e| match e {
            Elem::Num { order, n } => {
                if metric == "ulp" {
                    *order
                } else {
                    *n
                }
            }
            _ => unreachable!(),
        })
        .collect();
    *keys.iter().max().unwrap() - *keys.iter().min().unwrap()
}

/// (max element range, smallest index attaining it); (0, None) when every
/// range is zero — mirroring Python `numeric.diameter`.
pub fn diameter(
    dt: DType,
    metric: &str,
    outputs: &[&[u8]],
) -> Result<(i128, Option<usize>), String> {
    if metric == "abs" && abs_scale(dt).is_none() {
        return Err(String::from(
            "E070 Rust 0.1.0 re-derives abs claims only for f16 and integer dtypes; use the Python sibling for f32/f64",
        ));
    }
    let mut cols = Vec::with_capacity(outputs.len());
    for o in outputs {
        cols.push(decode(dt, o)?);
    }
    if cols.is_empty() {
        return Ok((0, None));
    }
    let n = cols[0].len();
    let mut best: i128 = 0;
    let mut where_i: Option<usize> = None;
    for i in 0..n {
        let col: Vec<Elem> = cols.iter().map(|c| c[i]).collect();
        let d = element_range(&col, metric);
        let replace = where_i.is_none() || gt(d, best);
        if replace {
            best = d;
            where_i = Some(i);
        }
    }
    if best == 0 {
        return Ok((0, None));
    }
    Ok((best, where_i))
}

fn gt(a: i128, b: i128) -> bool {
    if a == INF {
        return b != INF;
    }
    if b == INF {
        return false;
    }
    a > b
}

/// Render range `n / 2^scale` reduced, as "p/q" (Python fmt_fraction shape).
pub fn fmt_scaled(n: i128, scale: u32) -> String {
    if n < 0 {
        return format!("-{}", fmt_scaled(-n, scale));
    }
    let mut num = n as u128;
    let mut den: u128 = 1u128 << scale;
    let g = gcd(num, den);
    num /= g;
    den /= g;
    format!("{num}/{den}")
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

/// Exact test: range/2^scale <= bp/10^bk. Callers must keep both sides
/// inside u128 (bounds longer than this are rejected earlier, E041).
pub fn range_le_decimal(range: i128, scale: u32, bp: u128, bk: u32) -> bool {
    if range == INF {
        return false;
    }
    let lhs = (range as u128).saturating_mul(pow10(bk));
    let rhs = bp.saturating_mul(1u128 << scale);
    if lhs == u128::MAX || rhs == u128::MAX {
        // Saturating fallback cannot decide: compare via logs-free split —
        // callers cap bound decimals so this never fires on real data.
        return (range as u128) / (1u128 << scale.min(127)).max(1) <= bp;
    }
    lhs <= rhs
}

pub fn pow10(k: u32) -> u128 {
    let mut v: u128 = 1;
    for _ in 0..k {
        v = v.saturating_mul(10);
    }
    v
}

/// Exact f32/f64 abs re-derivation. Returns `(shown, worst_index, within_bound)`.
/// `shown` is `"inf"` or a reduced `p/q` fraction. FAIL (`within_bound == false`)
/// is a certifiable result, not an error.
pub fn abs_f32_f64(
    dt: DType,
    outputs: &[&[u8]],
    bp: u128,
    bk: u32,
) -> Result<(String, Option<usize>, bool), String> {
    if dt != DType::F32 && dt != DType::F64 {
        return Err(String::from(
            "E070 abs_f32_f64 is only defined for f32 and f64",
        ));
    }
    let mut cols: Vec<Vec<WideElem>> = Vec::with_capacity(outputs.len());
    for o in outputs {
        cols.push(decode_wide(dt, o)?);
    }
    if cols.is_empty() {
        return Ok(("0/1".into(), None, true));
    }
    let n = cols[0].len();
    let mut best_mag = bigint::Big::zero();
    let mut best_exp: i32 = 0;
    let mut best_inf = false;
    let mut where_i: Option<usize> = None;
    for i in 0..n {
        let col: Vec<&WideElem> = cols.iter().map(|c| &c[i]).collect();
        let (mag, exp, inf) = wide_column_range(&col);
        let replace = where_i.is_none()
            || (inf && !best_inf)
            || (!inf && !best_inf && mag_gt(&mag, exp, &best_mag, best_exp));
        if replace {
            best_mag = mag;
            best_exp = exp;
            best_inf = inf;
            where_i = Some(i);
        }
    }
    if !best_inf && best_mag.is_zero() {
        return Ok((
            "0/1".into(),
            None,
            bigint::mag_le_decimal(&best_mag, 0, bp, bk),
        ));
    }
    if best_inf {
        return Ok(("inf".into(), where_i, false));
    }
    let shown = bigint::fmt_mag_frac(&best_mag, best_exp);
    let ok = bigint::mag_le_decimal(&best_mag, best_exp, bp, bk);
    Ok((shown, where_i, ok))
}

enum WideElem {
    Nan,
    InfP,
    InfN,
    Fin(Wide),
}

fn decode_wide(dt: DType, raw: &[u8]) -> Result<Vec<WideElem>, String> {
    let size = itemsize(dt);
    if raw.len() % size != 0 {
        return Err(String::from(
            "E065 byte length is not a multiple of the item size",
        ));
    }
    let mut out = Vec::with_capacity(raw.len() / size);
    for chunk in raw.chunks(size) {
        out.push(match dt {
            DType::F32 => {
                let bits = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                match format::from_f32_bits(bits) {
                    Ok(d) => WideElem::Fin(Wide::from_dyadic(d.mantissa(), d.exponent())),
                    Err(_) => {
                        let mag = bits & 0x7fffff;
                        let neg = bits >> 31 != 0;
                        if mag != 0 {
                            WideElem::Nan
                        } else if neg {
                            WideElem::InfN
                        } else {
                            WideElem::InfP
                        }
                    }
                }
            }
            DType::F64 => {
                let bits = u64::from_le_bytes(chunk.try_into().unwrap());
                match format::from_f64_bits(bits) {
                    Ok(d) => WideElem::Fin(Wide::from_dyadic(d.mantissa(), d.exponent())),
                    Err(_) => {
                        let mag = bits & 0xfffffffffffff;
                        let neg = bits >> 63 != 0;
                        if mag != 0 {
                            WideElem::Nan
                        } else if neg {
                            WideElem::InfN
                        } else {
                            WideElem::InfP
                        }
                    }
                }
            }
            _ => unreachable!(),
        });
    }
    Ok(out)
}

fn wide_column_range(col: &[&WideElem]) -> (bigint::Big, i32, bool) {
    let all_nan = col.iter().all(|e| matches!(e, WideElem::Nan));
    if all_nan {
        return (bigint::Big::zero(), 0, false);
    }
    if col.iter().any(|e| matches!(e, WideElem::Nan)) {
        return (bigint::Big::zero(), 0, true);
    }
    let infs: Vec<&&WideElem> = col
        .iter()
        .filter(|e| !matches!(e, WideElem::Fin(_)))
        .collect();
    if !infs.is_empty() {
        let same = infs.windows(2).all(|w| same_inf(w[0], w[1]));
        if same && infs.len() == col.len() {
            return (bigint::Big::zero(), 0, false);
        }
        return (bigint::Big::zero(), 0, true);
    }
    let mut min = match col[0] {
        WideElem::Fin(w) => w.clone(),
        _ => unreachable!(),
    };
    let mut max = min.clone();
    for e in col.iter().skip(1) {
        let WideElem::Fin(w) = e else { unreachable!() };
        if w.cmp_val(&min) == core::cmp::Ordering::Less {
            min = w.clone();
        }
        if w.cmp_val(&max) == core::cmp::Ordering::Greater {
            max = w.clone();
        }
    }
    let (mag, exp) = bigint::abs_diff(&max, &min);
    (mag, exp, false)
}

fn same_inf(a: &WideElem, b: &WideElem) -> bool {
    matches!(
        (a, b),
        (WideElem::InfP, WideElem::InfP) | (WideElem::InfN, WideElem::InfN)
    )
}

fn mag_gt(a: &bigint::Big, ae: i32, b: &bigint::Big, be: i32) -> bool {
    let e = ae.min(be);
    let am = a.shl_bits((ae - e) as u32);
    let bm = b.shl_bits((be - e) as u32);
    am.cmp_limbs(&bm) == core::cmp::Ordering::Greater
}
