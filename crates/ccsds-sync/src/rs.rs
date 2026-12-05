//! Reed-Solomon (255,223) ($E=16$) and (255,239) ($E=8$) coding with symbol interleaving and
//! virtual fill of CCSDS 131.0-B-6 §5 (SYNC-029, SYNC-030, SYNC-031, SYNC-032).
//!
//! Wire octets use the Berlekamp dual basis (§5.3.9, Annex F); internal arithmetic operates in
//! $\text{GF}(2^8)$ with $F(x) = x^8 + x^7 + x^2 + x + 1$ (§5.3.3).

use ccsds_core::{Error, ErrorKind, Result};

use crate::tm_coding_kernel::{conv_to_dual, dual_to_conv, gf_mul};

/// Codeword length in symbols: n = 2^8 - 1 = 255 (131.0-B-6 §5.3.2; SYNC-030).
pub const RS_CODEWORD_LEN: usize = 255;

/// Maximum parity length (2 * E for E = 16; 131.0-B-6 §5.3.2; SYNC-030).
const MAX_PARITY: usize = 32;

/// Maximum error-correction capability (E = 16; 131.0-B-6 §5.3.1; SYNC-030).
const MAX_E: usize = 16;

/// Lossless `u8` to `usize` widening usable in `const fn`.
#[inline]
#[expect(
    clippy::as_conversions,
    reason = "lossless u8 to usize widening in const fn"
)]
const fn u8_to_usize(x: u8) -> usize {
    x as usize
}

/// GF(2^8) antilog table (`exp[i] = alpha^i` for `i in 0..512`, `alpha = 2`).
/// Length 512 lets LLVM prove `u8 + u8 <= 510 < 512` with zero bounds-check panic paths (GEN-020).
const GF_EXP: [u8; 512] = build_gf_exp();
/// GF(2^8) log table (`log[alpha^i] = i` for non-zero elements).
const GF_LOG: [u8; 256] = build_gf_log();
/// Code generator polynomial for E = 16 (`g[0..=32]`, degree 32; 131.0-B-6 §5.3.4, Annex G).
const RS_GEN_E16: [u8; 33] = build_rs_gen_e16();
/// Code generator polynomial for E = 8 (`g[0..=16]`, degree 16; 131.0-B-6 §5.3.4, Annex G).
const RS_GEN_E8: [u8; 17] = build_rs_gen_e8();

const fn build_gf_exp() -> [u8; 512] {
    let mut exp = [0u8; 512];
    let mut x: u8 = 1;
    let mut i: usize = 0;
    // bound: 255 iterations (i = 0..255, non-zero elements of GF(2^8))
    while i < 255 {
        #[expect(
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            reason = "const table builder: i < 255 so i and i + 255 are < 512"
        )]
        {
            exp[i] = x;
            exp[i + 255] = x;
        }
        x = gf_mul(x, 2);
        i = i.saturating_add(1);
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    exp
}

const fn build_gf_log() -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut i: u8 = 0;
    // bound: 255 iterations (i = 0..255, non-zero elements of GF(2^8))
    while i < 255 {
        #[expect(
            clippy::indexing_slicing,
            reason = "const table builder: i < 255 and GF_EXP[i] < 256"
        )]
        {
            let v = GF_EXP[u8_to_usize(i)];
            log[u8_to_usize(v)] = i;
        }
        i = i.saturating_add(1);
    }
    log
}

const fn build_rs_gen_e16() -> [u8; 33] {
    let mut g = [0u8; 33];
    g[0] = 1;
    let mut deg: usize = 0;
    let mut j: usize = 112; // 128 - 16
    // bound: 32 iterations (j = 112..144, 2*E roots for E=16)
    while j < 144 {
        // 128 + 16
        let exp_idx = (11usize.saturating_mul(j)) % 255;
        #[expect(
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            reason = "const generator builder: exp_idx < 255, deg < 32"
        )]
        {
            let root = GF_EXP[exp_idx];
            let mut k = deg + 1;
            // bound: at most 32 iterations (k = deg + 1 down to 0, deg < 32)
            while k > 0 {
                g[k] = g[k - 1] ^ gf_mul(g[k], root);
                k -= 1;
            }
            g[0] = gf_mul(g[0], root);
            deg += 1;
        }
        j = j.saturating_add(1);
    }
    g
}

const fn build_rs_gen_e8() -> [u8; 17] {
    let mut g = [0u8; 17];
    g[0] = 1;
    let mut deg: usize = 0;
    let mut j: usize = 120; // 128 - 8
    // bound: 16 iterations (j = 120..136, 2*E roots for E=8)
    while j < 136 {
        // 128 + 8
        let exp_idx = (11usize.saturating_mul(j)) % 255;
        #[expect(
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            reason = "const generator builder: exp_idx < 255, deg < 16"
        )]
        {
            let root = GF_EXP[exp_idx];
            let mut k = deg + 1;
            // bound: at most 16 iterations (k = deg + 1 down to 0, deg < 16)
            while k > 0 {
                g[k] = g[k - 1] ^ gf_mul(g[k], root);
                k -= 1;
            }
            g[0] = gf_mul(g[0], root);
            deg += 1;
        }
        j = j.saturating_add(1);
    }
    g
}

/// Fast table-backed GF(2^8) multiplication.
#[inline]
const fn gf_mul_fast(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "u8 indices < 256 == GF_LOG.len(); u8 + u8 <= 510 < GF_EXP.len() (512)"
    )]
    {
        let la = GF_LOG[u8_to_usize(a)];
        let lb = GF_LOG[u8_to_usize(b)];
        let sum = u8_to_usize(la).saturating_add(u8_to_usize(lb));
        GF_EXP[sum]
    }
}

/// Multiplicative inverse in GF(2^8) for non-zero `a` (returns `0` for `0`).
#[inline]
const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    #[expect(
        clippy::indexing_slicing,
        reason = "u8 index < 256 == GF_LOG.len(); 0 <= la <= 254 implies 1 <= idx <= 255 < GF_EXP.len()"
    )]
    {
        let la = GF_LOG[u8_to_usize(a)];
        let idx = 255usize.saturating_sub(u8_to_usize(la));
        GF_EXP[idx]
    }
}

/// `alpha^(exp mod 255)` in GF(2^8).
#[inline]
const fn gf_pow_alpha(exp: usize) -> u8 {
    #[expect(
        clippy::indexing_slicing,
        reason = "exp % 255 < 255 < GF_EXP.len() (510)"
    )]
    GF_EXP[exp % 255]
}

/// Reed-Solomon error-correction capability `E` (131.0-B-6 §5.3.1; SYNC-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsCapability {
    /// `E = 16`: (255, 223) code with 32 parity symbols per codeword.
    E16,
    /// `E = 8`: (255, 239) code with 16 parity symbols per codeword.
    E8,
}

impl RsCapability {
    /// Symbol error-correction capability `E` (`16` or `8`).
    #[must_use]
    pub const fn e(self) -> usize {
        match self {
            Self::E16 => 16,
            Self::E8 => 8,
        }
    }

    /// Number of check symbols `2E` per codeword (`32` or `16`).
    #[must_use]
    pub const fn parity_len(self) -> usize {
        match self {
            Self::E16 => 32,
            Self::E8 => 16,
        }
    }

    /// Number of information symbols `k = 255 - 2E` per full codeword (`223` or `239`).
    #[must_use]
    pub const fn data_len(self) -> usize {
        match self {
            Self::E16 => 223,
            Self::E8 => 239,
        }
    }

    /// First consecutive root index `128 - E` (`112` or `120`; 131.0-B-6 §5.3.4).
    const fn fcr(self) -> usize {
        match self {
            Self::E16 => 112,
            Self::E8 => 120,
        }
    }

    /// Generator polynomial slice `g[0..=2E]`.
    const fn generator(self) -> &'static [u8] {
        match self {
            Self::E16 => &RS_GEN_E16,
            Self::E8 => &RS_GEN_E8,
        }
    }
}

/// Allowable Reed-Solomon symbol interleaving depth `I` (131.0-B-6 §5.3.5.1; SYNC-031).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterleaveDepth {
    /// `I = 1` (no interleaving).
    I1,
    /// `I = 2`.
    I2,
    /// `I = 3`.
    I3,
    /// `I = 4`.
    I4,
    /// `I = 5`.
    I5,
    /// `I = 8`.
    I8,
}

impl InterleaveDepth {
    /// Constructs an `InterleaveDepth` from its numeric value (`1, 2, 3, 4, 5, 8`; SYNC-031).
    ///
    /// # Errors
    /// Returns `InvalidConfig` for any other depth.
    pub const fn new(depth: usize) -> Result<Self> {
        match depth {
            1 => Ok(Self::I1),
            2 => Ok(Self::I2),
            3 => Ok(Self::I3),
            4 => Ok(Self::I4),
            5 => Ok(Self::I5),
            8 => Ok(Self::I8),
            _ => Err(Error::new(ErrorKind::InvalidConfig)),
        }
    }

    /// Numeric interleaving depth `I`.
    #[must_use]
    pub const fn get(self) -> usize {
        match self {
            Self::I1 => 1,
            Self::I2 => 2,
            Self::I3 => 3,
            Self::I4 => 4,
            Self::I5 => 5,
            Self::I8 => 8,
        }
    }
}

/// Validated Reed-Solomon codeblock configuration enforcing 131.0-B-6 §5.3 by construction
/// (RS-020; SYNC-031).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RsConfig {
    capability: RsCapability,
    interleave: InterleaveDepth,
    /// Per-codeword virtual fill `q` (`0 <= q < k`; total virtual fill is `Q = q * I`).
    virtual_fill_per_cw: usize,
}

impl RsConfig {
    /// Creates a validated Reed-Solomon configuration (131.0-B-6 §5.3.1–§5.3.8; SYNC-031).
    ///
    /// `virtual_fill_per_cw` is `q` (`0 <= q < k`), so total logical virtual fill is `Q = q * I`.
    ///
    /// # Errors
    /// Returns `InvalidConfig` if `virtual_fill_per_cw >= capability.data_len()`.
    pub const fn new(
        capability: RsCapability,
        interleave: InterleaveDepth,
        virtual_fill_per_cw: usize,
    ) -> Result<Self> {
        if virtual_fill_per_cw >= capability.data_len() {
            return Err(Error::new(ErrorKind::InvalidConfig));
        }
        Ok(Self {
            capability,
            interleave,
            virtual_fill_per_cw,
        })
    }

    /// Configured error-correction capability (`E16` or `E8`).
    #[must_use]
    pub const fn capability(self) -> RsCapability {
        self.capability
    }

    /// Configured interleaving depth (`I`).
    #[must_use]
    pub const fn interleave(self) -> InterleaveDepth {
        self.interleave
    }

    /// Per-codeword virtual fill length `q` (`0 <= q < k`).
    #[must_use]
    pub const fn virtual_fill_per_cw(self) -> usize {
        self.virtual_fill_per_cw
    }

    /// Transmitted information block length in octets: `(k - q) * I` (131.0-B-6 §5.3.7.3).
    #[must_use]
    pub const fn info_len(self) -> usize {
        self.capability
            .data_len()
            .saturating_sub(self.virtual_fill_per_cw)
            .saturating_mul(self.interleave.get())
    }

    /// Transmitted parity length in octets: `2 * E * I` (131.0-B-6 §5.3.8.1).
    #[must_use]
    pub const fn parity_len(self) -> usize {
        self.capability
            .parity_len()
            .saturating_mul(self.interleave.get())
    }

    /// Total transmitted codeblock length in octets: `(255 - q) * I` (131.0-B-6 §5.3.8.1).
    #[must_use]
    pub const fn codeblock_len(self) -> usize {
        RS_CODEWORD_LEN
            .saturating_sub(self.virtual_fill_per_cw)
            .saturating_mul(self.interleave.get())
    }
}

/// Summary returned by [`rs_decode`] (131.0-B-6 §5.3; SYNC-032).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RsDecoded {
    info_len: usize,
    corrected_symbols: usize,
}

impl RsDecoded {
    /// Number of decoded information octets written to `out`.
    #[must_use]
    pub const fn info_len(&self) -> usize {
        self.info_len
    }

    /// Total number of symbol errors corrected across all interleaved codewords.
    #[must_use]
    pub const fn corrected_symbols(&self) -> usize {
        self.corrected_symbols
    }
}

/// Computes `2E` conventional-basis parity symbols for one codeword of `k - q` conventional-basis
/// information symbols (leading `q` virtual-fill zeros contribute zero to the LFSR).
fn rs_encode_cw_conv(cap: RsCapability, info_conv: &[u8], parity_out: &mut [u8; MAX_PARITY]) {
    let n_par = cap.parity_len();
    let gen_poly = cap.generator();
    *parity_out = [0u8; MAX_PARITY];
    let top_idx = n_par.saturating_sub(1);

    for &sym in info_conv {
        let fb = sym ^ parity_out.get(top_idx).copied().unwrap_or(0);
        // Shift parity register up by 1 and XOR with fb * gen_poly[j].
        let mut prev = parity_out[0];
        let g_0 = gen_poly.first().copied().unwrap_or(0);
        parity_out[0] = gf_mul_fast(fb, g_0);
        for (slot, &g_j) in parity_out
            .iter_mut()
            .skip(1)
            .take(top_idx)
            .zip(gen_poly.iter().skip(1))
        {
            let cur = *slot;
            *slot = prev ^ gf_mul_fast(fb, g_j);
            prev = cur;
        }
    }
}

/// Evaluates all `2E` syndromes of a 255-symbol conventional-basis codeword.
/// Returns `true` if all syndromes are zero.
fn compute_syndromes(
    cap: RsCapability,
    cw: &[u8; RS_CODEWORD_LEN],
    syn: &mut [u8; MAX_PARITY],
) -> bool {
    let n_par = cap.parity_len();
    let fcr = cap.fcr();
    *syn = [0u8; MAX_PARITY];
    let mut all_zero = true;

    for (s, slot) in syn.iter_mut().enumerate().take(n_par) {
        let root_exp = 11usize.saturating_mul(fcr.saturating_add(s)) % 255;
        let root = gf_pow_alpha(root_exp);
        let mut acc: u8 = 0;
        for &byte in cw {
            acc = gf_mul_fast(acc, root) ^ byte;
        }
        *slot = acc;
        if acc != 0 {
            all_zero = false;
        }
    }
    all_zero
}

/// Berlekamp-Massey algorithm: computes the error locator polynomial `Lambda(x)` and its degree
/// `L <= max_e` from the `n_par` syndromes (at least one syndrome must be non-zero).
fn berlekamp_massey(
    n_par: usize,
    max_e: usize,
    syn: &[u8; MAX_PARITY],
) -> Result<([u8; MAX_E + 2], usize)> {
    let mut c_poly = [0u8; MAX_E + 2];
    let mut b_poly = [0u8; MAX_E + 2];
    c_poly[0] = 1;
    b_poly[0] = 1;
    let mut l_deg: usize = 0;
    let mut m_shift: usize = 1;
    let mut b_disc: u8 = 1;

    for n in 0..n_par {
        let mut d = syn.get(n).copied().unwrap_or(0);
        for i in 1..=l_deg {
            let ci = c_poly.get(i).copied().unwrap_or(0);
            let si = syn.get(n.saturating_sub(i)).copied().unwrap_or(0);
            d ^= gf_mul_fast(ci, si);
        }

        if d == 0 {
            m_shift = m_shift.saturating_add(1);
        } else {
            let t_poly = c_poly;
            let coef = gf_mul_fast(d, gf_inv(b_disc));
            for (slot, &bi) in c_poly
                .iter_mut()
                .take(max_e.saturating_add(1))
                .skip(m_shift)
                .zip(b_poly.iter())
            {
                *slot ^= gf_mul_fast(coef, bi);
            }
            if l_deg.saturating_mul(2) <= n {
                l_deg = n.saturating_add(1).saturating_sub(l_deg);
                if l_deg > max_e {
                    return Err(Error::new(ErrorKind::Malformed));
                }
                b_poly = t_poly;
                b_disc = d;
                m_shift = 1;
            } else {
                m_shift = m_shift.saturating_add(1);
            }
        }
    }

    Ok((c_poly, l_deg))
}

/// Decodes one 255-symbol conventional-basis codeword in place, returning the number of corrected
/// symbols or `Err(Malformed)` if uncorrectable or if an error falls in virtual fill `[0, q)`.
fn rs_decode_cw_conv(cap: RsCapability, q: usize, cw: &mut [u8; RS_CODEWORD_LEN]) -> Result<usize> {
    let n_par = cap.parity_len();
    let max_e = cap.e();
    let fcr = cap.fcr();

    let mut syn = [0u8; MAX_PARITY];
    if compute_syndromes(cap, cw, &mut syn) {
        return Ok(0);
    }

    let (c_poly, l_deg) = berlekamp_massey(n_par, max_e, &syn)?;

    // Chien search: find all p in 0..255 where Lambda(X_p^-1) == 0,
    // with X_p = beta^(254 - p), X_p^-1 = beta^((p + 1) % 255), beta = alpha^11.
    let mut err_positions = [0usize; MAX_E];
    let mut found: usize = 0;
    for p in 0..RS_CODEWORD_LEN {
        let x_inv_exp = 11usize.saturating_mul(p.saturating_add(1) % 255) % 255;
        let x_inv = gf_pow_alpha(x_inv_exp);
        let mut eval: u8 = 0;
        let mut x_pow: u8 = 1;
        for &ci in c_poly.iter().take(l_deg.saturating_add(1)) {
            eval ^= gf_mul_fast(ci, x_pow);
            x_pow = gf_mul_fast(x_pow, x_inv);
        }
        if eval == 0 {
            if p < q {
                return Err(Error::new(ErrorKind::Malformed));
            }
            for slot in err_positions.iter_mut().skip(found).take(1) {
                *slot = p;
            }
            found = found.saturating_add(1);
        }
    }

    if found != l_deg {
        return Err(Error::new(ErrorKind::Malformed));
    }

    // Error evaluator polynomial Omega(x) = S(x) * Lambda(x) mod x^(2E).
    let mut omega = [0u8; MAX_PARITY];
    for (i, slot) in omega.iter_mut().enumerate().take(n_par) {
        let mut acc: u8 = 0;
        let limit = i.min(l_deg);
        for j in 0..=limit {
            let cj = c_poly.get(j).copied().unwrap_or(0);
            let sij = syn.get(i.saturating_sub(j)).copied().unwrap_or(0);
            acc ^= gf_mul_fast(cj, sij);
        }
        *slot = acc;
    }

    // Forney algorithm: e_p = X^(1 - fcr) * Omega(X^-1) / Lambda'(X^-1).
    // Since Lambda has `l_deg` distinct roots over GF(2^8), Lambda'(X_p^-1) is non-zero.
    for &p in err_positions.iter().take(found) {
        let x_inv_exp = 11usize.saturating_mul(p.saturating_add(1) % 255) % 255;
        let x_inv = gf_pow_alpha(x_inv_exp);

        let mut num: u8 = 0;
        let mut x_pow: u8 = 1;
        for &oi in omega.iter().take(n_par) {
            num ^= gf_mul_fast(oi, x_pow);
            x_pow = gf_mul_fast(x_pow, x_inv);
        }

        let mut den: u8 = 0;
        let x_inv_sq = gf_mul_fast(x_inv, x_inv);
        let mut x_even: u8 = 1;
        for &ci in c_poly
            .iter()
            .take(l_deg.saturating_add(1))
            .skip(1)
            .step_by(2)
        {
            den ^= gf_mul_fast(ci, x_even);
            x_even = gf_mul_fast(x_even, x_inv_sq);
        }

        let scale_exp = x_inv_exp.saturating_mul(fcr.saturating_sub(1)) % 255;
        let scale = gf_pow_alpha(scale_exp);
        let err_val = gf_mul_fast(gf_mul_fast(scale, num), gf_inv(den));
        for slot in cw.iter_mut().skip(p).take(1) {
            *slot ^= err_val;
        }
    }

    Ok(found)
}

/// Encodes `info` into a Reed-Solomon codeblock in `out` according to `config`, returning the
/// total codeblock length `(255 - q) * I` (131.0-B-6 §5.3; SYNC-029, SYNC-030, SYNC-031).
///
/// The information octets are copied unchanged into `out[..info.len()]`, followed by `2 * E * I`
/// interleaved Berlekamp dual-basis check symbols.
///
/// # Errors
/// - `LengthMismatch` if `info.len() != config.info_len()`.
/// - `BufferTooSmall { needed }` if `out.len() < config.codeblock_len()`, leaving `out` untouched
///   (API-022).
pub fn rs_encode(config: RsConfig, info: &[u8], out: &mut [u8]) -> Result<usize> {
    let expected_info = config.info_len();
    if info.len() != expected_info {
        return Err(Error::new(ErrorKind::LengthMismatch));
    }
    let needed = config.codeblock_len();
    if out.len() < needed {
        return Err(Error::buffer_too_small(needed));
    }

    // Copy information octets directly (systematic code, already in wire dual basis).
    for (dst, &src) in out.iter_mut().zip(info.iter()) {
        *dst = src;
    }

    let depth = config.interleave().get();
    let cap = config.capability();
    let sym_per_cw = cap.data_len().saturating_sub(config.virtual_fill_per_cw());
    let n_par = cap.parity_len();

    let mut cw_info_conv = [0u8; RS_CODEWORD_LEN];
    let mut parity_conv = [0u8; MAX_PARITY];

    for m in 0..depth {
        for (slot, &wire) in cw_info_conv
            .iter_mut()
            .take(sym_per_cw)
            .zip(info.iter().skip(m).step_by(depth))
        {
            *slot = dual_to_conv(wire);
        }
        let info_slice = cw_info_conv.get(..sym_per_cw).unwrap_or(&[]);
        rs_encode_cw_conv(cap, info_slice, &mut parity_conv);

        // Parity symbols in LFSR are stored low-degree first (`parity_conv[0]` is x^0,
        // `parity_conv[n_par - 1]` is x^(2E-1)); transmit highest degree first.
        for (slot, &p_conv) in out
            .iter_mut()
            .skip(expected_info.saturating_add(m))
            .step_by(depth)
            .zip(parity_conv.iter().take(n_par).rev())
        {
            *slot = conv_to_dual(p_conv);
        }
    }

    Ok(needed)
}

/// Decodes a Reed-Solomon codeblock from `codeblock` into `out` according to `config`
/// (131.0-B-6 §5.3; SYNC-029, SYNC-031, SYNC-032).
///
/// Corrects up to `E` symbol errors in each of the `I` interleaved codewords and writes the
/// `(k - q) * I` corrected information octets into `out`.
///
/// # Errors
/// - `LengthMismatch` if `codeblock.len() != config.codeblock_len()`.
/// - `BufferTooSmall { needed }` if `out.len() < config.info_len()`, leaving `out` untouched
///   (API-022).
/// - `Malformed` if any interleaved codeword has uncorrectable errors or an error located in the
///   virtual fill region `[0, q)`.
pub fn rs_decode(config: RsConfig, codeblock: &[u8], out: &mut [u8]) -> Result<RsDecoded> {
    let expected_cb = config.codeblock_len();
    if codeblock.len() != expected_cb {
        return Err(Error::new(ErrorKind::LengthMismatch));
    }
    let info_len = config.info_len();
    if out.len() < info_len {
        return Err(Error::buffer_too_small(info_len));
    }

    let depth = config.interleave().get();
    let cap = config.capability();
    let q = config.virtual_fill_per_cw();
    let tx_info = cap.data_len().saturating_sub(q);

    let mut total_corrected: usize = 0;

    for m in 0..depth {
        let mut cw = [0u8; RS_CODEWORD_LEN];
        for (slot, &wire) in cw
            .iter_mut()
            .skip(q)
            .zip(codeblock.iter().skip(m).step_by(depth))
        {
            *slot = dual_to_conv(wire);
        }
        let corrected = rs_decode_cw_conv(cap, q, &mut cw)?;
        total_corrected = total_corrected.saturating_add(corrected);

        for (slot, &sym_conv) in out
            .iter_mut()
            .skip(m)
            .step_by(depth)
            .zip(cw.iter().skip(q).take(tx_info))
        {
            *slot = conv_to_dual(sym_conv);
        }
    }

    Ok(RsDecoded {
        info_len,
        corrected_symbols: total_corrected,
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        GF_EXP, GF_LOG, InterleaveDepth, RS_GEN_E8, RS_GEN_E16, RsCapability, RsConfig,
        build_gf_exp, build_gf_log, build_rs_gen_e8, build_rs_gen_e16, gf_inv, rs_decode,
        rs_encode,
    };
    use crate::tm_coding_kernel::{conv_to_dual, dual_to_conv};
    use ccsds_core::{ErrorDetail, ErrorKind};

    #[test]
    fn dual_basis_is_exact_bijection_and_generators_match_annex_g() {
        // req: SYNC-029, SYNC-030
        assert_eq!(build_gf_exp(), GF_EXP);
        assert_eq!(build_gf_log(), GF_LOG);
        assert_eq!(build_rs_gen_e16(), RS_GEN_E16);
        assert_eq!(build_rs_gen_e8(), RS_GEN_E8);
        assert_eq!(gf_inv(0), 0);
        // Exercise berlekamp_massey l_deg > max_e rejection through rs_decode (9 errors in E=8).
        let mut bm_overflow = [0u8; 255];
        for (pos, conv_val) in [
            (9usize, 219u8),
            (14, 24),
            (18, 20),
            (73, 130),
            (79, 166),
            (94, 158),
            (115, 251),
            (118, 222),
            (212, 153),
        ] {
            bm_overflow[pos] = conv_to_dual(conv_val);
        }
        let cfg8 = RsConfig::new(RsCapability::E8, InterleaveDepth::I1, 0).unwrap();
        let mut out8 = [0u8; 239];
        assert_eq!(
            rs_decode(cfg8, &bm_overflow, &mut out8).unwrap_err().kind(),
            ErrorKind::Malformed
        );
        for x in 0u8..=255 {
            assert_eq!(dual_to_conv(conv_to_dual(x)), x);
            assert_eq!(conv_to_dual(dual_to_conv(x)), x);
        }
        // Annex G E=16 first 9 coefficients and G16
        assert_eq!(
            &RS_GEN_E16[..9],
            &[0x01, 0x5B, 0x7F, 0x56, 0x10, 0x1E, 0x0D, 0xEB, 0x61]
        );
        assert_eq!(RS_GEN_E16[16], 0x71);
        for i in 0..=32 {
            assert_eq!(RS_GEN_E16[i], RS_GEN_E16[32 - i]);
        }
        // Annex G E=8 coefficients
        assert_eq!(
            &RS_GEN_E8[..9],
            &[0x01, 0xA5, 0x69, 0x1B, 0x9F, 0x68, 0x98, 0x65, 0x4A]
        );
        for i in 0..=16 {
            assert_eq!(RS_GEN_E8[i], RS_GEN_E8[16 - i]);
        }
    }

    #[test]
    fn config_validates_interleave_and_virtual_fill() {
        // req: SYNC-031
        for d in [1, 2, 3, 4, 5, 8] {
            assert_eq!(InterleaveDepth::new(d).unwrap().get(), d);
        }
        for bad in [0, 6, 7, 9, 16] {
            assert_eq!(
                InterleaveDepth::new(bad).unwrap_err().kind(),
                ErrorKind::InvalidConfig
            );
        }
        assert!(RsConfig::new(RsCapability::E16, InterleaveDepth::I5, 0).is_ok());
        assert_eq!(
            RsConfig::new(RsCapability::E16, InterleaveDepth::I1, 223)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
        assert_eq!(
            RsConfig::new(RsCapability::E8, InterleaveDepth::I1, 239)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );
    }

    #[test]
    fn rs_e16_and_e8_correct_up_to_e_errors_and_reject_e_plus_1() {
        // req: SYNC-030, SYNC-032
        for (cap, max_e) in [(RsCapability::E16, 16usize), (RsCapability::E8, 8usize)] {
            let cfg = RsConfig::new(cap, InterleaveDepth::I1, 0).unwrap();
            let mut info = [0u8; 239];
            for (i, b) in info.iter_mut().enumerate() {
                *b = i.to_le_bytes()[0].wrapping_mul(37).wrapping_add(11);
            }
            let info_slice = &info[..cfg.info_len()];
            let mut cb = [0u8; 255];
            let n = rs_encode(cfg, info_slice, &mut cb).unwrap();
            assert_eq!(n, 255);

            // Clean decode
            let mut out = [0u8; 239];
            let d = rs_decode(cfg, &cb, &mut out[..cfg.info_len()]).unwrap();
            assert_eq!(d.info_len(), cfg.info_len());
            assert_eq!(d.corrected_symbols(), 0);
            assert_eq!(&out[..cfg.info_len()], info_slice);

            // Corrupt exactly E symbols (spanning info + parity)
            let mut corrupted = cb;
            for k in 0..max_e {
                corrupted[k * 15] ^= k.to_le_bytes()[0].wrapping_add(1);
            }
            let d = rs_decode(cfg, &corrupted, &mut out[..cfg.info_len()]).unwrap();
            assert_eq!(d.corrected_symbols(), max_e);
            assert_eq!(&out[..cfg.info_len()], info_slice);

            // Corrupt E + 1 symbols -> Malformed
            corrupted[254] ^= 0xFF;
            assert_eq!(
                rs_decode(cfg, &corrupted, &mut out[..cfg.info_len()])
                    .unwrap_err()
                    .kind(),
                ErrorKind::Malformed
            );
        }
    }

    #[test]
    fn rs_interleaved_and_shortened_codeblocks() {
        // req: SYNC-031, SYNC-032
        // I = 5, E = 16, q = 0 -> 1115 info -> 1275 codeblock; burst of 80 consecutive errors!
        let cfg = RsConfig::new(RsCapability::E16, InterleaveDepth::I5, 0).unwrap();
        assert_eq!(cfg.info_len(), 1115);
        assert_eq!(cfg.parity_len(), 160);
        assert_eq!(cfg.codeblock_len(), 1275);

        let mut info = [0u8; 1115];
        for (i, b) in info.iter_mut().enumerate() {
            *b = (i % 251).to_le_bytes()[0];
        }
        let mut cb = [0u8; 1275];
        assert_eq!(rs_encode(cfg, &info, &mut cb).unwrap(), 1275);
        // 80 consecutive corrupted symbols = 16 per interleaved codeword
        for b in &mut cb[100..180] {
            *b ^= 0xA5;
        }
        let mut out = [0u8; 1115];
        let d = rs_decode(cfg, &cb, &mut out).unwrap();
        assert_eq!(d.corrected_symbols(), 80);
        assert_eq!(out, info);

        // Shortened codeblock: E=16, I=2, q=100 -> 246 info -> 310 codeblock
        let scfg = RsConfig::new(RsCapability::E16, InterleaveDepth::I2, 100).unwrap();
        assert_eq!(scfg.info_len(), 246);
        assert_eq!(scfg.codeblock_len(), 310);
        let mut scb = [0u8; 310];
        assert_eq!(rs_encode(scfg, &info[..246], &mut scb).unwrap(), 310);
        scb[0] ^= 0x55;
        scb[1] ^= 0xAA;
        let mut sout = [0u8; 246];
        let sd = rs_decode(scfg, &scb, &mut sout).unwrap();
        assert_eq!(sd.corrected_symbols(), 2);
        assert_eq!(&sout[..], &info[..246]);

        // A received shortened codeblock whose closest full-length codeword has a non-zero
        // symbol in the virtual-fill prefix (p < q) must be rejected as Malformed.
        let full_cfg = RsConfig::new(RsCapability::E16, InterleaveDepth::I1, 0).unwrap();
        let short_cfg = RsConfig::new(RsCapability::E16, InterleaveDepth::I1, 10).unwrap();
        let mut full_msg = [0u8; 223];
        full_msg[0] = 0x55;
        let mut full_cb = [0u8; 255];
        assert_eq!(rs_encode(full_cfg, &full_msg, &mut full_cb).unwrap(), 255);
        let mut short_out = [0xEEu8; 213];
        assert_eq!(
            rs_decode(short_cfg, &full_cb[10..], &mut short_out)
                .unwrap_err()
                .kind(),
            ErrorKind::Malformed
        );
        assert_eq!(short_out, [0xEEu8; 213]);
    }

    #[test]
    fn rs_errors_leave_output_untouched() {
        // req: SYNC-032
        let cfg = RsConfig::new(RsCapability::E16, InterleaveDepth::I1, 0).unwrap();
        let mut out = [0xEEu8; 255];
        assert_eq!(
            rs_encode(cfg, &[0u8; 10], &mut out).unwrap_err().kind(),
            ErrorKind::LengthMismatch
        );
        let err = rs_encode(cfg, &[0u8; 223], &mut out[..254]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(255));
        assert_eq!(out, [0xEEu8; 255]);

        assert_eq!(
            rs_decode(cfg, &[0u8; 100], &mut out).unwrap_err().kind(),
            ErrorKind::LengthMismatch
        );
        let err = rs_decode(cfg, &[0u8; 255], &mut out[..222]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BufferTooSmall);
        assert_eq!(err.detail(), ErrorDetail::Needed(223));
        assert_eq!(out, [0xEEu8; 255]);
    }
}
