# TM channel coding: Reed-Solomon (255,223)/(255,239) and convolutional (rate 1/2, K=7) — CCSDS 131.0-B-6 §4, §5

**Implemented in:** `ccsds-sync` (Layer 1) · **Reference:** `specs/pdf/131x0b6ec1.pdf` ([how to download](../../specs/README.md)) · **Acronyms:** [glossary](../glossary.md)

This document specifies the Reed-Solomon (§5) and basic convolutional (§4.3) channel coding functions of CCSDS 131.0-B-6. Punctured convolutional codes (§4.4), Turbo codes (§7), LDPC codes (§8), and Transfer Frame slicing (§3.2–§3.3) are outside v1.0 scope ([roadmap](../08-roadmap.md) §7).

## 1. Reed-Solomon coding (§5)

### 1.1 Finite field and dual-basis representation (§5.3.3, §5.3.9, Annex F)

Symbols are 8-bit elements of $\text{GF}(2^8)$ defined by the field generator polynomial:

$$F(x) = x^8 + x^7 + x^2 + x + 1$$

Wire octets are transmitted in the **Berlekamp dual basis** $[z_0, z_1, \dots, z_7]$ ($z_0$ MSB, transmitted first). Conversion between conventional polynomial basis $[u_7, u_6, \dots, u_0]$ and dual basis $[z_0, \dots, z_7]$ uses the invertible $8 \times 8$ binary matrices $T_{\alpha\ell}$ and $T_{\alpha\ell}^{-1}$ of §5.3.9.3 and Annex F:

- Conventional to dual ($T_{\alpha\ell}$ row octets for $u_7 \dots u_0$): `8D EF EC 86 FA 99 AF 7B`.
- Dual to conventional ($T_{\alpha\ell}^{-1}$ row octets for $z_0 \dots z_7$): `C5 42 2E FD F0 79 AC CC`.

### 1.2 Code generator polynomial (§5.3.1–§5.3.4, Annex G)

Codeword length is $n = 255$ symbols, with error-correction capability $E \in \{16, 8\}$:

- **$E = 16$**: $(255, 223)$ code ($k = 223$ information symbols, $2E = 32$ check symbols).
- **$E = 8$**: $(255, 239)$ code ($k = 239$ information symbols, $2E = 16$ check symbols).

The systematic code generator polynomial over $\text{GF}(2^8)$ is:

$$g(x) = \prod_{j=128-E}^{127+E} (x - \alpha^{11j}) = \sum_{i=0}^{2E} G_i x^i, \quad F(\alpha) = 0$$

### 1.3 Interleaving and virtual fill (§5.3.5–§5.3.8)

- Allowable interleaving depths are $I \in \{1, 2, 3, 4, 5, 8\}$ (§5.3.5.1).
- Optional virtual fill is $Q = q \cdot I$ all-zero symbols ($0 \le q < k$), inserted logically before the transmitted codeblock and never transmitted (§5.3.7, §5.3.8.2).
- A transmitted codeblock contains $(k - q) \cdot I$ information octets followed by $2E \cdot I$ check symbols, for a total of $(255 - q) \cdot I$ octets. Transmitted octet at index $j \cdot I + m$ ($0 \le m < I$) belongs to interleaved codeword $m$ at logical symbol index $q + j$.

## 2. Basic convolutional coding (§4.3)

The basic convolutional code (§4.3.1, Figure 4-1) has:

- Code rate $r = 1/2$ bit per symbol, constraint length $K = 7$ (6 delay elements, 64 states).
- Connection vectors $G_1 = 1111001_2$ ($171_8$) and $G_2 = 1011011_2$ ($133_8$), with symbol inversion on the $G_2$ output path.
- Output symbol order (§4.3.2): $C_1(1), \overline{C_2(1)}, C_1(2), \overline{C_2(2)}, \dots$, packed MSB first into octets (2 output octets per input octet).
- For terminated block encoding, a trailing zero octet (8 zero bits, at least $K - 1 = 6$ tail bits) returns the encoder shift register to state `0`, producing $2(N + 1)$ symbol octets for an $N$-octet input.

## 3. Requirements

| ID | Requirement | Source | Verif. |
|---|---|---|---|
| SYNC-029 | The Reed-Solomon finite field SHALL be $\text{GF}(2^8)$ with $F(x) = x^8 + x^7 + x^2 + x + 1$, and wire symbols SHALL use the Berlekamp dual basis transformed via $T_{\alpha\ell}$ and $T_{\alpha\ell}^{-1}$, which SHALL be exact inverses over all 256 octet values. | 131.0 §5.3.3, §5.3.9, Annex F | T/V/P |
| SYNC-030 | Reed-Solomon encoding SHALL support both $E = 16$ (255,223) and $E = 8$ (255,239) systematic codes with generator polynomial $g(x) = \prod_{j=128-E}^{127+E}(x - \alpha^{11j})$, leaving the information octets unchanged and appending $2E$ dual-basis check symbols per codeword. | 131.0 §5.3.1–§5.3.4, §5.3.9, Annex G | T/V/P |
| SYNC-031 | Reed-Solomon configuration SHALL validate the error-correction capability ($E \in \{16, 8\}$), interleaving depth ($I \in \{1, 2, 3, 4, 5, 8\}$), and per-codeword virtual fill ($0 \le q < k$) at construction time (RS-020), rejecting invalid values with `InvalidConfig`. Interleaving SHALL place transmitted octet $j \cdot I + m$ in codeword $m$ at logical index $q + j$. | 131.0 §5.3.5–§5.3.8; RS-020 | T/V |
| SYNC-032 | Reed-Solomon decoding SHALL correct up to $E$ symbol errors in each interleaved codeword (up to $E \cdot I$ errors across a codeblock) and SHALL reject uncorrectable codewords (including error locations falling inside virtual fill $[0, q)$) with `Malformed`. Input length mismatch SHALL fail with `LengthMismatch` and an undersized output buffer with `BufferTooSmall{needed}`, leaving the output buffer untouched on error. | 131.0 §5.3; API-022 | T/V |
| SYNC-033 | Basic convolutional encoding SHALL implement rate 1/2, $K = 7$, $G_1 = 171_8$, $G_2 = 133_8$ with output inversion on $G_2$, emitting $C_1(i), \overline{C_2(i)}$ MSB first (2 output octets per input octet). Terminated encoding SHALL append one zero flush octet so the encoder ends in state `0`. Undersized output buffers SHALL fail with `BufferTooSmall{needed}` without modifying the output buffer. | 131.0 §4.3.1–§4.3.2, Fig. 4-1; API-022 | T/V/P |
| SYNC-034 | Hard-decision Viterbi decoding for the basic rate-1/2, $K = 7$ convolutional code SHALL decode terminated symbol streams in bounded stack memory (`no_std`, no heap), recovering error-free streams exactly and correcting channel bit errors within the code's free distance. Odd-length symbol inputs SHALL fail with `LengthMismatch`, inputs shorter than 2 octets with `Incomplete`, and undersized output buffers with `BufferTooSmall{needed}` without modifying the output buffer. | 131.0 §4.3; GEN-010, API-022 | T/V |
| SYNC-035 | All TM channel coding types and functions SHALL be `no_std`, deterministic, panic-free, and free of `unsafe`. | GEN-020, GEN-030, GEN-070 | T/I |

## 4. Test-vector categories

Conformance vectors live in `test-vectors/tm-coding/`:

- `rs_255_223.json`: Reed-Solomon $E = 16$ encode and decode across $I \in \{1, 2, 5, 8\}$, full and shortened (virtual fill $q > 0$) codeblocks, clean decode, up to $E$ symbol errors per codeword corrected, $E + 1$ errors rejected with `Malformed`, and length/buffer errors.
- `rs_255_239.json`: Reed-Solomon $E = 8$ encode and decode, clean decode, up to 8 symbol errors corrected, 9 errors rejected with `Malformed`.
- `conv_r12_k7.json`: Basic rate-1/2 $K = 7$ convolutional encode (raw and terminated) and hard-decision Viterbi decode (clean, single and multi-bit channel errors corrected, and error cases `LengthMismatch`, `Incomplete`, `BufferTooSmall`).
