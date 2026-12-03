// ============================================================================
// kyber_pkg.vh - Shared parameters for FIPS 203 ML-KEM / CRYSTALS-Kyber RTL
// ============================================================================
`ifndef KYBER_PKG_VH
`define KYBER_PKG_VH

`define KYBER_N        256
`define KYBER_Q        12'd3329
`define KYBER_INV_N2   12'd3303    // 128^-1 mod 3329
`define BARRETT_M      13'd5039    // floor(2^24 / 3329)

// Accelerator OpCodes (kyber_soc_top CTRL[3:1])
`define OP_KECCAK      3'd0
`define OP_PARSE       3'd1
`define OP_CBD         3'd2
`define OP_NTT         3'd3
`define OP_INTT        3'd4
`define OP_POLYMAC     3'd5
`define OP_ENCODE      3'd6
`define OP_DECODE      3'd7

// Keccak / SHA3 / SHAKE Modes
`define KECCAK_SHA3_256  2'd0
`define KECCAK_SHA3_512  2'd1
`define KECCAK_SHAKE128  2'd2
`define KECCAK_SHAKE256  2'd3

`endif
