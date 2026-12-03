// ============================================================================
// mod_arith.v - Modular Arithmetic Units for ML-KEM / CRYSTALS-Kyber (q=3329)
//   - mod_add    : Combinational modular addition (a + b) mod 3329
//   - mod_sub    : Combinational modular subtraction (a - b) mod 3329
//   - barrett_mul: 2-stage pipelined modular multiplier (a * b) mod 3329
// ============================================================================
`include "kyber_pkg.vh"

module mod_add (
    input  wire [11:0] a,
    input  wire [11:0] b,
    output wire [11:0] y
);
    wire [12:0] sum = {1'b0, a} + {1'b0, b};
    wire [12:0] sub = sum - 13'd3329;
    assign y = sub[12] ? sum[11:0] : sub[11:0];
endmodule

module mod_sub (
    input  wire [11:0] a,
    input  wire [11:0] b,
    output wire [11:0] y
);
    wire [12:0] diff = {1'b0, a} - {1'b0, b};
    wire [12:0] fixed_val = diff + 13'd3329;
    assign y = diff[12] ? fixed_val[11:0] : diff[11:0];
endmodule

// 2-cycle pipelined Barrett reduction multiplier:
//   Stage 1 (valid_i -> valid_s1): p = a * b (24-bit), t_mul = p * 5039
//   Stage 2 (valid_s1 -> valid_o): t = t_mul >> 24, r = p - t*3329, cond sub
module barrett_mul (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        valid_i,
    input  wire [11:0] a,
    input  wire [11:0] b,
    output reg         valid_o,
    output reg  [11:0] y
);
    reg        valid_s1;
    reg [23:0] p_s1;

    // Stage 1: 12x12 multiplication
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            valid_s1 <= 1'b0;
            p_s1     <= 24'd0;
        end else begin
            valid_s1 <= valid_i;
            if (valid_i)
                p_s1 <= a * b;
        end
    end

    // Stage 2: Barrett reduction of 24-bit p_s1
    // m = floor(2^24 / 3329) = 5039
    wire [36:0] mu_prod  = p_s1 * 13'd5039;
    wire [12:0] quot     = mu_prod[36:24];
    wire [24:0] q_prod   = quot * 12'd3329;
    wire [24:0] rem_full = {1'b0, p_s1} - q_prod;
    wire [13:0] rem      = rem_full[13:0];
    wire [13:0] rem_sub  = rem - 14'd3329;
    wire [11:0] reduced  = rem_sub[13] ? rem[11:0] : rem_sub[11:0];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            valid_o <= 1'b0;
            y       <= 12'd0;
        end else begin
            valid_o <= valid_s1;
            if (valid_s1)
                y <= reduced;
        end
    end
endmodule
