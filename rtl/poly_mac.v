// ============================================================================
// poly_mac.v - Pointwise Polynomial Multiply-Accumulate (FIPS 203 BaseMul)
//   Computes Acc[i] = (acc_en ? Acc_old[i] : 0) + BaseMul(A, B)[i] mod 3329
//   for 128 quadratic pairs (2i, 2i+1) over Z_q[X]/(X^2 - gamma_i).
//   Latency: 128 * 7 + 1 = 897 cycles using 2 Barrett multipliers.
// ============================================================================
`include "kyber_pkg.vh"

module poly_mac (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire        acc_en,     // 0: overwrite Acc, 1: accumulate into Acc
    output reg         busy,
    output reg         done,

    // Twiddle ROM interface (reads ZETAS[64 + pair[6:1]])
    output wire [6:0]  tw_addr,
    input  wire [11:0] tw_zeta,

    // Read ports for Bank A, Bank B, and Bank Acc
    output reg  [7:0]  raddr0,
    output reg  [7:0]  raddr1,
    input  wire [11:0] a_rdata0,
    input  wire [11:0] a_rdata1,
    input  wire [11:0] b_rdata0,
    input  wire [11:0] b_rdata1,
    input  wire [11:0] acc_rdata0,
    input  wire [11:0] acc_rdata1,

    // Write ports for Bank Acc
    output reg         acc_we0,
    output reg  [7:0]  acc_waddr0,
    output reg  [11:0] acc_wdata0,
    output reg         acc_we1,
    output reg  [7:0]  acc_waddr1,
    output reg  [11:0] acc_wdata1
);

    localparam ST_IDLE = 3'd0;
    localparam ST_READ = 3'd1;
    localparam ST_M0   = 3'd2;
    localparam ST_M1   = 3'd3;
    localparam ST_M2   = 3'd4;
    localparam ST_M3   = 3'd5;
    localparam ST_M4   = 3'd6;
    localparam ST_DONE = 3'd7;

    reg [2:0]  state;
    reg        acc_en_r;
    reg [6:0]  pair_idx;

    reg [11:0] a0_r, a1_r, b0_r, b1_r, acc0_r, acc1_r;
    reg [11:0] gamma_r;
    reg [11:0] p_a0b0, c1_base;

    assign tw_addr = 7'd64 + {1'b0, pair_idx[6:1]};
    wire [11:0] neg_zeta = (tw_zeta == 12'd0) ? 12'd0 : (`KYBER_Q - tw_zeta);
    wire [11:0] gamma_w  = pair_idx[0] ? neg_zeta : tw_zeta;

    reg         m0_vi, m1_vi;
    reg  [11:0] m0_a, m0_b, m1_a, m1_b;
    wire        m0_vo, m1_vo;
    wire [11:0] m0_y, m1_y;

    barrett_mul u_mul0 (
        .clk(clk), .rst_n(rst_n),
        .valid_i(m0_vi), .a(m0_a), .b(m0_b),
        .valid_o(m0_vo), .y(m0_y)
    );

    barrett_mul u_mul1 (
        .clk(clk), .rst_n(rst_n),
        .valid_i(m1_vi), .a(m1_a), .b(m1_b),
        .valid_o(m1_vo), .y(m1_y)
    );

    wire [11:0] c0_base, c1_sum_m;
    mod_add u_add_c0 (.a(p_a0b0), .b(m0_y), .y(c0_base));
    mod_add u_add_c1 (.a(m0_y),   .b(m1_y), .y(c1_sum_m));

    wire [11:0] c0_final, c1_final;
    mod_add u_acc_c0 (.a(c0_base), .b(acc_en_r ? acc0_r : 12'd0), .y(c0_final));
    mod_add u_acc_c1 (.a(c1_base), .b(acc_en_r ? acc1_r : 12'd0), .y(c1_final));

    always @(*) begin
        m0_vi = 1'b0; m1_vi = 1'b0;
        m0_a  = 12'd0; m0_b = 12'd0;
        m1_a  = 12'd0; m1_b = 12'd0;
        case (state)
            ST_M0: begin
                // Capture read data registered on previous posedge -> feed a0*b0 and a1*b1
                m0_vi = 1'b1; m0_a = a_rdata0; m0_b = b_rdata0;
                m1_vi = 1'b1; m1_a = a_rdata1; m1_b = b_rdata1;
            end
            ST_M1: begin
                m0_vi = 1'b1; m0_a = a0_r; m0_b = b1_r;
                m1_vi = 1'b1; m1_a = a1_r; m1_b = b0_r;
            end
            ST_M2: begin
                // m1_y is (a1*b1) mod q -> multiply by gamma_r
                m0_vi = 1'b1; m0_a = m1_y; m0_b = gamma_r;
            end
            default: ;
        endcase
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= ST_IDLE;
            acc_en_r   <= 1'b0;
            pair_idx   <= 7'd0;
            busy       <= 1'b0;
            done       <= 1'b0;
            raddr0     <= 8'd0;
            raddr1     <= 8'd0;
            acc_we0    <= 1'b0;
            acc_waddr0 <= 8'd0;
            acc_wdata0 <= 12'd0;
            acc_we1    <= 1'b0;
            acc_waddr1 <= 8'd0;
            acc_wdata1 <= 12'd0;
            a0_r <= 12'd0; a1_r <= 12'd0; b0_r <= 12'd0; b1_r <= 12'd0;
            acc0_r <= 12'd0; acc1_r <= 12'd0;
            gamma_r <= 12'd0; p_a0b0 <= 12'd0; c1_base <= 12'd0;
        end else begin
            done    <= 1'b0;
            acc_we0 <= 1'b0;
            acc_we1 <= 1'b0;

            case (state)
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (start) begin
                        acc_en_r <= acc_en;
                        pair_idx <= 7'd0;
                        busy     <= 1'b1;
                        raddr0   <= 8'd0;
                        raddr1   <= 8'd1;
                        state    <= ST_READ;
                    end
                end

                ST_READ: begin
                    // SRAM registers raddr0/1 on this posedge
                    state <= ST_M0;
                end

                ST_M0: begin
                    // Capture operands for M1 and accumulation
                    a0_r    <= a_rdata0;
                    a1_r    <= a_rdata1;
                    b0_r    <= b_rdata0;
                    b1_r    <= b_rdata1;
                    acc0_r  <= acc_rdata0;
                    acc1_r  <= acc_rdata1;
                    gamma_r <= gamma_w;
                    state   <= ST_M1;
                end

                ST_M1: begin
                    state <= ST_M2;
                end

                ST_M2: begin
                    // m0_y = a0*b0 mod q; m1_y = a1*b1 mod q (fed into M0*gamma)
                    p_a0b0 <= m0_y;
                    state  <= ST_M3;
                end

                ST_M3: begin
                    // m0_y = a0*b1 mod q; m1_y = a1*b0 mod q
                    c1_base <= c1_sum_m;
                    state   <= ST_M4;
                end

                ST_M4: begin
                    // m0_y = a1*b1*gamma mod q
                    acc_we0    <= 1'b1;
                    acc_waddr0 <= {pair_idx, 1'b0};
                    acc_wdata0 <= c0_final;
                    acc_we1    <= 1'b1;
                    acc_waddr1 <= {pair_idx, 1'b1};
                    acc_wdata1 <= c1_final;
                    if (pair_idx == 7'd127) begin
                        state <= ST_DONE;
                    end else begin
                        pair_idx <= pair_idx + 7'd1;
                        raddr0   <= {pair_idx + 7'd1, 1'b0};
                        raddr1   <= {pair_idx + 7'd1, 1'b1};
                        state    <= ST_READ;
                    end
                end

                ST_DONE: begin
                    busy  <= 1'b0;
                    done  <= 1'b1;
                    state <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule
