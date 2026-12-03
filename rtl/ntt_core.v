// ============================================================================
// ntt_core.v - Unified Pipelined Cooley-Tukey NTT & Gentleman-Sande INTT Core
//   - Supports Forward NTT (mode_inv=0) and Inverse NTT (mode_inv=1)
//   - Interfaces directly with conflict-free XOR-parity poly_bank (1 bf/cycle)
//   - Uses single shared 128-entry twiddle_rom & single barrett_mul unit
//   - Latency: ~924 cycles (NTT), ~1188 cycles (INTT incl. 128^-1 scaling)
// ============================================================================
`include "kyber_pkg.vh"

module ntt_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire        mode_inv,   // 0: Forward NTT, 1: Inverse NTT
    output reg         busy,
    output reg         done,

    // Twiddle ROM interface
    output wire [6:0]  tw_addr,
    input  wire [11:0] tw_zeta,

    // Conflict-free poly_bank read/write interface
    output reg  [7:0]  raddr0,
    output reg  [7:0]  raddr1,
    input  wire [11:0] rdata0,
    input  wire [11:0] rdata1,

    output wire        we0,
    output wire [7:0]  waddr0,
    output wire [11:0] wdata0,
    output wire        we1,
    output wire [7:0]  waddr1,
    output wire [11:0] wdata1
);

    localparam ST_IDLE       = 3'd0;
    localparam ST_BF_RUN     = 3'd1;
    localparam ST_BF_DRAIN   = 3'd2;
    localparam ST_SCALE_RUN  = 3'd3;
    localparam ST_SCALE_DRAIN= 3'd4;
    localparam ST_DONE       = 3'd5;

    reg [2:0] state;
    reg       mode_inv_r;
    reg [2:0] stage;       // 0..6
    reg [7:0] cnt;         // 0..127 (butterfly) or 0..255 (scale)
    reg [2:0] drain_cnt;

    // Bit position b = log2(len):
    //   Forward NTT: b = 7 - stage (7,6,5,4,3,2,1)
    //   Inverse NTT: b = 1 + stage (1,2,3,4,5,6,7)
    wire [2:0] b_pos = mode_inv_r ? (3'd1 + stage) : (3'd7 - stage);

    // Insert 0 at bit position b_pos into cnt[6:0] to form j0, and j1 = j0 | (1<<b_pos)
    reg [7:0] j0_comb;
    reg [7:0] j1_comb;
    always @(*) begin
        case (b_pos)
            3'd7: j0_comb = {1'b0, cnt[6:0]};
            3'd6: j0_comb = {cnt[6],   1'b0, cnt[5:0]};
            3'd5: j0_comb = {cnt[6:5], 1'b0, cnt[4:0]};
            3'd4: j0_comb = {cnt[6:4], 1'b0, cnt[3:0]};
            3'd3: j0_comb = {cnt[6:3], 1'b0, cnt[2:0]};
            3'd2: j0_comb = {cnt[6:2], 1'b0, cnt[1:0]};
            3'd1: j0_comb = {cnt[6:1], 1'b0, cnt[0]};
            default: j0_comb = 8'd0;
        endcase
        j1_comb = j0_comb | (8'd1 << b_pos);
    end

    // Twiddle address computation
    wire [6:0] group_idx = cnt[6:0] >> b_pos;
    wire [6:0] fwd_tw    = (7'd1 << stage) + group_idx;
    wire [6:0] inv_top   = (7'd127 >> stage);
    wire [6:0] inv_tw    = inv_top - group_idx;
    assign tw_addr       = mode_inv_r ? inv_tw : fwd_tw;

    // Pipeline registers:
    //   d0: SRAM read issued
    //   d1: SRAM read data available -> feed barrett_mul & gs_sum/diff
    //   d2: barrett_mul stage 1
    //   d3: barrett_mul stage 2 valid -> writeback
    reg        v_d0, v_d1, v_d2, v_d3;
    reg        sc_d0, sc_d1, sc_d2, sc_d3;
    reg [7:0]  j0_d0, j0_d1, j0_d2, j0_d3;
    reg [7:0]  j1_d0, j1_d1, j1_d2, j1_d3;
    reg [11:0] tw_d0, tw_d1;
    reg [11:0] a_d2, a_d3;

    // Combinational GS / CT pre-multiplier arithmetic (at stage d1)
    wire [11:0] gs_sum;
    wire [11:0] gs_diff;
    mod_add u_gs_add (.a(rdata0), .b(rdata1), .y(gs_sum));
    mod_sub u_gs_sub (.a(rdata1), .b(rdata0), .y(gs_diff));

    wire        mul_valid_i = v_d1 || sc_d1;
    wire [11:0] mul_a       = sc_d1 ? rdata0 : (mode_inv_r ? gs_diff : rdata1);
    wire [11:0] mul_b       = sc_d1 ? `KYBER_INV_N2 : tw_d1;
    wire        mul_valid_o;
    wire [11:0] mul_y;

    barrett_mul u_mul (
        .clk     (clk),
        .rst_n   (rst_n),
        .valid_i (mul_valid_i),
        .a       (mul_a),
        .b       (mul_b),
        .valid_o (mul_valid_o),
        .y       (mul_y)
    );

    // Post-multiplier butterfly outputs (at stage d3)
    wire [11:0] ct_sum, ct_diff;
    mod_add u_ct_add (.a(a_d3), .b(mul_y), .y(ct_sum));
    mod_sub u_ct_sub (.a(a_d3), .b(mul_y), .y(ct_diff));

    assign we0    = v_d3 || sc_d3;
    assign waddr0 = j0_d3;
    assign wdata0 = sc_d3 ? mul_y : (mode_inv_r ? a_d3 : ct_sum);

    assign we1    = v_d3;
    assign waddr1 = j1_d3;
    assign wdata1 = mode_inv_r ? mul_y : ct_diff;

    wire issue_bf = (state == ST_BF_RUN);
    wire issue_sc = (state == ST_SCALE_RUN);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state      <= ST_IDLE;
            mode_inv_r <= 1'b0;
            stage      <= 3'd0;
            cnt        <= 8'd0;
            drain_cnt  <= 3'd0;
            busy       <= 1'b0;
            done       <= 1'b0;
            raddr0     <= 8'd0;
            raddr1     <= 8'd0;
            v_d0       <= 1'b0; v_d1 <= 1'b0; v_d2 <= 1'b0; v_d3 <= 1'b0;
            sc_d0      <= 1'b0; sc_d1 <= 1'b0; sc_d2 <= 1'b0; sc_d3 <= 1'b0;
            j0_d0      <= 8'd0; j0_d1 <= 8'd0; j0_d2 <= 8'd0; j0_d3 <= 8'd0;
            j1_d0      <= 8'd0; j1_d1 <= 8'd0; j1_d2 <= 8'd0; j1_d3 <= 8'd0;
            tw_d0      <= 12'd0; tw_d1 <= 12'd0;
            a_d2       <= 12'd0; a_d3 <= 12'd0;
        end else begin
            done <= 1'b0;

            // Pipeline advance
            v_d0  <= issue_bf;
            v_d1  <= v_d0;
            v_d2  <= v_d1;
            v_d3  <= v_d2;

            sc_d0 <= issue_sc;
            sc_d1 <= sc_d0;
            sc_d2 <= sc_d1;
            sc_d3 <= sc_d2;

            if (issue_bf) begin
                raddr0 <= j0_comb;
                raddr1 <= j1_comb;
                j0_d0  <= j0_comb;
                j1_d0  <= j1_comb;
                tw_d0  <= tw_zeta;
            end else if (issue_sc) begin
                raddr0 <= cnt;
                raddr1 <= 8'd0;
                j0_d0  <= cnt;
            end

            j0_d1 <= j0_d0; j1_d1 <= j1_d0; tw_d1 <= tw_d0;
            j0_d2 <= j0_d1; j1_d2 <= j1_d1;
            j0_d3 <= j0_d2; j1_d3 <= j1_d2;

            a_d2  <= mode_inv_r ? gs_sum : rdata0;
            a_d3  <= a_d2;

            case (state)
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (start) begin
                        mode_inv_r <= mode_inv;
                        stage      <= 3'd0;
                        cnt        <= 8'd0;
                        busy       <= 1'b1;
                        state      <= ST_BF_RUN;
                    end
                end

                ST_BF_RUN: begin
                    if (cnt == 8'd127) begin
                        cnt       <= 8'd0;
                        drain_cnt <= 3'd0;
                        state     <= ST_BF_DRAIN;
                    end else begin
                        cnt <= cnt + 8'd1;
                    end
                end

                ST_BF_DRAIN: begin
                    if (drain_cnt == 3'd4) begin
                        if (stage == 3'd6) begin
                            if (mode_inv_r) begin
                                cnt   <= 8'd0;
                                state <= ST_SCALE_RUN;
                            end else begin
                                state <= ST_DONE;
                            end
                        end else begin
                            stage <= stage + 3'd1;
                            cnt   <= 8'd0;
                            state <= ST_BF_RUN;
                        end
                    end else begin
                        drain_cnt <= drain_cnt + 3'd1;
                    end
                end

                ST_SCALE_RUN: begin
                    if (cnt == 8'd255) begin
                        cnt       <= 8'd0;
                        drain_cnt <= 3'd0;
                        state     <= ST_SCALE_DRAIN;
                    end else begin
                        cnt <= cnt + 8'd1;
                    end
                end

                ST_SCALE_DRAIN: begin
                    if (drain_cnt == 3'd4)
                        state <= ST_DONE;
                    else
                        drain_cnt <= drain_cnt + 3'd1;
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
