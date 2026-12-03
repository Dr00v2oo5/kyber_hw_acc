// ============================================================================
// codec_unit.v - FIPS 203 Compress/Decompress & ByteEncode/ByteDecode Unit
//   - op_decode = 0 (Encode): Reads 256 coeffs from poly_bank, optionally
//     compresses by d in {1,4,5,10,11} (d=12 bypass), packs into 32-bit words.
//   - op_decode = 1 (Decode): Unpacks 32-bit words into d-bit symbols,
//     decompresses (d=12 reduces mod q), writes 256 coeffs into poly_bank.
// ============================================================================
`include "kyber_pkg.vh"

module codec_unit (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire        op_decode,    // 0: Compress+Encode, 1: Decode+Decompress
    input  wire [3:0]  d_param,      // 1, 4, 5, 10, 11, or 12
    output reg         busy,
    output reg         done,

    // Poly_bank read port (for Encode) & write port (for Decode)
    output reg  [7:0]  raddr,
    input  wire [11:0] rdata,
    output reg         we,
    output reg  [7:0]  waddr,
    output reg  [11:0] wdata,

    // 32-bit packed byte stream output (Encode)
    output wire        out_valid,
    input  wire        out_ready,
    output wire [31:0] out_data,

    // 32-bit packed byte stream input (Decode)
    input  wire        in_valid,
    output wire        in_ready,
    input  wire [31:0] in_data
);

    localparam ST_IDLE      = 3'd0;
    localparam ST_ENC_READ  = 3'd1;
    localparam ST_ENC_WAIT  = 3'd2;
    localparam ST_ENC_CALC  = 3'd3;
    localparam ST_ENC_PUSH  = 3'd4;
    localparam ST_DEC_RUN   = 3'd5;
    localparam ST_DONE      = 3'd6;

    reg [2:0]  state;
    reg        op_decode_r;
    reg [3:0]  d_r;
    reg [8:0]  coeff_idx;
    reg [63:0] bit_buf;
    reg [6:0]  bit_cnt;

    wire [11:0] d_mask = (12'd1 << d_r) - 12'd1;

    // ------------------------------------------------------------------------
    // Compress datapath (exact Barrett division by 3329)
    // ------------------------------------------------------------------------
    wire [22:0] comp_num  = ({11'd0, rdata} << d_r) + 23'd1664;
    wire [35:0] comp_mu   = comp_num * 13'd5039;
    wire [11:0] comp_t    = comp_mu[35:24];
    wire [23:0] comp_rem  = {1'b0, comp_num} - ({12'd0, comp_t} * 12'd3329);
    wire [11:0] comp_q    = (comp_rem >= 24'd3329) ? (comp_t + 12'd1) : comp_t;
    wire [11:0] comp_val  = (d_r == 4'd12) ? rdata : (comp_q & d_mask);

    // ------------------------------------------------------------------------
    // Decompress datapath
    // ------------------------------------------------------------------------
    wire [11:0] dec_sym   = bit_buf[11:0] & d_mask;
    wire [23:0] dec_round = (d_r == 4'd12) ? 24'd0 : (24'd1 << (d_r - 4'd1));
    wire [23:0] dec_prod  = ({12'd0, dec_sym} * 12'd3329) + dec_round;
    wire [11:0] dec_modq  = (dec_sym >= `KYBER_Q) ? (dec_sym - `KYBER_Q) : dec_sym;
    wire [11:0] dec_val   = (d_r == 4'd12) ? dec_modq : (dec_prod >> d_r);

    assign out_valid = (state == ST_ENC_PUSH) || ((state == ST_ENC_READ || state == ST_ENC_WAIT || state == ST_ENC_CALC) && (bit_cnt >= 7'd32));
    assign out_data  = bit_buf[31:0];
    assign in_ready  = (state == ST_DEC_RUN) && (bit_cnt <= 7'd32) && (coeff_idx < 9'd256);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state       <= ST_IDLE;
            op_decode_r <= 1'b0;
            d_r         <= 4'd0;
            coeff_idx   <= 9'd0;
            bit_buf     <= 64'd0;
            bit_cnt     <= 7'd0;
            busy        <= 1'b0;
            done        <= 1'b0;
            raddr       <= 8'd0;
            we          <= 1'b0;
            waddr       <= 8'd0;
            wdata       <= 12'd0;
        end else begin
            done <= 1'b0;
            we   <= 1'b0;

            case (state)
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (start) begin
                        op_decode_r <= op_decode;
                        d_r         <= d_param;
                        coeff_idx   <= 9'd0;
                        bit_buf     <= 64'd0;
                        bit_cnt     <= 7'd0;
                        busy        <= 1'b1;
                        if (op_decode) begin
                            state <= ST_DEC_RUN;
                        end else begin
                            raddr <= 8'd0;
                            state <= ST_ENC_READ;
                        end
                    end
                end

                ST_ENC_READ: begin
                    // Flush 32-bit word if ready before accepting next coeff
                    if (bit_cnt >= 7'd32) begin
                        if (out_ready) begin
                            bit_buf <= bit_buf >> 32;
                            bit_cnt <= bit_cnt - 7'd32;
                        end
                    end else begin
                        state <= ST_ENC_WAIT;
                    end
                end

                ST_ENC_WAIT: begin
                    // Wait 1 cycle for synchronous poly_bank read
                    state <= ST_ENC_CALC;
                end

                ST_ENC_CALC: begin
                    bit_buf <= bit_buf | ({52'd0, comp_val} << bit_cnt[5:0]);
                    bit_cnt <= bit_cnt + {3'd0, d_r};
                    if (coeff_idx == 9'd255) begin
                        state <= ST_ENC_PUSH;
                    end else begin
                        coeff_idx <= coeff_idx + 9'd1;
                        raddr     <= coeff_idx[7:0] + 8'd1;
                        state     <= ST_ENC_READ;
                    end
                end

                ST_ENC_PUSH: begin
                    if (bit_cnt == 7'd0) begin
                        state <= ST_DONE;
                    end else if (out_ready) begin
                        bit_buf <= bit_buf >> 32;
                        bit_cnt <= (bit_cnt >= 7'd32) ? (bit_cnt - 7'd32) : 7'd0;
                        if (bit_cnt <= 7'd32)
                            state <= ST_DONE;
                    end
                end

                ST_DEC_RUN: begin
                    // Simultaneous pop (if >= d_r) and push (if in_valid && in_ready)
                    if (coeff_idx == 9'd256) begin
                        state <= ST_DONE;
                    end else if (bit_cnt >= {3'd0, d_r}) begin
                        we        <= 1'b1;
                        waddr     <= coeff_idx[7:0];
                        wdata     <= dec_val;
                        coeff_idx <= coeff_idx + 9'd1;

                        if (in_valid && in_ready) begin
                            bit_buf <= (bit_buf >> d_r) | ({32'd0, in_data} << (bit_cnt - {3'd0, d_r}));
                            bit_cnt <= bit_cnt - {3'd0, d_r} + 7'd32;
                        end else begin
                            bit_buf <= bit_buf >> d_r;
                            bit_cnt <= bit_cnt - {3'd0, d_r};
                        end
                    end else if (in_valid && in_ready) begin
                        bit_buf <= bit_buf | ({32'd0, in_data} << bit_cnt[5:0]);
                        bit_cnt <= bit_cnt + 7'd32;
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
