// ============================================================================
// keccak_f1600.v - FIPS 202 Keccak-f[1600] Core & Multi-Mode Sponge Wrapper
//   Supports:
//     2'd0: SHA3-256  (rate = 136B, pad = 0x06)
//     2'd1: SHA3-512  (rate =  72B, pad = 0x06)
//     2'd2: SHAKE128  (rate = 168B, pad = 0x1F, continuous XOF squeeze)
//     2'd3: SHAKE256  (rate = 136B, pad = 0x1F, continuous XOF squeeze)
//   Executes 1 Keccak round per clock cycle (24 cycles per permutation).
// ============================================================================
`include "kyber_pkg.vh"

module keccak_round (
    input  wire [1599:0] state_in,
    input  wire [4:0]    round_idx,
    output wire [1599:0] state_out
);
    // Unpack 25 64-bit lanes: idx = x + 5*y
    wire [63:0] a [0:24];
    genvar i;
    generate
        for (i = 0; i < 25; i = i + 1) begin : gen_unpack
            assign a[i] = state_in[64*i +: 64];
        end
    endgenerate

    // Theta
    wire [63:0] c [0:4];
    wire [63:0] d [0:4];
    wire [63:0] theta_out [0:24];

    generate
        for (i = 0; i < 5; i = i + 1) begin : gen_c
            assign c[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20];
        end
        for (i = 0; i < 5; i = i + 1) begin : gen_d
            localparam integer PREV = (i + 4) % 5;
            localparam integer NEXT = (i + 1) % 5;
            assign d[i] = c[PREV] ^ {c[NEXT][62:0], c[NEXT][63]};
        end
        for (i = 0; i < 25; i = i + 1) begin : gen_theta
            assign theta_out[i] = a[i] ^ d[i % 5];
        end
    endgenerate

    // Rho + Pi: B[pi_idx] = ROTL64(theta_out[idx], rho)
    wire [63:0] b [0:24];
    assign b[ 0] = theta_out[ 0];
    assign b[10] = {theta_out[ 1][62:0], theta_out[ 1][63]};
    assign b[20] = {theta_out[ 2][ 1:0], theta_out[ 2][63: 2]};
    assign b[ 5] = {theta_out[ 3][35:0], theta_out[ 3][63:36]};
    assign b[15] = {theta_out[ 4][36:0], theta_out[ 4][63:37]};

    assign b[16] = {theta_out[ 5][27:0], theta_out[ 5][63:28]};
    assign b[ 1] = {theta_out[ 6][19:0], theta_out[ 6][63:20]};
    assign b[11] = {theta_out[ 7][57:0], theta_out[ 7][63:58]};
    assign b[21] = {theta_out[ 8][ 8:0], theta_out[ 8][63: 9]};
    assign b[ 6] = {theta_out[ 9][43:0], theta_out[ 9][63:44]};

    assign b[ 7] = {theta_out[10][60:0], theta_out[10][63:61]};
    assign b[17] = {theta_out[11][53:0], theta_out[11][63:54]};
    assign b[ 2] = {theta_out[12][20:0], theta_out[12][63:21]};
    assign b[12] = {theta_out[13][38:0], theta_out[13][63:39]};
    assign b[22] = {theta_out[14][24:0], theta_out[14][63:25]};

    assign b[23] = {theta_out[15][22:0], theta_out[15][63:23]};
    assign b[ 8] = {theta_out[16][18:0], theta_out[16][63:19]};
    assign b[18] = {theta_out[17][48:0], theta_out[17][63:49]};
    assign b[ 3] = {theta_out[18][42:0], theta_out[18][63:43]};
    assign b[13] = {theta_out[19][55:0], theta_out[19][63:56]};

    assign b[14] = {theta_out[20][45:0], theta_out[20][63:46]};
    assign b[24] = {theta_out[21][61:0], theta_out[21][63:62]};
    assign b[ 9] = {theta_out[22][ 2:0], theta_out[22][63: 3]};
    assign b[19] = {theta_out[23][ 7:0], theta_out[23][63: 8]};
    assign b[ 4] = {theta_out[24][49:0], theta_out[24][63:50]};

    // Chi
    wire [63:0] chi_out [0:24];
    generate
        for (i = 0; i < 25; i = i + 1) begin : gen_chi
            localparam integer X = i % 5;
            localparam integer Y = i / 5;
            localparam integer I1 = ((X + 1) % 5) + 5 * Y;
            localparam integer I2 = ((X + 2) % 5) + 5 * Y;
            assign chi_out[i] = b[i] ^ ((~b[I1]) & b[I2]);
        end
    endgenerate

    // Iota round constant
    reg [63:0] rc;
    always @(*) begin
        case (round_idx)
            5'd 0: rc = 64'h0000000000000001;
            5'd 1: rc = 64'h0000000000008082;
            5'd 2: rc = 64'h800000000000808a;
            5'd 3: rc = 64'h8000000080008000;
            5'd 4: rc = 64'h000000000000808b;
            5'd 5: rc = 64'h0000000080000001;
            5'd 6: rc = 64'h8000000080008081;
            5'd 7: rc = 64'h8000000000008009;
            5'd 8: rc = 64'h000000000000008a;
            5'd 9: rc = 64'h0000000000000088;
            5'd10: rc = 64'h0000000080008009;
            5'd11: rc = 64'h000000008000000a;
            5'd12: rc = 64'h000000008000808b;
            5'd13: rc = 64'h800000000000008b;
            5'd14: rc = 64'h8000000000008089;
            5'd15: rc = 64'h8000000000008003;
            5'd16: rc = 64'h8000000000008002;
            5'd17: rc = 64'h8000000000000080;
            5'd18: rc = 64'h000000000000800a;
            5'd19: rc = 64'h800000008000000a;
            5'd20: rc = 64'h8000000080008081;
            5'd21: rc = 64'h8000000000008080;
            5'd22: rc = 64'h0000000080000001;
            5'd23: rc = 64'h8000000080008008;
            default: rc = 64'h0;
        endcase
    end

    assign state_out[63:0] = chi_out[0] ^ rc;
    generate
        for (i = 1; i < 25; i = i + 1) begin : gen_pack
            assign state_out[64*i +: 64] = chi_out[i];
        end
    endgenerate
endmodule


module keccak_sponge (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [1:0]  mode,         // 0:SHA3-256, 1:SHA3-512, 2:SHAKE128, 3:SHAKE256
    input  wire        stop_squeeze, // Pulse to end XOF squeezing and return to IDLE

    // Byte-level input absorb stream (if msg_empty=1 on start, skips to padding)
    input  wire        msg_empty,
    input  wire        in_valid,
    output wire        in_ready,
    input  wire [7:0]  in_data,
    input  wire        in_last,

    // 64-bit lane-level squeeze stream
    output wire        out_valid,
    input  wire        out_ready,
    output wire [63:0] out_data,
    output reg         busy
);

    localparam ST_IDLE         = 3'd0;
    localparam ST_ABSORB       = 3'd1;
    localparam ST_PERM_MID     = 3'd2; // Rate boundary permute during absorb
    localparam ST_PERM_PAD_BLK = 3'd3; // Rate boundary permute right before final pad block
    localparam ST_PAD          = 3'd4;
    localparam ST_PERM_SQ      = 3'd5;
    localparam ST_SQUEEZE      = 3'd6;

    reg [2:0]    state;
    reg [1:0]    mode_r;
    reg [1599:0] kstate;
    reg [4:0]    round_cnt;
    reg [7:0]    byte_pos;
    reg [4:0]    lane_pos;

    wire [7:0] rate_bytes = (mode_r == `KECCAK_SHA3_512) ? 8'd72  :
                            (mode_r == `KECCAK_SHAKE128) ? 8'd168 : 8'd136;
    wire [4:0] rate_lanes = (mode_r == `KECCAK_SHA3_512) ? 5'd9   :
                            (mode_r == `KECCAK_SHAKE128) ? 5'd21  : 5'd17;
    wire [7:0] pad_byte   = (mode_r == `KECCAK_SHAKE128 || mode_r == `KECCAK_SHAKE256) ? 8'h1F : 8'h06;

    wire [1599:0] kstate_next;
    keccak_round u_round (
        .state_in  (kstate),
        .round_idx (round_cnt),
        .state_out (kstate_next)
    );

    assign in_ready  = (state == ST_ABSORB);
    assign out_valid = (state == ST_SQUEEZE);
    assign out_data  = kstate[64*lane_pos +: 64];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= ST_IDLE;
            mode_r    <= 2'd0;
            kstate    <= 1600'd0;
            round_cnt <= 5'd0;
            byte_pos  <= 8'd0;
            lane_pos  <= 5'd0;
            busy      <= 1'b0;
        end else begin
            if (stop_squeeze) begin
                busy  <= 1'b0;
                state <= ST_IDLE;
            end else case (state)
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (start) begin
                        mode_r    <= mode;
                        kstate    <= 1600'd0;
                        round_cnt <= 5'd0;
                        byte_pos  <= 8'd0;
                        lane_pos  <= 5'd0;
                        busy      <= 1'b1;
                        state     <= msg_empty ? ST_PAD : ST_ABSORB;
                    end
                end

                ST_ABSORB: begin
                    if (in_valid) begin
                        kstate[8*byte_pos +: 8] <= kstate[8*byte_pos +: 8] ^ in_data;
                        if (byte_pos == rate_bytes - 8'd1) begin
                            byte_pos  <= 8'd0;
                            round_cnt <= 5'd0;
                            state     <= in_last ? ST_PERM_PAD_BLK : ST_PERM_MID;
                        end else begin
                            byte_pos <= byte_pos + 8'd1;
                            if (in_last)
                                state <= ST_PAD;
                        end
                    end
                end

                ST_PERM_MID: begin
                    kstate <= kstate_next;
                    if (round_cnt == 5'd23) begin
                        round_cnt <= 5'd0;
                        state     <= ST_ABSORB;
                    end else begin
                        round_cnt <= round_cnt + 5'd1;
                    end
                end

                ST_PERM_PAD_BLK: begin
                    kstate <= kstate_next;
                    if (round_cnt == 5'd23) begin
                        round_cnt <= 5'd0;
                        state     <= ST_PAD;
                    end else begin
                        round_cnt <= round_cnt + 5'd1;
                    end
                end

                ST_PAD: begin
                    // Note: handle byte_pos == rate_bytes - 1 safely when both pad_byte and 0x80 land on last byte
                    if (byte_pos == rate_bytes - 8'd1) begin
                        kstate[8*byte_pos +: 8] <= kstate[8*byte_pos +: 8] ^ pad_byte ^ 8'h80;
                    end else begin
                        kstate[8*byte_pos +: 8]           <= kstate[8*byte_pos +: 8] ^ pad_byte;
                        kstate[8*(rate_bytes - 1) +: 8]   <= kstate[8*(rate_bytes - 1) +: 8] ^ 8'h80;
                    end
                    round_cnt <= 5'd0;
                    state     <= ST_PERM_SQ;
                end

                ST_PERM_SQ: begin
                    kstate <= kstate_next;
                    if (round_cnt == 5'd23) begin
                        round_cnt <= 5'd0;
                        lane_pos  <= 5'd0;
                        state     <= ST_SQUEEZE;
                    end else begin
                        round_cnt <= round_cnt + 5'd1;
                    end
                end

                ST_SQUEEZE: begin
                    if (stop_squeeze) begin
                        busy  <= 1'b0;
                        state <= ST_IDLE;
                    end else if (out_ready) begin
                        if (lane_pos == rate_lanes - 5'd1) begin
                            lane_pos  <= 5'd0;
                            round_cnt <= 5'd0;
                            state     <= ST_PERM_SQ;
                        end else begin
                            lane_pos <= lane_pos + 5'd1;
                        end
                    end
                end

                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule
