// ============================================================================
// sampler_unit.v - Streaming Rejection Sampler (Parse) & CBD2 / CBD3 Unit
//   Consumes 64-bit squeeze words directly from keccak_sponge and writes
//   256 coefficients (12-bit mod 3329) sequentially into a poly_bank.
//   Eliminates intermediate matrix/seed buffers (Proposal 2 streaming datapath).
// ============================================================================
`include "kyber_pkg.vh"

module sampler_unit (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [1:0]  mode,         // 0: Parse (SampleNTT), 1: CBD eta=2, 2: CBD eta=3
    output reg         busy,
    output reg         done,
    output wire [8:0]  sampled_cnt,

    // Streaming 64-bit word input from keccak_sponge
    input  wire        in_valid,
    output wire        in_ready,
    input  wire [63:0] in_data,

    // Single write port into target poly_bank
    output reg         we,
    output reg  [7:0]  waddr,
    output reg  [11:0] wdata
);

    localparam MODE_PARSE = 2'd0;
    localparam MODE_CBD2  = 2'd1;
    localparam MODE_CBD3  = 2'd2;

    localparam ST_IDLE    = 2'd0;
    localparam ST_RUN     = 2'd1;
    localparam ST_DONE    = 2'd2;

    reg [1:0]   state;
    reg [1:0]   mode_r;
    reg [127:0] buf_data;
    reg [4:0]   byte_cnt;    // 0..16 bytes
    reg [8:0]   coeff_idx;   // 0..256
    reg [1:0]   sub_phase;   // Parse: 0=d1,1=d2; CBD2: 0..1; CBD3: 0..3

    assign sampled_cnt = coeff_idx;
    assign in_ready    = (state == ST_RUN) && (byte_cnt <= 5'd8) && (coeff_idx < 9'd256);

    // Parse candidate values from buf_data[23:0]
    wire [7:0]  b0 = buf_data[ 7: 0];
    wire [7:0]  b1 = buf_data[15: 8];
    wire [7:0]  b2 = buf_data[23:16];
    wire [11:0] parse_d1 = {b1[3:0], b0};
    wire [11:0] parse_d2 = {b2, b1[7:4]};

    // CBD2 nibble selection
    wire [3:0] cbd2_nib = (sub_phase == 2'd0) ? buf_data[3:0] : buf_data[7:4];
    wire [2:0] cbd2_x   = {2'b0, cbd2_nib[0]} + {2'b0, cbd2_nib[1]};
    wire [2:0] cbd2_y   = {2'b0, cbd2_nib[2]} + {2'b0, cbd2_nib[3]};
    wire [11:0] cbd2_val = (cbd2_x >= cbd2_y) ?
                           {9'd0, cbd2_x - cbd2_y} :
                           (`KYBER_Q + {9'd0, cbd2_x} - {9'd0, cbd2_y});

    // CBD3 6-bit slice selection
    reg [5:0] cbd3_sl;
    always @(*) begin
        case (sub_phase)
            2'd0: cbd3_sl = buf_data[ 5: 0];
            2'd1: cbd3_sl = buf_data[11: 6];
            2'd2: cbd3_sl = buf_data[17:12];
            default: cbd3_sl = buf_data[23:18];
        endcase
    end
    wire [2:0] cbd3_x   = {2'b0, cbd3_sl[0]} + {2'b0, cbd3_sl[1]} + {2'b0, cbd3_sl[2]};
    wire [2:0] cbd3_y   = {2'b0, cbd3_sl[3]} + {2'b0, cbd3_sl[4]} + {2'b0, cbd3_sl[5]};
    wire [11:0] cbd3_val = (cbd3_x >= cbd3_y) ?
                           {9'd0, cbd3_x - cbd3_y} :
                           (`KYBER_Q + {9'd0, cbd3_x} - {9'd0, cbd3_y});

    reg [2:0]   consume_bytes;
    reg         emit_coeff;
    reg [11:0]  emit_val;
    reg [1:0]   next_sub;
    reg         will_finish;

    always @(*) begin
        consume_bytes = 3'd0;
        emit_coeff    = 1'b0;
        emit_val      = 12'd0;
        next_sub      = sub_phase;
        will_finish   = 1'b0;

        if (state == ST_RUN && coeff_idx < 9'd256) begin
            case (mode_r)
                MODE_PARSE: begin
                    if (byte_cnt >= 5'd3) begin
                        if (sub_phase == 2'd0) begin
                            if (parse_d1 < `KYBER_Q) begin
                                emit_coeff = 1'b1;
                                emit_val   = parse_d1;
                                if (coeff_idx == 9'd255) begin
                                    consume_bytes = 3'd3;
                                    will_finish   = 1'b1;
                                end else begin
                                    next_sub = 2'd1;
                                end
                            end else begin
                                next_sub = 2'd1;
                            end
                        end else begin
                            consume_bytes = 3'd3;
                            next_sub      = 2'd0;
                            if (parse_d2 < `KYBER_Q) begin
                                emit_coeff = 1'b1;
                                emit_val   = parse_d2;
                                if (coeff_idx == 9'd255)
                                    will_finish = 1'b1;
                            end
                        end
                    end
                end

                MODE_CBD2: begin
                    if (byte_cnt >= 5'd1) begin
                        emit_coeff = 1'b1;
                        emit_val   = cbd2_val;
                        if (sub_phase == 2'd1) begin
                            consume_bytes = 3'd1;
                            next_sub      = 2'd0;
                        end else begin
                            next_sub      = 2'd1;
                        end
                        if (coeff_idx == 9'd255)
                            will_finish = 1'b1;
                    end
                end

                MODE_CBD3: begin
                    if (byte_cnt >= 5'd3) begin
                        emit_coeff = 1'b1;
                        emit_val   = cbd3_val;
                        if (sub_phase == 2'd3) begin
                            consume_bytes = 3'd3;
                            next_sub      = 2'd0;
                        end else begin
                            next_sub      = sub_phase + 2'd1;
                        end
                        if (coeff_idx == 9'd255)
                            will_finish = 1'b1;
                    end
                end

                default: ;
            endcase
        end
    end

    wire [127:0] buf_popped = buf_data >> ({consume_bytes, 3'b000});
    wire [4:0]   cnt_popped = byte_cnt - {2'b00, consume_bytes};
    wire         push_word  = in_valid && in_ready;
    wire [127:0] buf_next   = push_word ? (buf_popped | ({64'd0, in_data} << {cnt_popped[3:0], 3'b000})) : buf_popped;
    wire [4:0]   cnt_next   = push_word ? (cnt_popped + 5'd8) : cnt_popped;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state     <= ST_IDLE;
            mode_r    <= 2'd0;
            buf_data  <= 128'd0;
            byte_cnt  <= 5'd0;
            coeff_idx <= 9'd0;
            sub_phase <= 2'd0;
            busy      <= 1'b0;
            done      <= 1'b0;
            we        <= 1'b0;
            waddr     <= 8'd0;
            wdata     <= 12'd0;
        end else begin
            done <= 1'b0;
            we   <= 1'b0;

            case (state)
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (start) begin
                        mode_r    <= mode;
                        buf_data  <= 128'd0;
                        byte_cnt  <= 5'd0;
                        coeff_idx <= 9'd0;
                        sub_phase <= 2'd0;
                        busy      <= 1'b1;
                        state     <= ST_RUN;
                    end
                end

                ST_RUN: begin
                    buf_data  <= buf_next;
                    byte_cnt  <= cnt_next;
                    sub_phase <= next_sub;

                    if (emit_coeff) begin
                        we        <= 1'b1;
                        waddr     <= coeff_idx[7:0];
                        wdata     <= emit_val;
                        coeff_idx <= coeff_idx + 9'd1;
                    end

                    if (will_finish)
                        state <= ST_DONE;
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
