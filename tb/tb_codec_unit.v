// ============================================================================
// tb_codec_unit.v - Self-checking testbench for codec_unit
//   Tests Compress+ByteEncode and ByteDecode+Decompress for d in {1,4,5,10,11,12}
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_codec_unit;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg         start = 0;
    reg         op_decode = 0;
    reg  [3:0]  d_param = 0;
    wire        busy, done;

    wire [7:0]  cdc_ra, cdc_wa;
    wire        cdc_we;
    wire [11:0] cdc_wd;
    wire        cdc_ov, cdc_ir;
    wire [31:0] cdc_od;
    reg         cdc_or = 1'b1;
    reg         cdc_iv = 1'b0;
    reg  [31:0] cdc_id = 32'd0;

    reg         tb_idle_mux = 0;
    reg         tb_we = 0;
    reg  [7:0]  tb_addr = 0;
    reg  [11:0] tb_wdata = 0;
    wire [11:0] rdata0, rdata1;

    poly_bank u_bank (
        .clk(clk),
        .raddr0(tb_idle_mux ? tb_addr : cdc_ra), .raddr1(8'd0),
        .rdata0(rdata0), .rdata1(rdata1),
        .we0(tb_idle_mux ? tb_we : cdc_we),
        .waddr0(tb_idle_mux ? tb_addr : cdc_wa),
        .wdata0(tb_idle_mux ? tb_wdata : cdc_wd),
        .we1(1'b0), .waddr1(8'd0), .wdata1(12'd0)
    );

    codec_unit u_dut (
        .clk(clk), .rst_n(rst_n),
        .start(start), .op_decode(op_decode), .d_param(d_param),
        .busy(busy), .done(done),
        .raddr(cdc_ra), .rdata(rdata0),
        .we(cdc_we), .waddr(cdc_wa), .wdata(cdc_wd),
        .out_valid(cdc_ov), .out_ready(cdc_or), .out_data(cdc_od),
        .in_valid(cdc_iv), .in_ready(cdc_ir), .in_data(cdc_id)
    );

    reg [11:0] vec_poly_a [0:255];
    reg [7:0]  enc_d1  [0:31],  enc_d4  [0:127], enc_d5  [0:159];
    reg [7:0]  enc_d10 [0:319], enc_d11 [0:351], enc_d12 [0:383];
    reg [11:0] dec_d1  [0:255], dec_d4  [0:255], dec_d5  [0:255];
    reg [11:0] dec_d10 [0:255], dec_d11 [0:255];

    reg [7:0]  got_bytes [0:383];
    integer i, word_cnt, total_bytes, total_words, errors = 0;

    task load_poly_a;
        begin
            tb_idle_mux = 1;
            for (i = 0; i < 256; i = i + 1) begin
                @(negedge clk);
                tb_addr  = i[7:0];
                tb_wdata = vec_poly_a[i];
                tb_we    = 1;
                @(posedge clk);
            end
            @(negedge clk); tb_we = 0; tb_idle_mux = 0;
        end
    endtask

    function [7:0] get_exp_enc_byte;
        input [3:0] d;
        input integer idx;
        begin
            case (d)
                4'd1:  get_exp_enc_byte = enc_d1[idx];
                4'd4:  get_exp_enc_byte = enc_d4[idx];
                4'd5:  get_exp_enc_byte = enc_d5[idx];
                4'd10: get_exp_enc_byte = enc_d10[idx];
                4'd11: get_exp_enc_byte = enc_d11[idx];
                default: get_exp_enc_byte = enc_d12[idx];
            endcase
        end
    endfunction

    function [11:0] get_exp_dec_coeff;
        input [3:0] d;
        input integer idx;
        begin
            case (d)
                4'd1:  get_exp_dec_coeff = dec_d1[idx];
                4'd4:  get_exp_dec_coeff = dec_d4[idx];
                4'd5:  get_exp_dec_coeff = dec_d5[idx];
                4'd10: get_exp_dec_coeff = dec_d10[idx];
                4'd11: get_exp_dec_coeff = dec_d11[idx];
                default: get_exp_dec_coeff = vec_poly_a[idx];
            endcase
        end
    endfunction

    task test_d;
        input [3:0] d;
        reg [7:0] eb;
        reg [11:0] ec;
        begin
            total_bytes = 32 * d;
            total_words = 8 * d;

            // 1. Encode/Compress
            load_poly_a();
            @(negedge clk);
            op_decode = 1'b0;
            d_param   = d;
            start     = 1'b1;
            cdc_or    = 1'b1;
            @(posedge clk);
            @(negedge clk);
            start = 1'b0;

            word_cnt = 0;
            while (!done) begin
                @(posedge clk);
                if (cdc_ov && cdc_or) begin
                    got_bytes[word_cnt*4 + 0] = cdc_od[ 7: 0];
                    got_bytes[word_cnt*4 + 1] = cdc_od[15: 8];
                    got_bytes[word_cnt*4 + 2] = cdc_od[23:16];
                    got_bytes[word_cnt*4 + 3] = cdc_od[31:24];
                    word_cnt = word_cnt + 1;
                end
            end
            if (word_cnt !== total_words) begin
                $display("FAIL encode d=%0d word_cnt=%0d exp=%0d", d, word_cnt, total_words);
                errors = errors + 1;
            end
            for (i = 0; i < total_bytes; i = i + 1) begin
                eb = get_exp_enc_byte(d, i);
                if (got_bytes[i] !== eb) begin
                    $display("FAIL encode d=%0d byte=%0d got=%02x exp=%02x", d, i, got_bytes[i], eb);
                    errors = errors + 1;
                end
            end

            // 2. Decode/Decompress using encoded bytes
            @(negedge clk);
            op_decode = 1'b1;
            d_param   = d;
            start     = 1'b1;
            @(posedge clk);
            @(negedge clk);
            start = 1'b0;

            word_cnt = 0;
            while (!done) begin
                @(negedge clk);
                if (cdc_ir && word_cnt < total_words) begin
                    cdc_iv = 1'b1;
                    cdc_id = {got_bytes[word_cnt*4+3], got_bytes[word_cnt*4+2],
                              got_bytes[word_cnt*4+1], got_bytes[word_cnt*4+0]};
                    word_cnt = word_cnt + 1;
                end else begin
                    cdc_iv = 1'b0;
                end
                @(posedge clk);
            end
            @(negedge clk); cdc_iv = 1'b0;

            tb_idle_mux = 1;
            for (i = 0; i < 256; i = i + 1) begin
                @(negedge clk);
                tb_addr = i[7:0];
                @(posedge clk);
                #1;
                ec = get_exp_dec_coeff(d, i);
                if (rdata0 !== ec) begin
                    $display("FAIL decode d=%0d idx=%0d got=%0d exp=%0d", d, i, rdata0, ec);
                    errors = errors + 1;
                end
            end
            tb_idle_mux = 0;
            $display("INFO: codec d=%0d Encode+Decode verified (%0d bytes)", d, total_bytes);
        end
    endtask

    initial begin
        $readmemh("tb/vectors/poly_a.hex",    vec_poly_a);
        $readmemh("tb/vectors/enc_d1.hex",    enc_d1);
        $readmemh("tb/vectors/enc_d4.hex",    enc_d4);
        $readmemh("tb/vectors/enc_d5.hex",    enc_d5);
        $readmemh("tb/vectors/enc_d10.hex",   enc_d10);
        $readmemh("tb/vectors/enc_d11.hex",   enc_d11);
        $readmemh("tb/vectors/enc_d12.hex",   enc_d12);
        $readmemh("tb/vectors/decomp_d1.hex", dec_d1);
        $readmemh("tb/vectors/decomp_d4.hex", dec_d4);
        $readmemh("tb/vectors/decomp_d5.hex", dec_d5);
        $readmemh("tb/vectors/decomp_d10.hex",dec_d10);
        $readmemh("tb/vectors/decomp_d11.hex",dec_d11);

        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        test_d(4'd1);
        test_d(4'd4);
        test_d(4'd5);
        test_d(4'd10);
        test_d(4'd11);
        test_d(4'd12);

        if (errors == 0)
            $display("PASS: tb_codec_unit (Compress/Encode & Decode/Decompress exact for all d)");
        else
            $display("FAIL: tb_codec_unit (%0d errors)", errors);
        $finish;
    end
endmodule
