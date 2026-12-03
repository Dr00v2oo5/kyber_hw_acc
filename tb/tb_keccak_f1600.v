// ============================================================================
// tb_keccak_f1600.v - Self-checking testbench for keccak_sponge (FIPS 202)
//   Tests SHA3-256, SHA3-512, SHAKE128, and SHAKE256 against Python hashlib.
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_keccak_f1600;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg         start = 0;
    reg  [1:0]  mode = 0;
    reg         stop_squeeze = 0;
    reg         msg_empty = 0;
    reg         in_valid = 0;
    wire        in_ready;
    reg  [7:0]  in_data = 0;
    reg         in_last = 0;
    wire        out_valid;
    reg         out_ready = 0;
    wire [63:0] out_data;
    wire        busy;

    keccak_sponge u_dut (
        .clk(clk), .rst_n(rst_n),
        .start(start), .mode(mode), .stop_squeeze(stop_squeeze),
        .msg_empty(msg_empty),
        .in_valid(in_valid), .in_ready(in_ready),
        .in_data(in_data), .in_last(in_last),
        .out_valid(out_valid), .out_ready(out_ready),
        .out_data(out_data), .busy(busy)
    );

    reg [7:0] msg32    [0:31];
    reg [7:0] exp_256  [0:31];
    reg [7:0] exp_512  [0:63];
    reg [7:0] exp_s128 [0:63];
    reg [7:0] exp_s256 [0:63];
    reg [7:0] got_buf  [0:63];

    integer i, b, w, errors = 0;

    task run_hash_test;
        input [1:0] test_mode;
        input integer out_bytes;
        input [8*16-1:0] name;
        integer n_words;
        begin
            n_words = out_bytes / 8;
            @(negedge clk);
            mode      = test_mode;
            msg_empty = 1'b0;
            start     = 1'b1;
            @(posedge clk);
            @(negedge clk);
            start = 1'b0;

            for (i = 0; i < 32; i = i + 1) begin
                while (!in_ready) @(posedge clk);
                @(negedge clk);
                in_valid = 1'b1;
                in_data  = msg32[i];
                in_last  = (i == 31);
                @(posedge clk);
            end
            @(negedge clk);
            in_valid = 1'b0;
            in_last  = 1'b0;

            for (w = 0; w < n_words; w = w + 1) begin
                while (!out_valid) @(posedge clk);
                for (b = 0; b < 8; b = b + 1)
                    got_buf[w*8 + b] = out_data[8*b +: 8];
                @(negedge clk);
                out_ready = 1'b1;
                @(posedge clk);
                @(negedge clk);
                out_ready = 1'b0;
            end

            @(negedge clk);
            stop_squeeze = 1'b1;
            @(posedge clk);
            @(negedge clk);
            stop_squeeze = 1'b0;

            for (i = 0; i < out_bytes; i = i + 1) begin
                case (test_mode)
                    `KECCAK_SHA3_256: if (got_buf[i] !== exp_256[i])  begin $display("FAIL %s byte %0d got=%02x exp=%02x", name, i, got_buf[i], exp_256[i]);  errors = errors + 1; end
                    `KECCAK_SHA3_512: if (got_buf[i] !== exp_512[i])  begin $display("FAIL %s byte %0d got=%02x exp=%02x", name, i, got_buf[i], exp_512[i]);  errors = errors + 1; end
                    `KECCAK_SHAKE128: if (got_buf[i] !== exp_s128[i]) begin $display("FAIL %s byte %0d got=%02x exp=%02x", name, i, got_buf[i], exp_s128[i]); errors = errors + 1; end
                    `KECCAK_SHAKE256: if (got_buf[i] !== exp_s256[i]) begin $display("FAIL %s byte %0d got=%02x exp=%02x", name, i, got_buf[i], exp_s256[i]); errors = errors + 1; end
                endcase
            end
            $display("INFO: %s verified (%0d bytes)", name, out_bytes);
        end
    endtask

    initial begin
        $readmemh("tb/vectors/msg32.hex",    msg32);
        $readmemh("tb/vectors/sha3_256.hex", exp_256);
        $readmemh("tb/vectors/sha3_512.hex", exp_512);
        $readmemh("tb/vectors/shake128.hex", exp_s128);
        $readmemh("tb/vectors/shake256.hex", exp_s256);

        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        run_hash_test(`KECCAK_SHA3_256, 32, "SHA3-256");
        run_hash_test(`KECCAK_SHA3_512, 64, "SHA3-512");
        run_hash_test(`KECCAK_SHAKE128, 64, "SHAKE128");
        run_hash_test(`KECCAK_SHAKE256, 64, "SHAKE256");

        if (errors == 0)
            $display("PASS: tb_keccak_f1600 (all 4 FIPS 202 modes exact)");
        else
            $display("FAIL: tb_keccak_f1600 (%0d errors)", errors);
        $finish;
    end
endmodule
