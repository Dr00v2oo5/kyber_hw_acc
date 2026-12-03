// ============================================================================
// tb_sampler_unit.v - Self-checking testbench for streaming Keccak->Sampler
//   Tests SampleNTT (Parse), CBD eta=2, and CBD eta=3 against FIPS 203.
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_sampler_unit;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg         kec_start = 0;
    reg  [1:0]  kec_mode = 0;
    reg         kec_stop = 0;
    reg         kec_in_valid = 0;
    wire        kec_in_ready;
    reg  [7:0]  kec_in_data = 0;
    reg         kec_in_last = 0;
    wire        kec_out_valid;
    wire        kec_out_ready;
    wire [63:0] kec_out_data;
    wire        kec_busy;

    reg         smp_start = 0;
    reg  [1:0]  smp_mode = 0;
    wire        smp_busy, smp_done;
    wire [8:0]  smp_cnt;
    wire        smp_we;
    wire [7:0]  smp_wa;
    wire [11:0] smp_wd;

    reg         tb_rd_en = 0;
    reg  [7:0]  tb_addr = 0;
    wire [11:0] rdata0, rdata1;

    keccak_sponge u_kec (
        .clk(clk), .rst_n(rst_n),
        .start(kec_start), .mode(kec_mode), .stop_squeeze(kec_stop),
        .msg_empty(1'b0),
        .in_valid(kec_in_valid), .in_ready(kec_in_ready),
        .in_data(kec_in_data), .in_last(kec_in_last),
        .out_valid(kec_out_valid), .out_ready(kec_out_ready),
        .out_data(kec_out_data), .busy(kec_busy)
    );

    sampler_unit u_smp (
        .clk(clk), .rst_n(rst_n),
        .start(smp_start), .mode(smp_mode),
        .busy(smp_busy), .done(smp_done), .sampled_cnt(smp_cnt),
        .in_valid(kec_out_valid), .in_ready(kec_out_ready), .in_data(kec_out_data),
        .we(smp_we), .waddr(smp_wa), .wdata(smp_wd)
    );

    poly_bank u_bank (
        .clk(clk),
        .raddr0(tb_rd_en ? tb_addr : 8'd0), .raddr1(8'd0),
        .rdata0(rdata0), .rdata1(rdata1),
        .we0(smp_we), .waddr0(smp_wa), .wdata0(smp_wd),
        .we1(1'b0), .waddr1(8'd0), .wdata1(12'd0)
    );

    reg [7:0]  rho_ij     [0:33];
    reg [7:0]  cbd2_seed  [0:32];
    reg [7:0]  cbd3_seed  [0:32];
    reg [11:0] exp_parse  [0:255];
    reg [11:0] exp_cbd2   [0:255];
    reg [11:0] exp_cbd3   [0:255];

    integer i, cyc, errors = 0;

    task run_stream_sample;
        input [1:0] k_mode;
        input [1:0] s_mode;
        input integer seed_len;
        input integer which_seed; // 0: rho_ij, 1: cbd2, 2: cbd3
        input [8*16-1:0] label;
        reg [11:0] exp_val;
        begin
            @(negedge clk);
            kec_mode  = k_mode;
            smp_mode  = s_mode;
            kec_start = 1'b1;
            smp_start = 1'b1;
            @(posedge clk);
            @(negedge clk);
            kec_start = 1'b0;
            smp_start = 1'b0;

            cyc = 0;
            for (i = 0; i < seed_len; i = i + 1) begin
                while (!kec_in_ready) begin
                    @(posedge clk);
                    cyc = cyc + 1;
                end
                @(negedge clk);
                kec_in_valid = 1'b1;
                kec_in_data  = (which_seed == 0) ? rho_ij[i] :
                               (which_seed == 1) ? cbd2_seed[i] : cbd3_seed[i];
                kec_in_last  = (i == seed_len - 1);
                @(posedge clk);
                cyc = cyc + 1;
            end
            @(negedge clk);
            kec_in_valid = 1'b0;
            kec_in_last  = 1'b0;

            while (!smp_done) begin
                @(posedge clk);
                cyc = cyc + 1;
                if (cyc > 20000) begin
                    $display("FAIL: sampler timeout on %s", label);
                    $finish;
                end
            end

            @(negedge clk);
            kec_stop = 1'b1;
            @(posedge clk);
            @(negedge clk);
            kec_stop = 1'b0;

            $display("INFO: %s streamed 256 coeffs in %0d cycles", label, cyc);

            tb_rd_en = 1'b1;
            for (i = 0; i < 256; i = i + 1) begin
                @(negedge clk);
                tb_addr = i[7:0];
                @(posedge clk);
                #1;
                exp_val = (which_seed == 0) ? exp_parse[i] :
                          (which_seed == 1) ? exp_cbd2[i] : exp_cbd3[i];
                if (rdata0 !== exp_val) begin
                    $display("FAIL %s idx=%0d got=%0d exp=%0d", label, i, rdata0, exp_val);
                    errors = errors + 1;
                end
            end
            tb_rd_en = 1'b0;
        end
    endtask

    initial begin
        $readmemh("tb/vectors/rho_ij.hex",      rho_ij);
        $readmemh("tb/vectors/cbd2_seed.hex",   cbd2_seed);
        $readmemh("tb/vectors/cbd3_seed.hex",   cbd3_seed);
        $readmemh("tb/vectors/parsed_poly.hex", exp_parse);
        $readmemh("tb/vectors/cbd2_poly.hex",   exp_cbd2);
        $readmemh("tb/vectors/cbd3_poly.hex",   exp_cbd3);

        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        run_stream_sample(`KECCAK_SHAKE128, 2'd0, 34, 0, "SampleNTT");
        run_stream_sample(`KECCAK_SHAKE256, 2'd1, 33, 1, "SampleCBD2");
        run_stream_sample(`KECCAK_SHAKE256, 2'd2, 33, 2, "SampleCBD3");

        if (errors == 0)
            $display("PASS: tb_sampler_unit (streaming Parse, CBD2, CBD3 exact vs FIPS 203)");
        else
            $display("FAIL: tb_sampler_unit (%0d errors)", errors);
        $finish;
    end
endmodule
