// ============================================================================
// tb_ntt_core.v - Self-checking testbench for twiddle_rom, poly_bank, ntt_core
//   Tests Forward NTT, Inverse NTT, and NTT->INTT round-trip vs FIPS 203.
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_ntt_core;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg         start = 0;
    reg         mode_inv = 0;
    wire        busy, done;

    wire [6:0]  tw_addr;
    wire [11:0] tw_zeta;

    reg         tb_idle_mux = 0;
    reg         tb_we = 0;
    reg  [7:0]  tb_addr = 0;
    reg  [11:0] tb_wdata = 0;

    wire [7:0]  ntt_ra0, ntt_ra1;
    wire [11:0] rdata0, rdata1;
    wire        ntt_we0, ntt_we1;
    wire [7:0]  ntt_wa0, ntt_wa1;
    wire [11:0] ntt_wd0, ntt_wd1;

    twiddle_rom u_tw (.addr(tw_addr), .zeta(tw_zeta));

    poly_bank u_bank (
        .clk(clk),
        .raddr0(tb_idle_mux ? tb_addr : ntt_ra0),
        .raddr1(ntt_ra1),
        .rdata0(rdata0),
        .rdata1(rdata1),
        .we0(tb_idle_mux ? tb_we : ntt_we0),
        .waddr0(tb_idle_mux ? tb_addr : ntt_wa0),
        .wdata0(tb_idle_mux ? tb_wdata : ntt_wd0),
        .we1(tb_idle_mux ? 1'b0 : ntt_we1),
        .waddr1(ntt_wa1),
        .wdata1(ntt_wd1)
    );

    ntt_core u_dut (
        .clk(clk), .rst_n(rst_n),
        .start(start), .mode_inv(mode_inv),
        .busy(busy), .done(done),
        .tw_addr(tw_addr), .tw_zeta(tw_zeta),
        .raddr0(ntt_ra0), .raddr1(ntt_ra1),
        .rdata0(rdata0), .rdata1(rdata1),
        .we0(ntt_we0), .waddr0(ntt_wa0), .wdata0(ntt_wd0),
        .we1(ntt_we1), .waddr1(ntt_wa1), .wdata1(ntt_wd1)
    );

    reg [11:0] vec_poly_a [0:255];
    reg [11:0] vec_ntt_a  [0:255];
    reg [11:0] vec_poly_b [0:255];
    reg [11:0] vec_ntt_b  [0:255];

    integer i, errors = 0, cyc;

    task load_bank;
        input integer which; // 0: poly_a, 1: poly_b
        begin
            tb_idle_mux = 1'b1;
            for (i = 0; i < 256; i = i + 1) begin
                @(negedge clk);
                tb_addr  = i[7:0];
                tb_wdata = (which == 0) ? vec_poly_a[i] : vec_poly_b[i];
                tb_we    = 1'b1;
                @(posedge clk);
            end
            @(negedge clk);
            tb_we       = 1'b0;
            tb_idle_mux = 1'b0;
        end
    endtask

    task run_ntt;
        input inv;
        begin
            @(negedge clk);
            mode_inv = inv;
            start    = 1'b1;
            @(posedge clk);
            @(negedge clk);
            start = 1'b0;
            cyc = 0;
            while (!done) begin
                @(posedge clk);
                cyc = cyc + 1;
                if (cyc > 10000) begin
                    $display("FAIL: ntt_core timeout!");
                    $finish;
                end
            end
        end
    endtask

    task check_bank;
        input integer which; // 0: ntt_a, 1: poly_a, 2: ntt_b, 3: poly_b
        input [8*24-1:0] label;
        reg [11:0] exp_val;
        begin
            tb_idle_mux = 1'b1;
            tb_we       = 1'b0;
            for (i = 0; i < 256; i = i + 1) begin
                @(negedge clk);
                tb_addr = i[7:0];
                @(posedge clk);
                #1;
                case (which)
                    0: exp_val = vec_ntt_a[i];
                    1: exp_val = vec_poly_a[i];
                    2: exp_val = vec_ntt_b[i];
                    default: exp_val = vec_poly_b[i];
                endcase
                if (rdata0 !== exp_val) begin
                    $display("FAIL %s idx=%0d got=%0d exp=%0d", label, i, rdata0, exp_val);
                    errors = errors + 1;
                end
            end
            tb_idle_mux = 1'b0;
        end
    endtask

    initial begin
        $readmemh("tb/vectors/poly_a.hex", vec_poly_a);
        $readmemh("tb/vectors/ntt_a.hex",  vec_ntt_a);
        $readmemh("tb/vectors/poly_b.hex", vec_poly_b);
        $readmemh("tb/vectors/ntt_b.hex",  vec_ntt_b);

        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        // Test 1: Forward NTT on poly_a
        load_bank(0);
        run_ntt(1'b0);
        $display("INFO: Forward NTT completed in %0d cycles", cyc);
        check_bank(0, "Forward_NTT_A");

        // Test 2: Inverse NTT back to poly_a (round-trip)
        run_ntt(1'b1);
        $display("INFO: Inverse NTT completed in %0d cycles", cyc);
        check_bank(1, "Inverse_NTT_A");

        // Test 3: Forward + Inverse NTT on poly_b
        load_bank(1);
        run_ntt(1'b0);
        check_bank(2, "Forward_NTT_B");
        run_ntt(1'b1);
        check_bank(3, "Inverse_NTT_B");

        if (errors == 0)
            $display("PASS: tb_ntt_core (Forward NTT, Inverse NTT, and round-trips exact)");
        else
            $display("FAIL: tb_ntt_core (%0d errors)", errors);
        $finish;
    end
endmodule
