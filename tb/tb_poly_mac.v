// ============================================================================
// tb_poly_mac.v - Self-checking testbench for poly_mac (FIPS 203 BaseMul)
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_poly_mac;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg         start = 0;
    reg         acc_en = 0;
    wire        busy, done;

    wire [6:0]  tw_addr;
    wire [11:0] tw_zeta;
    wire [7:0]  mac_ra0, mac_ra1;
    wire [11:0] a_r0, a_r1, b_r0, b_r1, c_r0, c_r1;
    wire        mac_we0, mac_we1;
    wire [7:0]  mac_wa0, mac_wa1;
    wire [11:0] mac_wd0, mac_wd1;

    reg         tb_idle_mux = 0;
    reg         tb_we_a = 0, tb_we_b = 0, tb_we_c = 0;
    reg  [7:0]  tb_addr = 0;
    reg  [11:0] tb_wdata = 0;

    twiddle_rom u_tw (.addr(tw_addr), .zeta(tw_zeta));

    poly_bank u_bank_a (
        .clk(clk),
        .raddr0(tb_idle_mux ? tb_addr : mac_ra0), .raddr1(mac_ra1),
        .rdata0(a_r0), .rdata1(a_r1),
        .we0(tb_we_a), .waddr0(tb_addr), .wdata0(tb_wdata),
        .we1(1'b0), .waddr1(8'd0), .wdata1(12'd0)
    );

    poly_bank u_bank_b (
        .clk(clk),
        .raddr0(tb_idle_mux ? tb_addr : mac_ra0), .raddr1(mac_ra1),
        .rdata0(b_r0), .rdata1(b_r1),
        .we0(tb_we_b), .waddr0(tb_addr), .wdata0(tb_wdata),
        .we1(1'b0), .waddr1(8'd0), .wdata1(12'd0)
    );

    poly_bank u_bank_acc (
        .clk(clk),
        .raddr0(tb_idle_mux ? tb_addr : mac_ra0), .raddr1(mac_ra1),
        .rdata0(c_r0), .rdata1(c_r1),
        .we0(tb_we_c ? 1'b1 : mac_we0), .waddr0(tb_we_c ? tb_addr : mac_wa0), .wdata0(tb_we_c ? tb_wdata : mac_wd0),
        .we1(tb_we_c ? 1'b0 : mac_we1), .waddr1(mac_wa1), .wdata1(mac_wd1)
    );

    poly_mac u_dut (
        .clk(clk), .rst_n(rst_n),
        .start(start), .acc_en(acc_en),
        .busy(busy), .done(done),
        .tw_addr(tw_addr), .tw_zeta(tw_zeta),
        .raddr0(mac_ra0), .raddr1(mac_ra1),
        .a_rdata0(a_r0), .a_rdata1(a_r1),
        .b_rdata0(b_r0), .b_rdata1(b_r1),
        .acc_rdata0(c_r0), .acc_rdata1(c_r1),
        .acc_we0(mac_we0), .acc_waddr0(mac_wa0), .acc_wdata0(mac_wd0),
        .acc_we1(mac_we1), .acc_waddr1(mac_wa1), .acc_wdata1(mac_wd1)
    );

    reg [11:0] vec_ntt_a    [0:255];
    reg [11:0] vec_ntt_b    [0:255];
    reg [11:0] vec_prod_ntt [0:255];
    integer i, cyc, errors = 0;
    reg [11:0] exp_val;

    initial begin
        $readmemh("tb/vectors/ntt_a.hex",    vec_ntt_a);
        $readmemh("tb/vectors/ntt_b.hex",    vec_ntt_b);
        $readmemh("tb/vectors/prod_ntt.hex", vec_prod_ntt);

        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        // Load Bank A and Bank B
        tb_idle_mux = 1;
        for (i = 0; i < 256; i = i + 1) begin
            @(negedge clk);
            tb_addr  = i[7:0];
            tb_wdata = vec_ntt_a[i];
            tb_we_a  = 1;
            @(posedge clk);
        end
        @(negedge clk); tb_we_a = 0;

        for (i = 0; i < 256; i = i + 1) begin
            @(negedge clk);
            tb_addr  = i[7:0];
            tb_wdata = vec_ntt_b[i];
            tb_we_b  = 1;
            @(posedge clk);
        end
        @(negedge clk); tb_we_b = 0; tb_idle_mux = 0;

        // Test 1: acc_en = 0 (overwrite)
        @(negedge clk); acc_en = 0; start = 1;
        @(posedge clk);
        @(negedge clk); start = 0;
        cyc = 0;
        while (!done) begin
            @(posedge clk);
            cyc = cyc + 1;
        end
        $display("INFO: poly_mac (acc=0) finished in %0d cycles", cyc);

        tb_idle_mux = 1;
        for (i = 0; i < 256; i = i + 1) begin
            @(negedge clk);
            tb_addr = i[7:0];
            @(posedge clk);
            #1;
            if (c_r0 !== vec_prod_ntt[i]) begin
                $display("FAIL poly_mac(acc=0) idx=%0d got=%0d exp=%0d", i, c_r0, vec_prod_ntt[i]);
                errors = errors + 1;
            end
        end
        tb_idle_mux = 0;

        // Test 2: acc_en = 1 (accumulate: 2 * prod_ntt mod 3329)
        @(negedge clk); acc_en = 1; start = 1;
        @(posedge clk);
        @(negedge clk); start = 0;
        while (!done) @(posedge clk);

        tb_idle_mux = 1;
        for (i = 0; i < 256; i = i + 1) begin
            @(negedge clk);
            tb_addr = i[7:0];
            @(posedge clk);
            #1;
            exp_val = (vec_prod_ntt[i] * 2) % 3329;
            if (c_r0 !== exp_val) begin
                $display("FAIL poly_mac(acc=1) idx=%0d got=%0d exp=%0d", i, c_r0, exp_val);
                errors = errors + 1;
            end
        end

        if (errors == 0)
            $display("PASS: tb_poly_mac (overwrite + accumulate modes exact vs FIPS 203)");
        else
            $display("FAIL: tb_poly_mac (%0d errors)", errors);
        $finish;
    end
endmodule
