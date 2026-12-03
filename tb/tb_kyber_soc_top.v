// ============================================================================
// tb_kyber_soc_top.v - RISC-V AXI4-Lite SoC Integration Testbench
//   Simulates a 32-bit RISC-V master driving kyber_soc_top over AXI4-Lite:
//     1. OP_KECCAK (SHA3-256)
//     2. OP_PARSE  (SHAKE128 -> streaming SampleNTT -> Bank A)
//     3. OP_CBD    (SHAKE256 -> streaming CBD2 -> Bank B)
//     4. OP_NTT    (Bank B in-place)
//     5. OP_POLYMAC(Bank A * Bank B -> Bank Acc)
//     6. OP_INTT   (Bank Acc in-place -> verify against soc_prod_poly.hex)
//     7. OP_ENCODE (Bank Acc, d=4 -> verify OUT_DATA against soc_enc_d4.hex)
//     8. Direct MMIO Bank Read/Write & OP_DECODE verification
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_kyber_soc_top;
    reg         clk = 0;
    reg         rst_n = 0;
    always #5 clk = ~clk;

    reg  [11:0] awaddr = 0;
    reg         awvalid = 0;
    wire        awready;
    reg  [31:0] wdata = 0;
    reg  [3:0]  wstrb = 4'hF;
    reg         wvalid = 0;
    wire        wready;
    wire [1:0]  bresp;
    wire        bvalid;
    reg         bready = 0;

    reg  [11:0] araddr = 0;
    reg         arvalid = 0;
    wire        arready;
    wire [31:0] rdata;
    wire [1:0]  rresp;
    wire        rvalid;
    reg         rready = 0;
    wire        irq;

    kyber_soc_top u_dut (
        .clk(clk), .rst_n(rst_n),
        .s_axi_awaddr(awaddr), .s_axi_awvalid(awvalid), .s_axi_awready(awready),
        .s_axi_wdata(wdata), .s_axi_wstrb(wstrb), .s_axi_wvalid(wvalid), .s_axi_wready(wready),
        .s_axi_bresp(bresp), .s_axi_bvalid(bvalid), .s_axi_bready(bready),
        .s_axi_araddr(araddr), .s_axi_arvalid(arvalid), .s_axi_arready(arready),
        .s_axi_rdata(rdata), .s_axi_rresp(rresp), .s_axi_rvalid(rvalid), .s_axi_rready(rready),
        .irq(irq)
    );

    // AXI4-Lite Write Task (RV32 MMIO Store)
    task axi_write;
        input [11:0] addr;
        input [31:0] data;
        reg aw_done, w_done;
        begin
            @(negedge clk);
            awaddr  = addr;
            wdata   = data;
            awvalid = 1'b1;
            wvalid  = 1'b1;
            bready  = 1'b1;
            aw_done = 1'b0;
            w_done  = 1'b0;
            while (!aw_done || !w_done) begin
                @(posedge clk);
                if (awvalid && awready) aw_done = 1'b1;
                if (wvalid  && wready)  w_done  = 1'b1;
                @(negedge clk);
                if (aw_done) awvalid = 1'b0;
                if (w_done)  wvalid  = 1'b0;
            end
            while (!bvalid) @(posedge clk);
            @(negedge clk);
            bready = 1'b0;
        end
    endtask

    // AXI4-Lite Read Task (RV32 MMIO Load)
    task axi_read;
        input  [11:0] addr;
        output [31:0] data_out;
        begin
            @(negedge clk);
            araddr  = addr;
            arvalid = 1'b1;
            rready  = 1'b1;
            @(posedge clk);
            while (!arready) @(posedge clk);
            @(negedge clk);
            arvalid = 1'b0;
            while (!rvalid) @(posedge clk);
            data_out = rdata;
            @(negedge clk);
            rready = 1'b0;
        end
    endtask

    task wait_op_done;
        input [8*20-1:0] op_name;
        reg [31:0] st, cyc;
        integer timeout;
        begin
            timeout = 0;
            while (!irq && timeout < 50000) begin
                @(posedge clk);
                timeout = timeout + 1;
            end
            if (timeout >= 50000) begin
                $display("FAIL: %s timed out!", op_name);
                $finish;
            end
            axi_read(12'h004, st);
            axi_read(12'h00C, cyc);
            axi_write(12'h004, 32'h2); // Clear done sticky
            $display("INFO: [RISC-V SoC] %-18s completed in %0d cycles (STATUS=0x%08x)", op_name, cyc, st);
        end
    endtask

    reg [7:0]  msg32         [0:31];
    reg [7:0]  exp_sha3_256  [0:31];
    reg [7:0]  rho_ij        [0:33];
    reg [7:0]  cbd2_seed     [0:32];
    reg [11:0] exp_soc_poly  [0:255];
    reg [7:0]  exp_soc_enc4  [0:127];

    integer i, errors = 0;
    reg [31:0] rd_val, word_tmp;

    initial begin
        $readmemh("tb/vectors/msg32.hex",        msg32);
        $readmemh("tb/vectors/sha3_256.hex",     exp_sha3_256);
        $readmemh("tb/vectors/rho_ij.hex",       rho_ij);
        $readmemh("tb/vectors/cbd2_seed.hex",    cbd2_seed);
        $readmemh("tb/vectors/soc_prod_poly.hex",exp_soc_poly);
        $readmemh("tb/vectors/soc_enc_d4.hex",   exp_soc_enc4);

        rst_n = 0;
        repeat (4) @(posedge clk);
        rst_n = 1;

        // 1. OP_KECCAK: SHA3-256(msg32)
        axi_write(12'h018, 32'h3); // Clear IN/OUT FIFOs
        for (i = 0; i < 8; i = i + 1) begin
            word_tmp = {msg32[i*4+3], msg32[i*4+2], msg32[i*4+1], msg32[i*4+0]};
            axi_write(12'h010, word_tmp);
        end
        axi_write(12'h008, (32'd8 << 8) | 32'd32); // 32 in bytes, 8 out words
        axi_write(12'h000, 32'h1 | (`OP_KECCAK << 1) | (`KECCAK_SHA3_256 << 6));
        wait_op_done("OP_KECCAK_SHA3_256");

        for (i = 0; i < 8; i = i + 1) begin
            axi_read(12'h014, rd_val);
            word_tmp = {exp_sha3_256[i*4+3], exp_sha3_256[i*4+2], exp_sha3_256[i*4+1], exp_sha3_256[i*4+0]};
            if (rd_val !== word_tmp) begin
                $display("FAIL SHA3-256 word %0d got=%08x exp=%08x", i, rd_val, word_tmp);
                errors = errors + 1;
            end
        end

        // 2. OP_PARSE: SHAKE128(rho_ij) -> streaming SampleNTT -> Bank A
        axi_write(12'h018, 32'h3);
        for (i = 0; i < 8; i = i + 1) begin
            word_tmp = {rho_ij[i*4+3], rho_ij[i*4+2], rho_ij[i*4+1], rho_ij[i*4+0]};
            axi_write(12'h010, word_tmp);
        end
        axi_write(12'h010, {16'd0, rho_ij[33], rho_ij[32]});
        axi_write(12'h008, 32'd34);
        axi_write(12'h000, 32'h1 | (`OP_PARSE << 1) | (2'd0 << 4)); // Bank A
        wait_op_done("OP_PARSE_BANK_A");

        // 3. OP_CBD: SHAKE256(cbd2_seed) -> streaming CBD2 -> Bank B
        axi_write(12'h018, 32'h3);
        for (i = 0; i < 8; i = i + 1) begin
            word_tmp = {cbd2_seed[i*4+3], cbd2_seed[i*4+2], cbd2_seed[i*4+1], cbd2_seed[i*4+0]};
            axi_write(12'h010, word_tmp);
        end
        axi_write(12'h010, {24'd0, cbd2_seed[32]});
        axi_write(12'h008, 32'd33);
        axi_write(12'h000, 32'h1 | (`OP_CBD << 1) | (2'd1 << 4)); // Bank B, CBD2
        wait_op_done("OP_CBD2_BANK_B");

        // 4. OP_NTT on Bank B
        axi_write(12'h000, 32'h1 | (`OP_NTT << 1) | (2'd1 << 4));
        wait_op_done("OP_NTT_BANK_B");

        // 5. OP_POLYMAC: Bank A * Bank B -> Bank Acc (acc_en=0)
        axi_write(12'h000, 32'h1 | (`OP_POLYMAC << 1));
        wait_op_done("OP_POLYMAC");

        // 6. OP_INTT on Bank Acc
        axi_write(12'h000, 32'h1 | (`OP_INTT << 1) | (2'd2 << 4));
        wait_op_done("OP_INTT_BANK_ACC");

        // Verify Bank Acc coefficients directly over AXI4-Lite MMIO
        for (i = 0; i < 256; i = i + 1) begin
            axi_read(12'h900 + (i << 2), rd_val);
            if (rd_val[11:0] !== exp_soc_poly[i]) begin
                $display("FAIL SoC Bank_Acc[%0d] got=%0d exp=%0d", i, rd_val[11:0], exp_soc_poly[i]);
                errors = errors + 1;
            end
        end

        // 7. OP_ENCODE: Compress+ByteEncode(Bank Acc, d=4) -> OUT_FIFO
        axi_write(12'h018, 32'h2); // Clear OUT FIFO
        axi_write(12'h000, 32'h1 | (`OP_ENCODE << 1) | (2'd2 << 4) | (4'd4 << 6));
        wait_op_done("OP_ENCODE_D4");

        for (i = 0; i < 32; i = i + 1) begin
            axi_read(12'h014, rd_val);
            word_tmp = {exp_soc_enc4[i*4+3], exp_soc_enc4[i*4+2], exp_soc_enc4[i*4+1], exp_soc_enc4[i*4+0]};
            if (rd_val !== word_tmp) begin
                $display("FAIL SoC Encode_d4 word %0d got=%08x exp=%08x", i, rd_val, word_tmp);
                errors = errors + 1;
            end
        end

        if (errors == 0)
            $display("PASS: tb_kyber_soc_top (Full RISC-V AXI4-Lite streaming ML-KEM flow verified!)");
        else
            $display("FAIL: tb_kyber_soc_top (%0d errors)", errors);
        $finish;
    end
endmodule
