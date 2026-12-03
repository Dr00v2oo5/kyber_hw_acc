// ============================================================================
// kyber_soc_top.v - RISC-V SoC ML-KEM / CRYSTALS-Kyber Streaming Accelerator
//   - AXI4-Lite 32-bit Slave MMIO + Interrupt output (PicoRV32 / Ibex SoC)
//   - Unified Streaming Pipeline: Keccak -> Sampler -> Ping-Pong Banks ->
//     Unified NTT/INTT -> PolyMAC -> Codec
// ============================================================================
`include "kyber_pkg.vh"

module kyber_soc_top (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Lite Slave Interface
    input  wire [11:0] s_axi_awaddr,
    input  wire        s_axi_awvalid,
    output reg         s_axi_awready,

    input  wire [31:0] s_axi_wdata,
    input  wire [3:0]  s_axi_wstrb,
    input  wire        s_axi_wvalid,
    output reg         s_axi_wready,

    output reg  [1:0]  s_axi_bresp,
    output reg         s_axi_bvalid,
    input  wire        s_axi_bready,

    input  wire [11:0] s_axi_araddr,
    input  wire        s_axi_arvalid,
    output reg         s_axi_arready,

    output reg  [31:0] s_axi_rdata,
    output reg  [1:0]  s_axi_rresp,
    output reg         s_axi_rvalid,
    input  wire        s_axi_rready,

    output wire        irq
);

    // ------------------------------------------------------------------------
    // CSR & Control State
    // ------------------------------------------------------------------------
    reg        op_busy;
    reg        op_done_sticky;
    reg [2:0]  active_op;
    reg [1:0]  active_bank;
    reg [3:0]  active_param4; // d_param or {2'b0, keccak_mode}
    reg        active_acc_en;

    reg [7:0]  param_in_bytes;
    reg [7:0]  param_sq_words;
    reg [31:0] cycle_cnt;

    assign irq = op_done_sticky;

    // ------------------------------------------------------------------------
    // Input & Output 32-bit FIFOs (for Seeds / Hashes / Encoded Polynomials)
    // ------------------------------------------------------------------------
    reg [31:0] in_fifo_mem [0:383];
    reg [8:0]  in_wr_ptr, in_rd_ptr, in_fifo_cnt;

    reg [31:0] out_fifo_mem [0:383];
    reg [8:0]  out_wr_ptr, out_rd_ptr, out_fifo_cnt;

    // ------------------------------------------------------------------------
    // Shared Twiddle ROM (shared between NTT/INTT and PolyMAC)
    // ------------------------------------------------------------------------
    wire [6:0]  ntt_tw_addr, mac_tw_addr;
    wire [6:0]  tw_addr = (active_op == `OP_POLYMAC) ? mac_tw_addr : ntt_tw_addr;
    wire [11:0] tw_zeta;

    twiddle_rom u_tw_rom (
        .addr (tw_addr),
        .zeta (tw_zeta)
    );

    // ------------------------------------------------------------------------
    // Submodule Wires
    // ------------------------------------------------------------------------
    // NTT Core
    reg         ntt_start;
    reg         ntt_mode_inv;
    wire        ntt_busy, ntt_done;
    wire [7:0]  ntt_raddr0, ntt_raddr1;
    wire [11:0] ntt_rdata0, ntt_rdata1;
    wire        ntt_we0, ntt_we1;
    wire [7:0]  ntt_waddr0, ntt_waddr1;
    wire [11:0] ntt_wdata0, ntt_wdata1;

    // PolyMAC
    reg         mac_start;
    wire        mac_busy, mac_done;
    wire [7:0]  mac_raddr0, mac_raddr1;
    wire        mac_we0, mac_we1;
    wire [7:0]  mac_waddr0, mac_waddr1;
    wire [11:0] mac_wdata0, mac_wdata1;

    // Keccak Sponge
    reg         kec_start;
    reg  [1:0]  kec_mode;
    reg         kec_stop_sq;
    reg         kec_msg_empty;
    wire        kec_in_valid;
    wire        kec_in_ready;
    wire [7:0]  kec_in_data;
    wire        kec_in_last;
    wire        kec_out_valid;
    wire        kec_out_ready;
    wire [63:0] kec_out_data;
    wire        kec_busy;

    // Sampler Unit
    reg         smp_start;
    reg  [1:0]  smp_mode;
    wire        smp_busy, smp_done;
    wire [8:0]  smp_cnt;
    wire        smp_in_ready;
    wire        smp_we;
    wire [7:0]  smp_waddr;
    wire [11:0] smp_wdata;

    // Codec Unit
    reg         cdc_start;
    reg         cdc_op_decode;
    wire        cdc_busy, cdc_done;
    wire [7:0]  cdc_raddr;
    wire        cdc_we;
    wire [7:0]  cdc_waddr;
    wire [11:0] cdc_wdata;
    wire        cdc_out_valid;
    wire        cdc_out_ready;
    wire [31:0] cdc_out_data;
    wire        cdc_in_valid;
    wire        cdc_in_ready;
    wire [31:0] cdc_in_data;

    // ------------------------------------------------------------------------
    // Three Ping-Pong Polynomial Banks (Bank A=0, Bank B=1, Bank Acc=2)
    // ------------------------------------------------------------------------
    reg         mmio_bank_we;
    reg  [1:0]  mmio_bank_sel;
    reg  [7:0]  mmio_bank_addr;
    reg  [11:0] mmio_bank_wdata;

    wire [11:0] bank_a_r0, bank_a_r1;
    wire [11:0] bank_b_r0, bank_b_r1;
    wire [11:0] bank_c_r0, bank_c_r1;

    // Read address muxing per bank (explicit always @(*) for Verilog-2001 sensitivity)
    reg [7:0] ba_ra0, ba_ra1, bb_ra0, bb_ra1, bc_ra0, bc_ra1;
    always @(*) begin
        ba_ra0 = 8'd0; ba_ra1 = 8'd0;
        bb_ra0 = 8'd0; bb_ra1 = 8'd0;
        bc_ra0 = 8'd0; bc_ra1 = 8'd0;

        if (!op_busy) begin
            ba_ra0 = mmio_bank_addr;
            bb_ra0 = mmio_bank_addr;
            bc_ra0 = mmio_bank_addr;
        end else if (active_op == `OP_POLYMAC) begin
            ba_ra0 = mac_raddr0; ba_ra1 = mac_raddr1;
            bb_ra0 = mac_raddr0; bb_ra1 = mac_raddr1;
            bc_ra0 = mac_raddr0; bc_ra1 = mac_raddr1;
        end else if (active_op == `OP_NTT || active_op == `OP_INTT) begin
            case (active_bank)
                2'd0: begin ba_ra0 = ntt_raddr0; ba_ra1 = ntt_raddr1; end
                2'd1: begin bb_ra0 = ntt_raddr0; bb_ra1 = ntt_raddr1; end
                2'd2: begin bc_ra0 = ntt_raddr0; bc_ra1 = ntt_raddr1; end
                default: ;
            endcase
        end else if (active_op == `OP_ENCODE) begin
            case (active_bank)
                2'd0: ba_ra0 = cdc_raddr;
                2'd1: bb_ra0 = cdc_raddr;
                2'd2: bc_ra0 = cdc_raddr;
                default: ;
            endcase
        end
    end

    // Write port muxing per bank
    reg        ba_we0, ba_we1, bb_we0, bb_we1, bc_we0, bc_we1;
    reg [7:0]  ba_wa0, ba_wa1, bb_wa0, bb_wa1, bc_wa0, bc_wa1;
    reg [11:0] ba_wd0, ba_wd1, bb_wd0, bb_wd1, bc_wd0, bc_wd1;

    always @(*) begin
        ba_we0 = 1'b0; ba_wa0 = 8'd0; ba_wd0 = 12'd0;
        ba_we1 = 1'b0; ba_wa1 = 8'd0; ba_wd1 = 12'd0;
        bb_we0 = 1'b0; bb_wa0 = 8'd0; bb_wd0 = 12'd0;
        bb_we1 = 1'b0; bb_wa1 = 8'd0; bb_wd1 = 12'd0;
        bc_we0 = 1'b0; bc_wa0 = 8'd0; bc_wd0 = 12'd0;
        bc_we1 = 1'b0; bc_wa1 = 8'd0; bc_wd1 = 12'd0;

        if (!op_busy) begin
            if (mmio_bank_we) begin
                case (mmio_bank_sel)
                    2'd0: begin ba_we0 = 1'b1; ba_wa0 = mmio_bank_addr; ba_wd0 = mmio_bank_wdata; end
                    2'd1: begin bb_we0 = 1'b1; bb_wa0 = mmio_bank_addr; bb_wd0 = mmio_bank_wdata; end
                    2'd2: begin bc_we0 = 1'b1; bc_wa0 = mmio_bank_addr; bc_wd0 = mmio_bank_wdata; end
                    default: ;
                endcase
            end
        end else begin
            if (active_op == `OP_NTT || active_op == `OP_INTT) begin
                case (active_bank)
                    2'd0: begin ba_we0=ntt_we0; ba_wa0=ntt_waddr0; ba_wd0=ntt_wdata0; ba_we1=ntt_we1; ba_wa1=ntt_waddr1; ba_wd1=ntt_wdata1; end
                    2'd1: begin bb_we0=ntt_we0; bb_wa0=ntt_waddr0; bb_wd0=ntt_wdata0; bb_we1=ntt_we1; bb_wa1=ntt_waddr1; bb_wd1=ntt_wdata1; end
                    2'd2: begin bc_we0=ntt_we0; bc_wa0=ntt_waddr0; bc_wd0=ntt_wdata0; bc_we1=ntt_we1; bc_wa1=ntt_waddr1; bc_wd1=ntt_wdata1; end
                    default: ;
                endcase
            end else if (active_op == `OP_POLYMAC) begin
                bc_we0 = mac_we0; bc_wa0 = mac_waddr0; bc_wd0 = mac_wdata0;
                bc_we1 = mac_we1; bc_wa1 = mac_waddr1; bc_wd1 = mac_wdata1;
            end else if (active_op == `OP_PARSE || active_op == `OP_CBD) begin
                case (active_bank)
                    2'd0: begin ba_we0 = smp_we; ba_wa0 = smp_waddr; ba_wd0 = smp_wdata; end
                    2'd1: begin bb_we0 = smp_we; bb_wa0 = smp_waddr; bb_wd0 = smp_wdata; end
                    2'd2: begin bc_we0 = smp_we; bc_wa0 = smp_waddr; bc_wd0 = smp_wdata; end
                    default: ;
                endcase
            end else if (active_op == `OP_DECODE) begin
                case (active_bank)
                    2'd0: begin ba_we0 = cdc_we; ba_wa0 = cdc_waddr; ba_wd0 = cdc_wdata; end
                    2'd1: begin bb_we0 = cdc_we; bb_wa0 = cdc_waddr; bb_wd0 = cdc_wdata; end
                    2'd2: begin bc_we0 = cdc_we; bc_wa0 = cdc_waddr; bc_wd0 = cdc_wdata; end
                    default: ;
                endcase
            end
        end
    end

    poly_bank u_bank_a (
        .clk(clk),
        .raddr0(ba_ra0), .raddr1(ba_ra1), .rdata0(bank_a_r0), .rdata1(bank_a_r1),
        .we0(ba_we0), .waddr0(ba_wa0), .wdata0(ba_wd0),
        .we1(ba_we1), .waddr1(ba_wa1), .wdata1(ba_wd1)
    );

    poly_bank u_bank_b (
        .clk(clk),
        .raddr0(bb_ra0), .raddr1(bb_ra1), .rdata0(bank_b_r0), .rdata1(bank_b_r1),
        .we0(bb_we0), .waddr0(bb_wa0), .wdata0(bb_wd0),
        .we1(bb_we1), .waddr1(bb_wa1), .wdata1(bb_wd1)
    );

    poly_bank u_bank_acc (
        .clk(clk),
        .raddr0(bc_ra0), .raddr1(bc_ra1), .rdata0(bank_c_r0), .rdata1(bank_c_r1),
        .we0(bc_we0), .waddr0(bc_wa0), .wdata0(bc_wd0),
        .we1(bc_we1), .waddr1(bc_wa1), .wdata1(bc_wd1)
    );

    wire [11:0] sel_bank_rdata0 = (active_bank == 2'd0) ? bank_a_r0 :
                                  (active_bank == 2'd1) ? bank_b_r0 : bank_c_r0;
    wire [11:0] sel_bank_rdata1 = (active_bank == 2'd0) ? bank_a_r1 :
                                  (active_bank == 2'd1) ? bank_b_r1 : bank_c_r1;

    assign ntt_rdata0 = sel_bank_rdata0;
    assign ntt_rdata1 = sel_bank_rdata1;

    // ------------------------------------------------------------------------
    // Instantiate Core Datapath Engines
    // ------------------------------------------------------------------------
    ntt_core u_ntt (
        .clk(clk), .rst_n(rst_n),
        .start(ntt_start), .mode_inv(ntt_mode_inv),
        .busy(ntt_busy), .done(ntt_done),
        .tw_addr(ntt_tw_addr), .tw_zeta(tw_zeta),
        .raddr0(ntt_raddr0), .raddr1(ntt_raddr1),
        .rdata0(ntt_rdata0), .rdata1(ntt_rdata1),
        .we0(ntt_we0), .waddr0(ntt_waddr0), .wdata0(ntt_wdata0),
        .we1(ntt_we1), .waddr1(ntt_waddr1), .wdata1(ntt_wdata1)
    );

    poly_mac u_mac (
        .clk(clk), .rst_n(rst_n),
        .start(mac_start), .acc_en(active_acc_en),
        .busy(mac_busy), .done(mac_done),
        .tw_addr(mac_tw_addr), .tw_zeta(tw_zeta),
        .raddr0(mac_raddr0), .raddr1(mac_raddr1),
        .a_rdata0(bank_a_r0), .a_rdata1(bank_a_r1),
        .b_rdata0(bank_b_r0), .b_rdata1(bank_b_r1),
        .acc_rdata0(bank_c_r0), .acc_rdata1(bank_c_r1),
        .acc_we0(mac_we0), .acc_waddr0(mac_waddr0), .acc_wdata0(mac_wdata0),
        .acc_we1(mac_we1), .acc_waddr1(mac_waddr1), .acc_wdata1(mac_wdata1)
    );

    // Keccak <-> FIFO / Sampler streaming control
    reg        kec_feed_active;
    reg [7:0]  kec_bytes_sent;
    reg [1:0]  kec_byte_sub;
    reg        kec_sq_active;
    reg [7:0]  kec_sq_words_sent;
    reg        kec_sq_half;

    wire [31:0] in_fifo_head = in_fifo_mem[in_rd_ptr];
    assign kec_in_valid = kec_feed_active && (in_fifo_cnt > 9'd0) && (kec_bytes_sent < param_in_bytes);
    assign kec_in_data  = in_fifo_head[8*kec_byte_sub +: 8];
    assign kec_in_last  = (kec_bytes_sent == (param_in_bytes - 8'd1));

    wire kec_direct_to_smp = (active_op == `OP_PARSE || active_op == `OP_CBD);
    assign kec_out_ready   = kec_direct_to_smp ? smp_in_ready :
                             (kec_sq_active && (out_fifo_cnt < 9'd384) && (kec_sq_half == 1'b1));

    keccak_sponge u_keccak (
        .clk(clk), .rst_n(rst_n),
        .start(kec_start), .mode(kec_mode),
        .stop_squeeze(kec_stop_sq),
        .msg_empty(kec_msg_empty),
        .in_valid(kec_in_valid), .in_ready(kec_in_ready),
        .in_data(kec_in_data), .in_last(kec_in_last),
        .out_valid(kec_out_valid), .out_ready(kec_out_ready),
        .out_data(kec_out_data), .busy(kec_busy)
    );

    sampler_unit u_sampler (
        .clk(clk), .rst_n(rst_n),
        .start(smp_start), .mode(smp_mode),
        .busy(smp_busy), .done(smp_done), .sampled_cnt(smp_cnt),
        .in_valid(kec_direct_to_smp && kec_out_valid),
        .in_ready(smp_in_ready),
        .in_data(kec_out_data),
        .we(smp_we), .waddr(smp_waddr), .wdata(smp_wdata)
    );

    assign cdc_out_ready = (out_fifo_cnt < 9'd384);
    assign cdc_in_valid  = (active_op == `OP_DECODE) && (in_fifo_cnt > 9'd0);
    assign cdc_in_data   = in_fifo_head;

    codec_unit u_codec (
        .clk(clk), .rst_n(rst_n),
        .start(cdc_start), .op_decode(cdc_op_decode), .d_param(active_param4),
        .busy(cdc_busy), .done(cdc_done),
        .raddr(cdc_raddr), .rdata(sel_bank_rdata0),
        .we(cdc_we), .waddr(cdc_waddr), .wdata(cdc_wdata),
        .out_valid(cdc_out_valid), .out_ready(cdc_out_ready), .out_data(cdc_out_data),
        .in_valid(cdc_in_valid), .in_ready(cdc_in_ready), .in_data(cdc_in_data)
    );

    // ------------------------------------------------------------------------
    // AXI4-Lite Slave + Operation Sequencing
    // ------------------------------------------------------------------------
    reg        aw_lat, w_lat;
    reg [11:0] awaddr_r;
    reg [31:0] wdata_r;
    reg [1:0]  ar_state;
    reg [11:0] araddr_r;

    wire [11:0] mmio_rd_bank_data = (araddr_r[11:10] == 2'd0) ? bank_a_r0 :
                                    (araddr_r[11:10] == 2'd1) ? bank_b_r0 : bank_c_r0;

    // Decode MMIO Bank index from address:
    //   0x100..0x4FC -> Bank A (0)
    //   0x500..0x8FC -> Bank B (1)
    //   0x900..0xCFC -> Bank Acc (2)
    function [1:0] addr_to_bank;
        input [11:0] addr;
        begin
            if (addr >= 12'h100 && addr < 12'h500)      addr_to_bank = 2'd0;
            else if (addr >= 12'h500 && addr < 12'h900) addr_to_bank = 2'd1;
            else                                        addr_to_bank = 2'd2;
        end
    endfunction

    function [7:0] addr_to_coeff;
        input [11:0] addr;
        reg [11:0] off;
        begin
            if (addr >= 12'h900)      off = addr - 12'h900;
            else if (addr >= 12'h500) off = addr - 12'h500;
            else                      off = addr - 12'h100;
            addr_to_coeff = off[9:2];
        end
    endfunction

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s_axi_awready <= 1'b0;
            s_axi_wready  <= 1'b0;
            s_axi_bresp   <= 2'b00;
            s_axi_bvalid  <= 1'b0;
            s_axi_arready <= 1'b0;
            s_axi_rdata   <= 32'd0;
            s_axi_rresp   <= 2'b00;
            s_axi_rvalid  <= 1'b0;

            aw_lat <= 1'b0; w_lat <= 1'b0;
            awaddr_r <= 12'd0; wdata_r <= 32'd0;
            ar_state <= 2'd0; araddr_r <= 12'd0;

            op_busy <= 1'b0; op_done_sticky <= 1'b0;
            active_op <= 3'd0; active_bank <= 2'd0;
            active_param4 <= 4'd0; active_acc_en <= 1'b0;
            param_in_bytes <= 8'd0; param_sq_words <= 8'd0;
            cycle_cnt <= 32'd0;

            in_wr_ptr <= 9'd0; in_rd_ptr <= 9'd0; in_fifo_cnt <= 9'd0;
            out_wr_ptr <= 9'd0; out_rd_ptr <= 9'd0; out_fifo_cnt <= 9'd0;

            mmio_bank_we <= 1'b0; mmio_bank_sel <= 2'd0;
            mmio_bank_addr <= 8'd0; mmio_bank_wdata <= 12'd0;

            ntt_start <= 1'b0; ntt_mode_inv <= 1'b0;
            mac_start <= 1'b0;
            kec_start <= 1'b0; kec_mode <= 2'd0; kec_stop_sq <= 1'b0; kec_msg_empty <= 1'b0;
            smp_start <= 1'b0; smp_mode <= 2'd0;
            cdc_start <= 1'b0; cdc_op_decode <= 1'b0;

            kec_feed_active <= 1'b0; kec_bytes_sent <= 8'd0; kec_byte_sub <= 2'd0;
            kec_sq_active <= 1'b0; kec_sq_words_sent <= 8'd0; kec_sq_half <= 1'b0;
        end else begin
            // Clear 1-cycle pulses
            s_axi_awready <= 1'b0;
            s_axi_wready  <= 1'b0;
            s_axi_arready <= 1'b0;
            mmio_bank_we  <= 1'b0;
            ntt_start     <= 1'b0;
            mac_start     <= 1'b0;
            kec_start     <= 1'b0;
            kec_stop_sq   <= 1'b0;
            smp_start     <= 1'b0;
            cdc_start     <= 1'b0;

            // ----------------------------------------------------------------
            // Cycle counter & Completion detection
            // ----------------------------------------------------------------
            if (op_busy) begin
                cycle_cnt <= cycle_cnt + 32'd1;

                // Keccak absorb byte streaming from IN_FIFO
                if (kec_in_valid && kec_in_ready) begin
                    kec_bytes_sent <= kec_bytes_sent + 8'd1;
                    if (kec_bytes_sent == (param_in_bytes - 8'd1)) begin
                        kec_feed_active <= 1'b0;
                        // Pop final word
                        in_rd_ptr   <= (in_rd_ptr == 9'd383) ? 9'd0 : (in_rd_ptr + 9'd1);
                        in_fifo_cnt <= in_fifo_cnt - 9'd1;
                        kec_byte_sub <= 2'd0;
                    end else if (kec_byte_sub == 2'd3) begin
                        kec_byte_sub <= 2'd0;
                        in_rd_ptr    <= (in_rd_ptr == 9'd383) ? 9'd0 : (in_rd_ptr + 9'd1);
                        in_fifo_cnt  <= in_fifo_cnt - 9'd1;
                    end else begin
                        kec_byte_sub <= kec_byte_sub + 2'd1;
                    end
                end

                // Keccak raw squeeze -> OUT_FIFO (OP_KECCAK only)
                if (kec_sq_active && kec_out_valid && (out_fifo_cnt < 9'd384)) begin
                    out_fifo_mem[out_wr_ptr] <= kec_sq_half ? kec_out_data[63:32] : kec_out_data[31:0];
                    out_wr_ptr   <= (out_wr_ptr == 9'd383) ? 9'd0 : (out_wr_ptr + 9'd1);
                    out_fifo_cnt <= out_fifo_cnt + 9'd1;
                    kec_sq_words_sent <= kec_sq_words_sent + 8'd1;
                    kec_sq_half  <= ~kec_sq_half;

                    if (kec_sq_words_sent == (param_sq_words - 8'd1)) begin
                        kec_sq_active  <= 1'b0;
                        kec_stop_sq    <= 1'b1;
                        op_busy        <= 1'b0;
                        op_done_sticky <= 1'b1;
                    end
                end

                // Codec Encode -> OUT_FIFO
                if (active_op == `OP_ENCODE && cdc_out_valid && cdc_out_ready) begin
                    out_fifo_mem[out_wr_ptr] <= cdc_out_data;
                    out_wr_ptr   <= (out_wr_ptr == 9'd383) ? 9'd0 : (out_wr_ptr + 9'd1);
                    out_fifo_cnt <= out_fifo_cnt + 9'd1;
                end

                // Codec Decode <- IN_FIFO
                if (active_op == `OP_DECODE && cdc_in_valid && cdc_in_ready) begin
                    in_rd_ptr   <= (in_rd_ptr == 9'd383) ? 9'd0 : (in_rd_ptr + 9'd1);
                    in_fifo_cnt <= in_fifo_cnt - 9'd1;
                end

                // Done signals
                if ((active_op == `OP_NTT || active_op == `OP_INTT) && ntt_done) begin
                    op_busy <= 1'b0; op_done_sticky <= 1'b1;
                end else if (active_op == `OP_POLYMAC && mac_done) begin
                    op_busy <= 1'b0; op_done_sticky <= 1'b1;
                end else if ((active_op == `OP_PARSE || active_op == `OP_CBD) && smp_done) begin
                    kec_stop_sq <= 1'b1;
                    op_busy <= 1'b0; op_done_sticky <= 1'b1;
                end else if ((active_op == `OP_ENCODE || active_op == `OP_DECODE) && cdc_done) begin
                    op_busy <= 1'b0; op_done_sticky <= 1'b1;
                end
            end

            // ----------------------------------------------------------------
            // AXI4-Lite Write Channel
            // ----------------------------------------------------------------
            if (s_axi_awvalid && !aw_lat && !s_axi_bvalid) begin
                s_axi_awready <= 1'b1;
                aw_lat        <= 1'b1;
                awaddr_r      <= s_axi_awaddr;
            end
            if (s_axi_wvalid && !w_lat && !s_axi_bvalid) begin
                s_axi_wready <= 1'b1;
                w_lat        <= 1'b1;
                wdata_r      <= s_axi_wdata;
            end

            if (aw_lat && w_lat && !s_axi_bvalid) begin
                aw_lat       <= 1'b0;
                w_lat        <= 1'b0;
                s_axi_bvalid <= 1'b1;
                s_axi_bresp  <= 2'b00;

                if (awaddr_r >= 12'h100 && awaddr_r < 12'hD00) begin
                    if (!op_busy) begin
                        mmio_bank_we    <= 1'b1;
                        mmio_bank_sel   <= addr_to_bank(awaddr_r);
                        mmio_bank_addr  <= addr_to_coeff(awaddr_r);
                        mmio_bank_wdata <= wdata_r[11:0];
                    end
                end else begin
                    case (awaddr_r)
                        12'h000: begin // CTRL
                            if (wdata_r[0] && !op_busy) begin
                                op_busy        <= 1'b1;
                                op_done_sticky <= 1'b0;
                                cycle_cnt      <= 32'd0;
                                active_op      <= wdata_r[3:1];
                                active_bank    <= wdata_r[5:4];
                                active_param4  <= wdata_r[9:6];
                                active_acc_en  <= wdata_r[10];

                                case (wdata_r[3:1])
                                    `OP_KECCAK: begin
                                        kec_start         <= 1'b1;
                                        kec_mode          <= wdata_r[7:6];
                                        kec_msg_empty     <= (param_in_bytes == 8'd0);
                                        kec_feed_active   <= (param_in_bytes != 8'd0);
                                        kec_bytes_sent    <= 8'd0;
                                        kec_byte_sub      <= 2'd0;
                                        kec_sq_active     <= 1'b1;
                                        kec_sq_words_sent <= 8'd0;
                                        kec_sq_half       <= 1'b0;
                                    end
                                    `OP_PARSE: begin
                                        kec_start       <= 1'b1;
                                        kec_mode        <= `KECCAK_SHAKE128;
                                        kec_msg_empty   <= (param_in_bytes == 8'd0);
                                        kec_feed_active <= (param_in_bytes != 8'd0);
                                        kec_bytes_sent  <= 8'd0;
                                        kec_byte_sub    <= 2'd0;
                                        kec_sq_active   <= 1'b0;
                                        smp_start       <= 1'b1;
                                        smp_mode        <= 2'd0; // Parse
                                    end
                                    `OP_CBD: begin
                                        kec_start       <= 1'b1;
                                        kec_mode        <= `KECCAK_SHAKE256;
                                        kec_msg_empty   <= (param_in_bytes == 8'd0);
                                        kec_feed_active <= (param_in_bytes != 8'd0);
                                        kec_bytes_sent  <= 8'd0;
                                        kec_byte_sub    <= 2'd0;
                                        kec_sq_active   <= 1'b0;
                                        smp_start       <= 1'b1;
                                        smp_mode        <= wdata_r[6] ? 2'd2 : 2'd1; // CBD3 or CBD2
                                    end
                                    `OP_NTT: begin
                                        ntt_start    <= 1'b1;
                                        ntt_mode_inv <= 1'b0;
                                    end
                                    `OP_INTT: begin
                                        ntt_start    <= 1'b1;
                                        ntt_mode_inv <= 1'b1;
                                    end
                                    `OP_POLYMAC: begin
                                        mac_start <= 1'b1;
                                    end
                                    `OP_ENCODE: begin
                                        cdc_start     <= 1'b1;
                                        cdc_op_decode <= 1'b0;
                                    end
                                    `OP_DECODE: begin
                                        cdc_start     <= 1'b1;
                                        cdc_op_decode <= 1'b1;
                                    end
                                    default: ;
                                endcase
                            end
                        end
                        12'h004: begin // STATUS W1C
                            if (wdata_r[1]) op_done_sticky <= 1'b0;
                        end
                        12'h008: begin // PARAM
                            param_in_bytes <= wdata_r[7:0];
                            param_sq_words <= wdata_r[15:8];
                        end
                        12'h010: begin // IN_DATA push
                            if (in_fifo_cnt < 9'd384) begin
                                in_fifo_mem[in_wr_ptr] <= wdata_r;
                                in_wr_ptr   <= (in_wr_ptr == 9'd383) ? 9'd0 : (in_wr_ptr + 9'd1);
                                in_fifo_cnt <= in_fifo_cnt + 9'd1;
                            end
                        end
                        12'h018: begin // FIFO_CTRL
                            if (wdata_r[0]) begin
                                in_wr_ptr <= 9'd0; in_rd_ptr <= 9'd0; in_fifo_cnt <= 9'd0;
                            end
                            if (wdata_r[1]) begin
                                out_wr_ptr <= 9'd0; out_rd_ptr <= 9'd0; out_fifo_cnt <= 9'd0;
                            end
                        end
                        default: ;
                    endcase
                end
            end

            if (s_axi_bvalid && s_axi_bready)
                s_axi_bvalid <= 1'b0;

            // ----------------------------------------------------------------
            // AXI4-Lite Read Channel (2-cycle wait for synchronous poly_bank)
            // ----------------------------------------------------------------
            if (s_axi_arvalid && (ar_state == 2'd0) && !s_axi_rvalid) begin
                s_axi_arready <= 1'b1;
                ar_state      <= 2'd1;
                araddr_r      <= s_axi_araddr;
                if (s_axi_araddr >= 12'h100 && s_axi_araddr < 12'hD00)
                    mmio_bank_addr <= addr_to_coeff(s_axi_araddr);
            end else if (ar_state == 2'd1) begin
                // poly_bank samples mmio_bank_addr on this posedge
                ar_state <= 2'd2;
            end else if (ar_state == 2'd2) begin
                ar_state     <= 2'd0;
                s_axi_rvalid <= 1'b1;
                s_axi_rresp  <= 2'b00;

                if (araddr_r >= 12'h100 && araddr_r < 12'hD00) begin
                    if (araddr_r < 12'h500)      s_axi_rdata <= {20'd0, bank_a_r0};
                    else if (araddr_r < 12'h900) s_axi_rdata <= {20'd0, bank_b_r0};
                    else                         s_axi_rdata <= {20'd0, bank_c_r0};
                end else begin
                    case (araddr_r)
                        12'h000: s_axi_rdata <= {21'd0, active_acc_en, active_param4, active_bank, active_op, 1'b0};
                        12'h004: s_axi_rdata <= {15'd0, smp_cnt, 6'd0, op_done_sticky, op_busy};
                        12'h008: s_axi_rdata <= {16'd0, param_sq_words, param_in_bytes};
                        12'h00C: s_axi_rdata <= cycle_cnt;
                        12'h014: begin
                            if (out_fifo_cnt > 9'd0) begin
                                s_axi_rdata  <= out_fifo_mem[out_rd_ptr];
                                out_rd_ptr   <= (out_rd_ptr == 9'd383) ? 9'd0 : (out_rd_ptr + 9'd1);
                                out_fifo_cnt <= out_fifo_cnt - 9'd1;
                            end else begin
                                s_axi_rdata <= 32'd0;
                            end
                        end
                        12'h018: s_axi_rdata <= {7'd0, out_fifo_cnt, 7'd0, in_fifo_cnt};
                        default: s_axi_rdata <= 32'hDEADBEEF;
                    endcase
                end
            end

            if (s_axi_rvalid && s_axi_rready)
                s_axi_rvalid <= 1'b0;
        end
    end
endmodule
