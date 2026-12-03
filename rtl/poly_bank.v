// ============================================================================
// poly_bank.v - Conflict-Free XOR-Parity Dual-Bank 256x12-bit Polynomial RAM
//   Internally partitioned into two 128x12-bit sub-banks selected by ^addr[7:0].
//   Because NTT/INTT butterfly pairs (j, j+len) differ in exactly 1 bit and
//   PolyMAC pairs (2i, 2i+1) differ in bit 0, ^addr0 != ^addr1 ALWAYS holds,
//   allowing 2 simultaneous reads + 2 simultaneous writes every clock cycle.
// ============================================================================
module poly_bank (
    input  wire        clk,
    // Dual read ports (1-cycle synchronous read latency)
    input  wire [7:0]  raddr0,
    input  wire [7:0]  raddr1,
    output wire [11:0] rdata0,
    output wire [11:0] rdata1,
    // Dual write ports
    input  wire        we0,
    input  wire [7:0]  waddr0,
    input  wire [11:0] wdata0,
    input  wire        we1,
    input  wire [7:0]  waddr1,
    input  wire [11:0] wdata1
);
    reg [11:0] sb0_mem [0:127]; // ^addr == 0
    reg [11:0] sb1_mem [0:127]; // ^addr == 1

    wire rp0 = ^raddr0;
    wire rp1 = ^raddr1;

    wire [6:0] sb0_raddr = (rp0 == 1'b0) ? raddr0[7:1] : raddr1[7:1];
    wire [6:0] sb1_raddr = (rp0 == 1'b1) ? raddr0[7:1] : raddr1[7:1];

    reg        rp0_q, rp1_q;
    reg [11:0] sb0_rdata, sb1_rdata;

    always @(posedge clk) begin
        rp0_q     <= rp0;
        rp1_q     <= rp1;
        sb0_rdata <= sb0_mem[sb0_raddr];
        sb1_rdata <= sb1_mem[sb1_raddr];
    end

    assign rdata0 = rp0_q ? sb1_rdata : sb0_rdata;
    assign rdata1 = rp1_q ? sb1_rdata : sb0_rdata;

    wire wp0 = ^waddr0;
    wire wp1 = ^waddr1;

    wire        sb0_we    = (we0 && !wp0) || (we1 && !wp1);
    wire [6:0]  sb0_waddr = (we0 && !wp0) ? waddr0[7:1] : waddr1[7:1];
    wire [11:0] sb0_wdata = (we0 && !wp0) ? wdata0      : wdata1;

    wire        sb1_we    = (we0 && wp0)  || (we1 && wp1);
    wire [6:0]  sb1_waddr = (we0 && wp0)  ? waddr0[7:1] : waddr1[7:1];
    wire [11:0] sb1_wdata = (we0 && wp0)  ? wdata0      : wdata1;

    always @(posedge clk) begin
        if (sb0_we) sb0_mem[sb0_waddr] <= sb0_wdata;
        if (sb1_we) sb1_mem[sb1_waddr] <= sb1_wdata;
    end
endmodule
