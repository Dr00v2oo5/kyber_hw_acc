// ============================================================================
// tb_mod_arith.v - Self-checking testbench for mod_add, mod_sub, barrett_mul
// ============================================================================
`timescale 1ns/1ps
`include "kyber_pkg.vh"

module tb_mod_arith;
    reg         clk = 0;
    reg         rst_n = 0;
    reg  [11:0] a, b;
    wire [11:0] sum_y, sub_y;

    reg         mul_vi;
    wire        mul_vo;
    wire [11:0] mul_y;

    always #5 clk = ~clk;

    mod_add u_add (.a(a), .b(b), .y(sum_y));
    mod_sub u_sub (.a(a), .b(b), .y(sub_y));
    barrett_mul u_mul (.clk(clk), .rst_n(rst_n), .valid_i(mul_vi), .a(a), .b(b), .valid_o(mul_vo), .y(mul_y));

    integer errors = 0;
    integer i;
    reg [31:0] seed = 32'hCAFEBABE;
    reg [11:0] exp_add, exp_sub, exp_mul;

    task check_pair;
        input [11:0] in_a;
        input [11:0] in_b;
        integer tmp;
        begin
            @(negedge clk);
            a = in_a;
            b = in_b;
            mul_vi = 1'b1;
            #1;
            exp_add = (in_a + in_b) % 3329;
            exp_sub = (in_a + 3329 - in_b) % 3329;
            if (sum_y !== exp_add) begin
                $display("FAIL mod_add: a=%0d b=%0d got=%0d exp=%0d", in_a, in_b, sum_y, exp_add);
                errors = errors + 1;
            end
            if (sub_y !== exp_sub) begin
                $display("FAIL mod_sub: a=%0d b=%0d got=%0d exp=%0d", in_a, in_b, sub_y, exp_sub);
                errors = errors + 1;
            end
            tmp = (in_a * in_b) % 3329;
            exp_mul = tmp[11:0];
            @(posedge clk); // stage 1
            @(negedge clk);
            mul_vi = 1'b0;
            @(posedge clk); // stage 2
            #1;
            if (!mul_vo || mul_y !== exp_mul) begin
                $display("FAIL barrett_mul: a=%0d b=%0d vo=%b got=%0d exp=%0d", in_a, in_b, mul_vo, mul_y, exp_mul);
                errors = errors + 1;
            end
        end
    endtask

    initial begin
        a = 0; b = 0; mul_vi = 0;
        rst_n = 0;
        repeat (3) @(posedge clk);
        rst_n = 1;

        // Corner cases
        check_pair(12'd0,    12'd0);
        check_pair(12'd0,    12'd1);
        check_pair(12'd1,    12'd3328);
        check_pair(12'd3328, 12'd3328);
        check_pair(12'd1664, 12'd1665);
        check_pair(12'd17,   12'd3303);

        // 2000 random vectors
        for (i = 0; i < 2000; i = i + 1) begin
            seed = $random(seed);
            check_pair((seed[15:0]) % 3329, (seed[31:16]) % 3329);
        end

        if (errors == 0)
            $display("PASS: tb_mod_arith (2006 directed + random tests passed)");
        else
            $display("FAIL: tb_mod_arith (%0d errors)", errors);
        $finish;
    end
endmodule
