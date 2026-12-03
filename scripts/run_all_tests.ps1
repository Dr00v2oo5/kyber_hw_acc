# run_all_tests.ps1 - Compile and simulate all Kyber RTL testbenches with Icarus Verilog
$ErrorActionPreference = "Stop"

$ossBin = "$env:LOCALAPPDATA\Programs\oss-cad-suite\bin"
if (Test-Path $ossBin) {
    $env:PATH = "$ossBin;$env:LOCALAPPDATA\Programs\oss-cad-suite\lib;$env:PATH"
}

$iverilog = (Get-Command iverilog -ErrorAction Stop).Source
$vvp      = (Get-Command vvp      -ErrorAction Stop).Source

New-Item -ItemType Directory -Force -Path "sim" | Out-Null

$tests = @(
    @{ Name = "tb_mod_arith";     Files = @("rtl/mod_arith.v", "tb/tb_mod_arith.v") },
    @{ Name = "tb_ntt_core";      Files = @("rtl/mod_arith.v", "rtl/twiddle_rom.v", "rtl/poly_bank.v", "rtl/ntt_core.v", "tb/tb_ntt_core.v") },
    @{ Name = "tb_poly_mac";      Files = @("rtl/mod_arith.v", "rtl/twiddle_rom.v", "rtl/poly_bank.v", "rtl/poly_mac.v", "tb/tb_poly_mac.v") },
    @{ Name = "tb_keccak_f1600";  Files = @("rtl/keccak_f1600.v", "tb/tb_keccak_f1600.v") },
    @{ Name = "tb_sampler_unit";  Files = @("rtl/keccak_f1600.v", "rtl/sampler_unit.v", "rtl/poly_bank.v", "tb/tb_sampler_unit.v") },
    @{ Name = "tb_codec_unit";    Files = @("rtl/poly_bank.v", "rtl/codec_unit.v", "tb/tb_codec_unit.v") },
    @{ Name = "tb_kyber_soc_top"; Files = @(
        "rtl/mod_arith.v", "rtl/twiddle_rom.v", "rtl/poly_bank.v",
        "rtl/ntt_core.v", "rtl/poly_mac.v", "rtl/keccak_f1600.v",
        "rtl/sampler_unit.v", "rtl/codec_unit.v", "rtl/kyber_soc_top.v",
        "tb/tb_kyber_soc_top.v"
    )}
)

$allPass = $true
foreach ($t in $tests) {
    Write-Host "=== Running $($t.Name) ==="
    $vvpOut = "sim/$($t.Name).vvp"
    & $iverilog -g2005 -I rtl -o $vvpOut @($t.Files)
    if ($LASTEXITCODE -ne 0) {
        Write-Host "COMPILE FAILED: $($t.Name)" -ForegroundColor Red
        $allPass = $false
        continue
    }
    $simOut = & $vvp $vvpOut
    $simOut | ForEach-Object { Write-Host $_ }
    if (($simOut -join "`n") -notmatch "PASS:") {
        $allPass = $false
    }
}

if (-not $allPass) {
    Write-Host "`nSOME TESTS FAILED!" -ForegroundColor Red
    exit 1
}
Write-Host "`nALL 7 TESTBENCHES PASSED!" -ForegroundColor Green
