<#
.SYNOPSIS
    检查脚本文件的编码/BOM，防止 Windows PowerShell 5.1 下中文乱码。

.DESCRIPTION
    Windows PowerShell 5.1 在**没有 BOM** 时按系统 ANSI（中文环境为 GBK）读取 .ps1，
    含中文的脚本会解析失败。同理，.bat 里的非 ASCII 文本会因 OEM 代码页而被拆行。
    本脚本用于在提交/构建前自动把问题挡下来。

    规则：
      - *.ps1 必须带 UTF-8 BOM；
      - *.bat 必须只含 ASCII 字符。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File tools\check-encoding.ps1
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$failures = @()

# ---- .ps1 需要 UTF-8 BOM ----
$ps1Files = Get-ChildItem $root -Recurse -File -Filter *.ps1 -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '\\bin\\|\\obj\\|\\\.trae\\' }

foreach ($f in $ps1Files) {
    $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if (-not $hasBom) {
        $failures += "缺少 UTF-8 BOM（PS 5.1 会把中文读成乱码）：$($f.FullName)"
    }
}

# ---- .bat 必须是纯 ASCII ----
$batFiles = Get-ChildItem $root -Recurse -File -Filter *.bat -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '\\bin\\|\\obj\\|\\\.trae\\' }

foreach ($f in $batFiles) {
    $text = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::UTF8)
    $bad = $text.ToCharArray() | Where-Object { [int]$_ -gt 127 } | Select-Object -First 1
    if ($bad) {
        $failures += "含非 ASCII 字符（cmd.exe 按 OEM 代码页解析会出错）：$($f.FullName)"
    }
}

if ($failures.Count -gt 0) {
    foreach ($msg in $failures) { Write-Host "[FAIL] $msg" -ForegroundColor Red }
    exit 1
}

Write-Host ("[PASS] 编码检查通过：.ps1 {0} 个（UTF-8 BOM），.bat {1} 个（纯 ASCII）" -f $ps1Files.Count, $batFiles.Count) -ForegroundColor Green
exit 0
