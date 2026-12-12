# 生成免安装单文件发布包（win-x64 self-contained）
#
# 用法：
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\publish-release.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\publish-release.ps1 -Version 0.0.7
#
# 产物：
#   dist\AvFramework-v<版本>-win-x64\AvFramework.App.exe   （单文件，自带 .NET 运行时）
#   dist\AvFramework-v<版本>-win-x64\SHA256.txt
#   dist\AvFramework-v<版本>-win-x64.zip
#
# 说明：
#   - 需要 .NET 9 SDK；首次发布会下载 win-x64 运行时包（需要联网）
#   - 输出为压缩后的单文件，体积约 66-72 MB，启动时会自我解压到临时目录
#   - 本脚本只做打包与校验，不修改源码

[CmdletBinding()]
param(
    [string]$Version = '0.0.6',
    [string]$Configuration = 'Release',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'src\AvFramework.App\AvFramework.App.csproj'
$distRoot = Join-Path $root 'dist'
$packageName = "AvFramework-v$Version-win-x64"
$packageDir = Join-Path $distRoot $packageName
$zipPath = Join-Path $distRoot "$packageName.zip"

if (-not (Test-Path $project)) {
    throw "找不到项目文件：$project"
}

Write-Host '==> 1/6 构建前检查' -ForegroundColor Cyan
if (-not $SkipTests) {
    & dotnet test (Join-Path $root 'tests\AvFramework.Core.Tests\AvFramework.Core.Tests.csproj') `
        -c $Configuration -v q --nologo
    if ($LASTEXITCODE -ne 0) {
        throw '单元测试未通过，已中止打包。'
    }
}
else {
    Write-Host '    已跳过测试（-SkipTests）' -ForegroundColor Yellow
}

Write-Host '==> 2/6 发布单文件包' -ForegroundColor Cyan
if (Test-Path $packageDir) {
    Remove-Item -Recurse -Force $packageDir
}
New-Item -ItemType Directory -Force -Path $packageDir | Out-Null

& dotnet publish $project `
    -c $Configuration `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none `
    -o $packageDir `
    -v q --nologo

if ($LASTEXITCODE -ne 0) {
    throw 'dotnet publish 失败。'
}

Write-Host '==> 3/6 校验产物' -ForegroundColor Cyan
$exe = Join-Path $packageDir 'AvFramework.App.exe'
if (-not (Test-Path $exe)) {
    throw "发布目录中找不到 AvFramework.App.exe"
}
$exeInfo = (Get-Item $exe)
Write-Host ("    文件大小：{0:N1} MB" -f ($exeInfo.Length / 1MB))
Write-Host ("    文件版本：{0}" -f $exeInfo.VersionInfo.FileVersion)

Write-Host '==> 4/6 冒烟测试（selftest，使用临时数据目录）' -ForegroundColor Cyan
$smokeRoot = Join-Path $env:TEMP ('avfw-publish-smoke-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $smokeRoot | Out-Null
$previousLocation = Get-Location
try {
    Push-Location $smokeRoot
    $output = & $exe --selftest --report (Join-Path $smokeRoot 'report.txt') --data-dir (Join-Path $smokeRoot 'data')
    if ($output -notmatch 'SELFTEST RESULT: OK') {
        throw "冒烟测试未通过：$($output | Select-Object -Last 3)"
    }
    Write-Host '    自检通过（SELFTEST RESULT: OK）' -ForegroundColor Green
}
finally {
    Pop-Location
    Remove-Item -Recurse -Force $smokeRoot -ErrorAction SilentlyContinue
}

Write-Host '==> 5/6 生成校验文件' -ForegroundColor Cyan
$exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$shaLines = @(
    "$exeHash  AvFramework.App.exe",
    '',
    "版本: $Version",
    '构建: self-contained single-file (win-x64)',
    '校验: certutil -hashfile AvFramework.App.exe SHA256',
    '源码: https://github.com/Steve20130802/AvFramework'
)
Set-Content -Path (Join-Path $packageDir 'SHA256.txt') -Value $shaLines -Encoding UTF8
Write-Host "    exe SHA-256: $exeHash"

Write-Host '==> 6/6 压缩为 zip' -ForegroundColor Cyan
if (Test-Path $zipPath) {
    Remove-Item -Force $zipPath
}

# 冒烟测试刚退出时，单文件 exe 可能仍被 Defender/延迟释放句柄短暂占用，重试几次。
$zipped = $false
for ($attempt = 1; $attempt -le 5; $attempt++) {
    try {
        Compress-Archive -Path (Join-Path $packageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
        $zipped = $true
        break
    }
    catch {
        if ($attempt -eq 5) { throw }
        Write-Host "    zip 被占用，第 $attempt 次重试…" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }
}

if (-not $zipped) {
    throw '压缩失败。'
}
$zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
Write-Host ("    zip 大小：{0:N1} MB" -f ((Get-Item $zipPath).Length / 1MB)) -ForegroundColor Green
Write-Host "    zip SHA-256: $zipHash" -ForegroundColor Green

Write-Host ''
Write-Host '完成。发布时请把 zip 与 SHA-256 一起贴到 Release 说明里：' -ForegroundColor Cyan
Write-Host "  $zipPath"
Write-Host "  gh release upload v$Version `"$zipPath`" --clobber"
