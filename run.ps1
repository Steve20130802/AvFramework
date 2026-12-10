<#
.SYNOPSIS
    AV Framework 一键启动脚本。

.DESCRIPTION
    双击 run.bat 或直接运行本脚本即可：
      1. 检查 .NET SDK；
      2. 若尚未构建、或源码比上次构建更新，则自动编译；
      3. 无参数时以独立进程启动图形界面；带参数时（如 --selftest）等待完成并回显退出码。

.PARAMETER NoBuild
    跳过自动构建，直接用现有产物启动（适合频繁启动）。

.PARAMETER ExeOnly
    返回可执行文件路径而不启动（供 bat / 快捷方式调用）。

.EXAMPLE
    .\run.ps1
    .\run.ps1 --selftest
    .\run.ps1 --benchmark --size-mb 200
#>
[CmdletBinding()]
param(
    [switch]$NoBuild,
    [switch]$ExeOnly,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AppArgs = @()
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$project   = Join-Path $scriptDir 'src\AvFramework.App\AvFramework.App.csproj'
$outDir    = Join-Path $scriptDir 'src\AvFramework.App\bin\Release\net9.0-windows'
$exe       = Join-Path $outDir 'AvFramework.App.exe'
$stamp     = Join-Path $outDir '.build-stamp'

function Write-Step($msg) { Write-Host $msg -ForegroundColor Cyan }
function Write-Err($msg)  { Write-Host $msg -ForegroundColor Red }
function Write-Ok($msg)   { Write-Host $msg -ForegroundColor Green }

# ---------- 1. 检查 SDK ----------
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Err '[错误] 未找到 .NET SDK。请先安装 .NET 9 SDK：https://dotnet.microsoft.com/download/dotnet/9.0'
    exit 1
}

# ---------- 2. 判断是否需要构建 ----------
function Test-NeedBuild {
    if (-not (Test-Path $exe)) { return $true }
    if (-not (Test-Path $stamp)) { return $true }

    $stampTime = (Get-Item $stamp).LastWriteTimeUtc
    $stale = Get-ChildItem $scriptDir -Recurse -File -Include *.cs, *.xaml, *.csproj -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '\\bin\\|\\obj\\' } |
        Where-Object { $_.LastWriteTimeUtc -gt $stampTime } |
        Select-Object -First 1

    return [bool]$stale
}

if (-not $NoBuild -and (Test-NeedBuild)) {
    Write-Step '正在编译（首次运行或源码有改动）…'
    & dotnet build $project -c Release --nologo
    if ($LASTEXITCODE -ne 0) {
        Write-Err '[错误] 构建失败，请查看上面的编译错误。'
        exit $LASTEXITCODE
    }
    if (-not (Test-Path $exe)) {
        Write-Err "[错误] 构建完成但未找到可执行文件：$exe"
        exit 1
    }
    if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
    Set-Content -Path $stamp -Value (Get-Date -Format o) -Encoding utf8
}

if (-not (Test-Path $exe)) {
    Write-Err "[错误] 未找到可执行文件：$exe（请去掉 -NoBuild 重新运行以构建）"
    exit 1
}

if ($ExeOnly) {
    Write-Output $exe
    exit 0
}

# ---------- 3. 启动 ----------
if ($AppArgs.Count -eq 0) {
    # 图形界面：独立进程启动，关闭本窗口不影响程序
    Write-Step '正在启动 AV Framework…'
    Start-Process -FilePath $exe | Out-Null
    exit 0
}

# 控制台模式（--selftest / --benchmark 等）：等待完成并透传退出码。
# 用 Start-Process -Wait -PassThru 拿退出码，避免原生 stderr 输出触发 Stop 策略。
$proc = Start-Process -FilePath $exe -ArgumentList $AppArgs -Wait -PassThru -NoNewWindow
$rc = $proc.ExitCode
Write-Host ''
if ($rc -eq 0) { Write-Ok '[完成] 退出码 0' } else { Write-Err "[失败] 退出码 $rc" }
exit $rc
