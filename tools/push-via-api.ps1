# 通过 GitHub REST API 提交并打标签（绕开被阻断的 github.com:443）
# 用法: powershell -File tools\push-via-api.ps1
$ErrorActionPreference = 'Stop'
$env:GH_PAGER = ''; $env:NO_COLOR = '1'
$gh = 'C:\Program Files\GitHub CLI\gh.exe'
$owner = 'Steve20130802'
$repo = 'AvFramework'
$repoPath = 'repos/' + $owner + '/' + $repo

function GhApi([string[]]$args, [string]$inputFile) {
    if ($inputFile) {
        return (& $gh api @args --input $inputFile 2>&1 | Out-String)
    }
    return (& $gh api @args 2>&1 | Out-String)
}

# 1) 当前 main 的提交与 tree
$refJson = & $gh api "$repoPath/git/ref/heads/main" 2>&1 | Out-String
$refSha = ($refJson | ConvertFrom-Json).object.sha
Write-Host "远程 main = $refSha"

$commitJson = & $gh api "$repoPath/git/commits/$refSha" 2>&1 | Out-String
$baseTree = ($commitJson | ConvertFrom-Json).tree.sha
Write-Host "base tree = $baseTree"

# 2) 上传改动文件为 blob
$files = @('README.md', 'src/AvFramework.App/AvFramework.App.csproj')
$treeEntries = @()
foreach ($f in $files) {
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) $f))
    $b64 = [Convert]::ToBase64String($bytes)
    $payload = @{ content = $b64; encoding = 'base64' } | ConvertTo-Json -Compress
    $tmp = Join-Path $env:TEMP ("blob-" + [Guid]::NewGuid().ToString('N') + '.json')
    [System.IO.File]::WriteAllText($tmp, $payload, [System.Text.UTF8Encoding]::new($false))
    $blobJson = & $gh api "$repoPath/git/blobs" -X POST --input $tmp 2>&1 | Out-String
    Remove-Item $tmp -Force
    $blobSha = ($blobJson | ConvertFrom-Json).sha
    if (-not $blobSha) { throw "创建 blob 失败 ($f): $blobJson" }
    Write-Host "blob $f = $blobSha"
    $treeEntries += @{ path = $f; mode = '100644'; type = 'blob'; sha = $blobSha }
}

# 3) 创建新 tree（基于原 tree，只替换这两个文件）
$treePayload = @{ base_tree = $baseTree; tree = $treeEntries } | ConvertTo-Json -Depth 6 -Compress
$treeTmp = Join-Path $env:TEMP ("tree-" + [Guid]::NewGuid().ToString('N') + '.json')
[System.IO.File]::WriteAllText($treeTmp, $treePayload, [System.Text.UTF8Encoding]::new($false))
$newTreeJson = & $gh api "$repoPath/git/trees" -X POST --input $treeTmp 2>&1 | Out-String
Remove-Item $treeTmp -Force
$newTree = ($newTreeJson | ConvertFrom-Json).sha
if (-not $newTree) { throw "创建 tree 失败: $newTreeJson" }
Write-Host "new tree = $newTree"

# 4) 创建提交
$msg = "release: v0.0.5`n`n- 版本号统一为 0.0.5（csproj Version/FileVersion）`n- README 更新定位声明：特征库已含 631 条规则（社区 YARA + EICAR + 演示）`n- 新增版本历史章节，汇总 v0.0.5 能力与关键修复"
$commitPayload = @{ message = $msg; tree = $newTree; parents = @($refSha) } | ConvertTo-Json -Depth 6 -Compress
$cTmp = Join-Path $env:TEMP ("commit-" + [Guid]::NewGuid().ToString('N') + '.json')
[System.IO.File]::WriteAllText($cTmp, $commitPayload, [System.Text.UTF8Encoding]::new($false))
$newCommitJson = & $gh api "$repoPath/git/commits" -X POST --input $cTmp 2>&1 | Out-String
Remove-Item $cTmp -Force
$newCommit = ($newCommitJson | ConvertFrom-Json).sha
if (-not $newCommit) { throw "创建提交失败: $newCommitJson" }
Write-Host "new commit = $newCommit"

# 5) 更新 main 引用
$refPayload = @{ sha = $newCommit; force = $false } | ConvertTo-Json -Compress
$rTmp = Join-Path $env:TEMP ("ref-" + [Guid]::NewGuid().ToString('N') + '.json')
[System.IO.File]::WriteAllText($rTmp, $refPayload, [System.Text.UTF8Encoding]::new($false))
$updJson = & $gh api "$repoPath/git/refs/heads/main" -X PATCH --input $rTmp 2>&1 | Out-String
Remove-Item $rTmp -Force
$updSha = ($updJson | ConvertFrom-Json).object.sha
if ($updSha -ne $newCommit) { throw "更新 main 失败: $updJson" }
Write-Host "main 已更新 -> $newCommit"

# 6) 创建附注标签 v0.0.5
$tagMsg = "AV Framework v0.0.5`n`n首个公开版本。`n`n能力：`n- 多线程流式扫描引擎（内存与文件大小无关）`n- 特征库 631 条：社区 YARA（webshell/CVE）+ EICAR + 演示规则`n- YARA 子集引擎：文本/十六进制/正则、and/or/not、all|any|N of them、filesize、nocase/wide/fullword`n- 特征库工具链：导入导出/校验/去重/白名单/统计/版本/热重载/删除`n- 特征提取器（SHA-256/字符串/PE）`n- 隔离区（混淆存储、还原、删除）`n- 自动防护（默认自动隔离，仅限受控目录）`n- 开机自启（当前用户 Run 键 / 计划任务）`n- 快捷启动（run.bat / 桌面快捷方式）`n`n质量：189 项单元测试、无界面自检、内存基准、独立误报复核（12 个系统 DLL 零误报）"
$tagPayload = @{ tag = 'v0.0.5'; message = $tagMsg; object = $newCommit; type = 'commit' } | ConvertTo-Json -Depth 6 -Compress
$tTmp = Join-Path $env:TEMP ("tag-" + [Guid]::NewGuid().ToString('N') + '.json')
[System.IO.File]::WriteAllText($tTmp, $tagPayload, [System.Text.UTF8Encoding]::new($false))
$tagJson = & $gh api "$repoPath/git/tags" -X POST --input $tTmp 2>&1 | Out-String
Remove-Item $tTmp -Force
$tagSha = ($tagJson | ConvertFrom-Json).sha
if (-not $tagSha) { throw "创建标签对象失败: $tagJson" }
Write-Host "tag object = $tagSha"

$tagRefPayload = @{ ref = 'refs/tags/v0.0.5'; sha = $tagSha } | ConvertTo-Json -Compress
$trTmp = Join-Path $env:TEMP ("tagref-" + [Guid]::NewGuid().ToString('N') + '.json')
[System.IO.File]::WriteAllText($trTmp, $tagRefPayload, [System.Text.UTF8Encoding]::new($false))
$tagRefJson = & $gh api "$repoPath/git/refs" -X POST --input $trTmp 2>&1 | Out-String
Remove-Item $trTmp -Force
$tagRefSha = ($tagRefJson | ConvertFrom-Json).object.sha
if ($tagRefSha -ne $tagSha) { throw "创建标签引用失败: $tagRefJson" }
Write-Host "标签 v0.0.5 已创建 -> $tagSha"

Write-Host ""
Write-Host "RESULT_COMMIT=$newCommit"
Write-Host "RESULT_TAG=$tagSha"
