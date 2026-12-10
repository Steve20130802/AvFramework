using System.Collections.Concurrent;
using System.Diagnostics;
using AvFramework.Core.Logging;
using AvFramework.Core.Models;

namespace AvFramework.Core.Scanning;

/// <summary>
/// 多线程扫描引擎。先枚举目标文件，再用 Parallel.ForEachAsync 并发分析，
/// 支持进度事件与 CancellationToken 中断。单个文件异常不会中断整体扫描。
/// </summary>
public sealed class ScanEngine : IScanEngine
{
    private readonly IReadOnlyList<IFileAnalyzer> _analyzers;
    private readonly IAppLogger? _logger;
    private readonly Signatures.SignatureDatabase? _database;

    public ScanEngine(
        IEnumerable<IFileAnalyzer> analyzers,
        IAppLogger? logger = null,
        Signatures.SignatureDatabase? database = null)
    {
        _analyzers = analyzers.ToList();
        if (_analyzers.Count == 0)
        {
            throw new ArgumentException("至少需要一个文件分析器", nameof(analyzers));
        }

        _logger = logger;
        _database = database;
    }

    public event EventHandler<ScanProgress>? ProgressChanged;

    public async Task<ScanResult> ScanAsync(ScanRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var result = new ScanResult { Request = request, StartedAt = DateTimeOffset.Now };
        var detections = new ConcurrentBag<Detection>();
        var files = new List<string>();
        var enumerationErrors = 0;
        var errorDetails = new List<ScanError>();

        void RecordEnumerationError(string path, string kind, Exception ex)
        {
            Interlocked.Increment(ref enumerationErrors);
            var message = $"{ex.GetType().Name}: {ex.Message}";
            lock (errorDetails)
            {
                errorDetails.Add(new ScanError { Path = path, Kind = kind, Message = message });
            }

            // 关键：枚举失败必须留痕，否则无权限目录里的威胁会被静默漏过。
            _logger?.Log(LogCategory.Scan, "ERROR", $"枚举失败[{kind}]：{path} -> {message}", path);
        }

        if (request.ThreadCount <= 0)
        {
            request.ThreadCount = 1;
        }

        try
        {
            foreach (var root in ResolveRoots(request))
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (request.Kind == ScanTargetKind.File)
                {
                    if (File.Exists(root))
                    {
                        files.Add(root);
                    }
                    else
                    {
                        RecordEnumerationError(root, "目标文件不存在", new FileNotFoundException("目标文件不存在"));
                    }
                    continue;
                }

                foreach (var file in Walk(root, request, cancellationToken,
                             (path, kind, ex) => RecordEnumerationError(path, kind, ex)))
                {
                    files.Add(file);
                }
            }
        }
        catch (OperationCanceledException)
        {
            result.Canceled = true;
            result.FinishedAt = DateTimeOffset.Now;
            result.Errors = enumerationErrors;
            result.ErrorDetails = errorDetails;
            _logger?.Log(LogCategory.Scan, "WARN", "扫描在文件枚举阶段被中断");
            return result;
        }

        var total = files.Count;
        var scanned = 0;
        var skipped = 0;
        var errors = 0;
        var threats = 0;
        var whitelisted = 0;
        var progressGate = new object();
        var lastReport = DateTime.MinValue;
        var scanTimer = Stopwatch.StartNew();

        void Report(string currentFile, bool force)
        {
            ScanProgress payload;
            lock (progressGate)
            {
                var now = DateTime.UtcNow;
                if (!force && (now - lastReport).TotalMilliseconds < 150)
                {
                    return;
                }

                lastReport = now;
                payload = new ScanProgress
                {
                    FilesScanned = Volatile.Read(ref scanned),
                    FilesTotal = total,
                    ThreatsFound = Volatile.Read(ref threats),
                    CurrentFile = currentFile,
                    Elapsed = scanTimer.Elapsed
                };
            }

            ProgressChanged?.Invoke(this, payload);
        }

        _logger?.Log(LogCategory.Scan, "INFO",
            $"扫描开始：{DescribeRequest(request)}，文件数 {total}，线程 {request.ThreadCount}");
        Report("", true);

        try
        {
            await Parallel.ForEachAsync(
                files,
                new ParallelOptions
                {
                    MaxDegreeOfParallelism = Math.Max(1, request.ThreadCount),
                    CancellationToken = cancellationToken
                },
                async (file, token) =>
                {
                    try
                    {
                        var info = new FileInfo(file);
                        if (!info.Exists || info.Length > request.MaxFileSizeBytes)
                        {
                            Interlocked.Increment(ref skipped);
                            return;
                        }

                        foreach (var analyzer in _analyzers)
                        {
                            var detection = await analyzer.AnalyzeAsync(file, token).ConfigureAwait(false);
                            if (detection is not null)
                            {
                                // 白名单（排除项）：命中但被用户明确放行的文件不计为威胁。
                                if (_database is not null && _database.IsWhitelisted(file))
                                {
                                    Interlocked.Increment(ref whitelisted);
                                    _logger?.Log(LogCategory.Scan, "INFO",
                                        $"命中 {detection.RuleName} 但在白名单中，已跳过", file);
                                    break;
                                }

                                detections.Add(detection);
                                Interlocked.Increment(ref threats);
                                _logger?.Log(LogCategory.Scan, "WARN",
                                    $"发现威胁：{detection.RuleName} @ {file}", file);
                                break;
                            }
                        }

                        Interlocked.Increment(ref scanned);
                        Report(file, false);
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref errors);
                        _logger?.Log(LogCategory.Scan, "ERROR",
                            $"扫描失败：{file} -> {ex.GetType().Name}: {ex.Message}", file);
                    }
                }).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            result.Canceled = true;
        }
        catch (Exception ex)
        {
            _logger?.Log(LogCategory.Scan, "ERROR", "扫描异常终止：" + ex.Message);
            throw;
        }

        result.FilesScanned = Volatile.Read(ref scanned);
        result.FilesSkipped = Volatile.Read(ref skipped);
        result.FilesWhitelisted = Volatile.Read(ref whitelisted);
        result.Errors = Volatile.Read(ref errors) + enumerationErrors;
        result.ErrorDetails = errorDetails;
        result.FinishedAt = DateTimeOffset.Now;
        result.Detections = detections
            .OrderBy(d => d.FilePath, StringComparer.OrdinalIgnoreCase)
            .ToList();

        Report("", true);
        _logger?.Log(LogCategory.Scan, result.Canceled ? "WARN" : "INFO",
            $"扫描{(result.Canceled ? "已中断" : "完成")}：扫描 {result.FilesScanned}，跳过 {result.FilesSkipped}，" +
            $"威胁 {result.Detections.Count}，白名单放行 {result.FilesWhitelisted}，错误 {result.Errors}，耗时 {result.Duration.TotalSeconds:F2}s");

        if (!result.IsComplete && result.ErrorDetails.Count > 0)
        {
            _logger?.Log(LogCategory.Scan, "WARN",
                $"扫描范围不完整：{result.ErrorDetails.Count} 处路径无法枚举（详见上方枚举失败记录）");
        }

        return result;
    }

    private static IEnumerable<string> ResolveRoots(ScanRequest request)
    {
        if (request.Kind == ScanTargetKind.FullScan)
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType == DriveType.Fixed && drive.IsReady)
                {
                    yield return drive.RootDirectory.FullName;
                }
            }
            yield break;
        }

        foreach (var path in request.Paths.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            yield return Path.GetFullPath(path);
        }
    }

    /// <summary>手动递归枚举目录，逐个目录捕获异常并上报明细，跳过符号链接避免循环。</summary>
    private static IEnumerable<string> Walk(
        string root,
        ScanRequest request,
        CancellationToken cancellationToken,
        Action<string, string, Exception> onError)
    {
        var extensions = request.IncludeExtensions?
            .Where(e => !string.IsNullOrWhiteSpace(e))
            .Select(e => e.StartsWith('.') ? e : "." + e)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (!Directory.Exists(root))
        {
            onError(root, "目标目录不存在", new DirectoryNotFoundException("目标目录不存在"));
            yield break;
        }

        var stack = new Stack<string>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var dir = stack.Pop();

            string[] files;
            try
            {
                files = Directory.GetFiles(dir);
            }
            catch (Exception ex)
            {
                onError(dir, "无法列出文件", ex);
                continue;
            }

            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (extensions is not null && !extensions.Contains(Path.GetExtension(file)))
                {
                    continue;
                }
                yield return file;
            }

            string[] subDirectories;
            try
            {
                subDirectories = Directory.GetDirectories(dir);
            }
            catch (Exception ex)
            {
                onError(dir, "无法列出子目录", ex);
                continue;
            }

            foreach (var subDirectory in subDirectories)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    if ((File.GetAttributes(subDirectory) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch (Exception ex)
                {
                    onError(subDirectory, "无法读取目录属性", ex);
                    continue;
                }

                stack.Push(subDirectory);
            }
        }
    }

    private static string DescribeRequest(ScanRequest request) => request.Kind switch
    {
        ScanTargetKind.FullScan => "全盘扫描",
        ScanTargetKind.File => "单文件 " + string.Join("; ", request.Paths),
        _ => "目录 " + string.Join("; ", request.Paths)
    };
}
