using System.Diagnostics;
using System.IO;
using System.Text;
using AvFramework.Core;
using AvFramework.Core.Models;

namespace AvFramework.App;

/// <summary>
/// 内存/性能基准模式：生成指定大小的合成语料（标记放在文件**末尾**，迫使实现读完整文件），
/// 然后扫描并报告工作集峰值与耗时，用于验证“低内存占用”不是空话。
///
/// 用法：AvFramework.App.exe --benchmark [--size-mb 200] [--report bench.txt]
/// </summary>
internal static class Benchmark
{
    public static async Task<int> RunAsync(string[] args)
    {
        var sizeMb = GetIntArg(args, "--size-mb", 200);
        sizeMb = Math.Clamp(sizeMb, 1, 4096);
        var reportPath = GetArg(args, "--report");

        var workDir = Path.Combine(Path.GetTempPath(), "avfw-bench-" + Guid.NewGuid().ToString("N")[..8]);
        var report = new StringBuilder();

        void Line(string text = "") => report.AppendLine(text);

        try
        {
            Directory.CreateDirectory(workDir);
            var bigFile = Path.Combine(workDir, "synthetic.bin");

            // 合成一个大文件：随机数据 + 末尾放入威胁标记（最坏情况，必须扫描到文件末尾）。
            var chunk = new byte[1024 * 1024];
            Random.Shared.NextBytes(chunk);
            using (var fs = new FileStream(bigFile, FileMode.Create, FileAccess.Write))
            {
                for (var i = 0; i < sizeMb; i++)
                {
                    fs.Write(chunk, 0, chunk.Length);
                }

                var marker = Encoding.UTF8.GetBytes("AVFRAMEWORK-DEMO-THREAT-BETA");
                fs.Write(marker, 0, marker.Length);
            }

            // 再放 200 个小文件，模拟真实目录结构，验证多文件场景下的内存表现。
            for (var i = 0; i < 200; i++)
            {
                File.WriteAllText(Path.Combine(workDir, $"small{i:D3}.txt"), "benign small file " + i);
            }

            var dataRoot = Path.Combine(workDir, "data");
            var services = AvFrameworkServices.CreateDefault(dataRoot);

            Line("AV Framework 内存/性能基准");
            Line($"时间：{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
            Line($"处理器：{Environment.ProcessorCount} 核");
            Line($"语料：{sizeMb} MB 大文件（标记在末尾）+ 200 个小文件");
            Line("内存策略：流式分块匹配（64KB/块），单个文件的内存占用与文件大小无关");
            Line();

            var process = Process.GetCurrentProcess();
            GC.Collect();
            GC.WaitForPendingFinalizers();
            process.Refresh();
            var baselineWorkingSet = process.WorkingSet64;

            var timer = Stopwatch.StartNew();
            var result = await services.Scanner.ScanAsync(new ScanRequest
            {
                Kind = ScanTargetKind.Directory,
                Paths = new List<string> { workDir },
                ThreadCount = Math.Min(4, Environment.ProcessorCount),
                MaxFileSizeBytes = (sizeMb + 16L) * 1024L * 1024L
            });
            timer.Stop();
            process.Refresh();

            var peakMb = process.PeakWorkingSet64 / 1024.0 / 1024.0;
            var baselineMb = baselineWorkingSet / 1024.0 / 1024.0;
            var fileMb = new FileInfo(bigFile).Length / 1024.0 / 1024.0;

            Line($"[数据] 扫描文件数：{result.FilesScanned}（威胁 {result.Detections.Count}，错误 {result.Errors}）");
            Line($"[数据] 扫描耗时：{timer.Elapsed.TotalSeconds:F2}s" +
                 $"（{(timer.Elapsed.TotalSeconds > 0 ? fileMb / timer.Elapsed.TotalSeconds : 0):F1} MB/s）");
            Line($"[数据] 扫描前工作集：{baselineMb:F1} MB");
            Line($"[数据] 工作集峰值：{peakMb:F1} MB");
            Line($"[数据] 峰值 / 文件大小：{(fileMb > 0 ? peakMb / fileMb : 0):F2} 倍");
            Line();

            var detected = result.Detections.Any(d => d.FileName == "synthetic.bin");
            var incremental = peakMb - baselineMb;

            Line($"[{(detected ? "PASS" : "FAIL")}] 命中 {fileMb:F0} MB 文件末尾的威胁标记");
            Line($"[{(incremental < Math.Max(64, fileMb * 0.5) ? "PASS" : "FAIL")}] " +
                 $"内存增量与文件大小无关（增量 {incremental:F1} MB，文件 {fileMb:F0} MB）");
            Line();
            Line("对比：旧实现整份 File.ReadAllBytes 时，峰值约等于 文件大小 + 运行时基线。");
            Line($"结论：{(detected && incremental < Math.Max(64, fileMb * 0.5) ? "BENCHMARK OK" : "BENCHMARK FAILED")}");

            services.Dispose();

            var text = report.ToString();
            Console.WriteLine(text);

            if (!string.IsNullOrWhiteSpace(reportPath))
            {
                var dir = Path.GetDirectoryName(Path.GetFullPath(reportPath));
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                File.WriteAllText(reportPath, text, new UTF8Encoding(true));
                Console.WriteLine("报告已写入：" + Path.GetFullPath(reportPath));
            }

            return detected && incremental < Math.Max(64, fileMb * 0.5) ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine("基准运行失败：" + ex);
            return 1;
        }
        finally
        {
            try
            {
                if (Directory.Exists(workDir))
                {
                    Directory.Delete(workDir, true);
                }
            }
            catch
            {
                // 清理失败不影响结果。
            }
        }
    }

    private static string? GetArg(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static int GetIntArg(string[] args, string name, int fallback) =>
        int.TryParse(GetArg(args, name), out var value) ? value : fallback;
}
