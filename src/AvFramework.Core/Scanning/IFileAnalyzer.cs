using AvFramework.Core.Models;

namespace AvFramework.Core.Scanning;

/// <summary>
/// 文件分析器扩展点。当前实现为签名匹配；后续可接入 YARA、启发式、沙箱、云查杀等，
/// 只需实现该接口并注册到 ScanEngine。
/// </summary>
public interface IFileAnalyzer
{
    string Name { get; }

    /// <summary>返回 null 表示未发现威胁。</summary>
    ValueTask<Detection?> AnalyzeAsync(string filePath, CancellationToken cancellationToken = default);
}
