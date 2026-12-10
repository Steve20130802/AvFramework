using AvFramework.Core.Models;
using AvFramework.Core.Signatures;

namespace AvFramework.Core.Scanning;

/// <summary>
/// 签名分析器：按特征库规则做**流式**匹配（分块读取，不整份载入内存）。
/// 这是“真正的病毒判断”目前的桩实现，只做静态特征匹配；
/// 后续可接入 YARA / 启发式 / 云查杀，实现 <see cref="IFileAnalyzer"/> 即可。
/// </summary>
public sealed class SignatureFileAnalyzer : IFileAnalyzer
{
    private readonly ISignatureStore _store;
    private readonly long? _maxFileSizeBytes;
    private readonly int _chunkSize;

    public string Name => "Signature";

    /// <param name="maxFileSizeBytes">
    /// null 表示不设上限，由扫描请求（<see cref="Models.ScanRequest.MaxFileSizeBytes"/>）统一控制。
    /// 扫描引擎在调用分析器前已经按请求上限过滤过文件，这里再写死一个上限会造成
    /// “请求允许但分析器偷偷跳过”的静默漏检，因此默认为 null。
    /// </param>
    public SignatureFileAnalyzer(
        ISignatureStore store,
        long? maxFileSizeBytes = null,
        int chunkSize = StreamingSignatureMatcher.DefaultChunkSize)
    {
        _store = store;
        _maxFileSizeBytes = maxFileSizeBytes;
        _chunkSize = chunkSize;
    }

    public ValueTask<Detection?> AnalyzeAsync(string filePath, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // 真正的读取是同步的（顺序 I/O），放到线程池避免阻塞调用方的异步上下文。
        return new ValueTask<Detection?>(Task.Run(() =>
            StreamingSignatureMatcher.MatchFile(
                filePath,
                _store.Rules,
                _maxFileSizeBytes ?? long.MaxValue,
                _chunkSize,
                cancellationToken),
            cancellationToken));
    }
}
