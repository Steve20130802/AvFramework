using System.Buffers;
using System.Security.Cryptography;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 流式特征匹配器。与 <see cref="SignatureMatcher"/> 语义一致，但**不把整个文件读进内存**：
/// 按固定大小分块读取，块之间重叠 <c>patternLength-1</c> 字节，保证跨块边界的模式也能命中。
///
/// 内存占用与文件大小无关（只取决于块大小与最长模式长度），这是"低内存占用"的关键。
/// SHA-256 在同一遍读取中增量计算，避免二次读盘。
/// </summary>
public static class StreamingSignatureMatcher
{
    /// <summary>默认分块大小。64KB 在顺序 I/O 上已接近最优，且内存开销很小。</summary>
    public const int DefaultChunkSize = 64 * 1024;

    /// <summary>
    /// 正则规则（含 YARA 的正则字符串）只对不超过此大小的文件启用。
    ///
    /// 原因：正则匹配需要把整个文件读成文本，并把每个正则跑一遍全文；
    /// 导入社区规则后单文件可能有近千个正则，对超大文件的开销无法接受。
    /// 真实的 webshell / 文档类威胁样本通常远小于此阈值。
    /// </summary>
    public const int MaxRegexFileSize = 8 * 1024 * 1024;

    /// <summary>
    /// 对文件做流式匹配。返回 null 表示未命中或文件不可读（读取期间的 I/O 异常会向上抛出，
    /// 由扫描引擎记录，避免"读了半个文件"被当成干净文件）。
    /// </summary>
    public static Detection? MatchFile(
        string filePath,
        IReadOnlyList<SignatureRule> rules,
        long maxFileSizeBytes,
        int chunkSize = DefaultChunkSize,
        CancellationToken cancellationToken = default)
    {
        if (chunkSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize));
        }

        var info = new FileInfo(filePath);
        if (!info.Exists || info.Length > maxFileSizeBytes)
        {
            return null;
        }

        // 只挑真正要匹配的规则，避免为停用规则做任何工作。
        var active = rules
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern))
            .ToList();
        if (active.Count == 0)
        {
            return null;
        }

        var fileSize = info.Length;
        var textPatterns = new List<(SignatureRule Rule, byte[] Pattern)>();
        var hexPatterns = new List<(SignatureRule Rule, byte[] Pattern)>();
        var hashRules = new Dictionary<string, SignatureRule>(StringComparer.OrdinalIgnoreCase);
        var regexRules = new List<SignatureRule>();
        var yaraTemplates = new List<CompiledYaraRule>();
        var yaraCandidates = new List<SignatureRule>();

        foreach (var rule in active)
        {
            switch (rule.Kind)
            {
                case SignatureKind.Sha256:
                    hashRules[rule.Pattern.Trim()] = rule;
                    break;
                case SignatureKind.TextPattern:
                    var text = System.Text.Encoding.UTF8.GetBytes(rule.Pattern);
                    if (text.Length > 0)
                    {
                        textPatterns.Add((rule, text));
                    }
                    break;
                case SignatureKind.HexPattern:
                    var hex = ParseHex(rule.Pattern);
                    if (hex is { Length: > 0 })
                    {
                        hexPatterns.Add((rule, hex));
                    }
                    break;
                case SignatureKind.Regex:
                    if (fileSize <= MaxRegexFileSize)
                    {
                        regexRules.Add(rule);
                    }
                    break;
                case SignatureKind.Yara:
                    if (fileSize <= MaxRegexFileSize)
                    {
                        yaraCandidates.Add(rule);
                    }
                    break;
            }
        }

        // YARA 编译是 CPU 密集型（解析 + 构造正则），且各规则彼此独立。
        // 实测 803 条规则串行编译约 14 秒，会成为每次扫描的固定开销，
        // 因此这里并行编译；编译结果进入进程级缓存，后续文件直接命中缓存。
        if (yaraCandidates.Count > 0)
        {
            var compiled = new CompiledYaraRule?[yaraCandidates.Count];
            if (yaraCandidates.Count == 1)
            {
                compiled[0] = CompiledYaraRule.CompileCached(yaraCandidates[0]);
            }
            else
            {
                Parallel.For(0, yaraCandidates.Count, i =>
                {
                    compiled[i] = CompiledYaraRule.CompileCached(yaraCandidates[i]);
                });
            }

            foreach (var c in compiled)
            {
                if (c is not null)
                {
                    yaraTemplates.Add(c);
                }
            }
        }

        // 会话承载本次文件扫描的可变命中状态；模板（解析+正则）跨文件缓存复用。
        var yaraSessions = yaraTemplates.Select(t => t.NewSession()).ToList();

        var hashNeeded = hashRules.Count > 0;
        if (!hashNeeded && textPatterns.Count == 0 && hexPatterns.Count == 0 &&
            regexRules.Count == 0 && yaraSessions.Count == 0)
        {
            return null;
        }

        // YARA 规则里的正则字符串也需要完整文本。
        var needsFullText = regexRules.Count > 0 || yaraSessions.Any(y => y.NeedsFullText);

        // 重叠长度必须覆盖最长模式，否则跨块边界的模式会漏检。
        // 正则路径要把整个文件拼成字符串，不参与流式分块，故不计入重叠。
        var maxPatternLength = textPatterns.Select(p => p.Pattern.Length)
            .Concat(hexPatterns.Select(p => p.Pattern.Length))
            .Concat(yaraTemplates.Select(y => y.LongestPatternLength))
            .DefaultIfEmpty(0)
            .Max();
        var overlap = Math.Max(0, maxPatternLength - 1);

        // 命中即停：优先保留"第一个命中"的语义与 SignatureMatcher 一致（按规则顺序）。
        string? hitTextRuleId = null;
        string? hitHexRuleId = null;
        long hitTextOffset = -1;
        long hitHexOffset = -1;
        string? hitHashRuleId = null;
        string? hitRegexRuleId = null;
        string? hitYaraRuleId = null;

        // 正则规则与含正则字符串的 YARA 规则需要完整文本；只有存在这类规则且文件足够小才额外累计。
        MemoryStream? regexBuffer = needsFullText ? new MemoryStream((int)Math.Min(fileSize, MaxRegexFileSize)) : null;

        using var sha = hashNeeded ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;

        var bufferSize = chunkSize + overlap;
        var buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 64 * 1024,
                FileOptions.SequentialScan);

            // buffer 布局：[0, carry) 为上一块尾部残留；新数据从 carry 开始追加。
            // absoluteBase 始终等于"buffer 中第 0 字节"在文件里的绝对偏移。
            var carry = 0;
            long absoluteBase = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var read = 0;
                while (read < chunkSize)
                {
                    var n = stream.Read(buffer, carry + read, chunkSize - read);
                    if (n <= 0)
                    {
                        break;
                    }
                    read += n;
                }

                var available = carry + read;
                if (available == 0)
                {
                    break; // 空文件或已读完
                }

                if (sha is not null && read > 0)
                {
                    // 只对新读入的部分做哈希，重叠残留区不重复计入。
                    sha.AppendData(buffer, carry, read);
                }

                if (regexBuffer is not null && read > 0)
                {
                    regexBuffer.Write(buffer, carry, read);
                }

                var span = new ReadOnlySpan<byte>(buffer, 0, available);

                // buffer[0] 对应的文件绝对偏移：
                // 首块为 0；之后每块开头是上一块保留下来的 carry 字节重叠区，
                // 因此 = 已读过的字节数 - carry（而不是直接等于已读字节数）。
                var bufferFileOffset = absoluteBase - carry;

                if (textPatterns.Count > 0)
                {
                    foreach (var (rule, pattern) in textPatterns)
                    {
                        var idx = span.IndexOf(pattern);
                        if (idx >= 0 && hitTextRuleId is null)
                        {
                            hitTextRuleId = rule.Id;
                            hitTextOffset = bufferFileOffset + idx;
                        }
                    }
                }

                if (hexPatterns.Count > 0)
                {
                    foreach (var (rule, pattern) in hexPatterns)
                    {
                        var idx = span.IndexOf(pattern);
                        if (idx >= 0 && hitHexRuleId is null)
                        {
                            hitHexRuleId = rule.Id;
                            hitHexOffset = bufferFileOffset + idx;
                        }
                    }
                }

                // YARA：按块累积字符串命中（含跨块重叠区），condition 在读完后再求值。
                if (yaraSessions.Count > 0)
                {
                    foreach (var yara in yaraSessions)
                    {
                        yara.FeedChunk(span);
                    }
                }

                absoluteBase += read;

                // 把本块末尾 overlap 字节搬到 buffer 头部作为下一块的前缀。
                carry = (int)Math.Min(overlap, available);
                if (carry > 0)
                {
                    Buffer.BlockCopy(buffer, available - carry, buffer, 0, carry);
                }

                if (read < chunkSize)
                {
                    break; // 已到文件末尾
                }
            }

            var sha256Hex = sha is null ? "" : Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();

            if (hashNeeded && hashRules.TryGetValue(sha256Hex, out var hashRule))
            {
                hitHashRuleId = hashRule.Id;
            }

            if (regexRules.Count > 0 && regexBuffer is not null)
            {
                var text = System.Text.Encoding.UTF8.GetString(regexBuffer.GetBuffer(), 0, (int)regexBuffer.Length);
                foreach (var rule in regexRules)
                {
                    try
                    {
                        if (System.Text.RegularExpressions.Regex.IsMatch(text, rule.Pattern,
                                System.Text.RegularExpressions.RegexOptions.CultureInvariant,
                                CompiledYaraRule.RegexTimeout))
                        {
                            hitRegexRuleId = rule.Id;
                            break;
                        }
                    }
                    catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
                    {
                        // 超时视为不命中
                    }
                    catch (ArgumentException)
                    {
                        // 非法正则视为不命中
                    }
                }
            }

            // YARA：先补做正则字符串匹配，再逐条求值 condition。
            if (yaraSessions.Count > 0)
            {
                if (regexBuffer is not null)
                {
                    var fullText = System.Text.Encoding.UTF8.GetString(
                        regexBuffer.GetBuffer(), 0, (int)regexBuffer.Length);
                    foreach (var yara in yaraSessions)
                    {
                        if (yara.NeedsFullText)
                        {
                            yara.FeedFullText(fullText);
                        }
                    }
                }

                foreach (var yara in yaraSessions)
                {
                    if (yara.Matches(fileSize))
                    {
                        hitYaraRuleId = yara.Template.Signature.Id;
                        break;
                    }
                }
            }

            // 按规则在特征库中的先后顺序决定最终命中，与 SignatureMatcher 保持一致。
            foreach (var rule in active)
            {
                string? detail = null;
                if (rule.Id == hitHashRuleId)
                {
                    detail = "SHA-256 哈希命中";
                }
                else if (rule.Id == hitHexRuleId)
                {
                    detail = $"字节序列命中（偏移 {hitHexOffset}）";
                }
                else if (rule.Id == hitTextRuleId)
                {
                    detail = $"文本片段命中（偏移 {hitTextOffset}）";
                }
                else if (rule.Id == hitRegexRuleId)
                {
                    detail = "正则表达式命中";
                }
                else if (rule.Id == hitYaraRuleId)
                {
                    detail = "YARA 规则命中";
                }

                if (detail is not null)
                {
                    return new Detection
                    {
                        FilePath = filePath,
                        FileSize = fileSize,
                        Sha256 = sha256Hex,
                        RuleId = rule.Id,
                        RuleName = rule.Name,
                        Description = rule.Description,
                        Severity = rule.Severity,
                        MatchDetail = detail,
                        DetectedAt = DateTimeOffset.Now
                    };
                }
            }

            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            regexBuffer?.Dispose();
        }
    }

    private static byte[]? ParseHex(string pattern)
    {
        var chars = pattern.Where(Uri.IsHexDigit).ToArray();
        if (chars.Length == 0 || chars.Length % 2 != 0)
        {
            return null;
        }

        var bytes = new byte[chars.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(new string(chars, i * 2, 2), 16);
        }

        return bytes;
    }
}
