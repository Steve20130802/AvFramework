using System.Text.RegularExpressions;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 一次文件扫描中某条 YARA 规则的匹配会话。
///
/// 设计：<see cref="CompiledYaraRule"/> 是可跨文件复用的**不可变模板**（解析结果与正则对象），
/// 本会话持有本次扫描的**可变命中状态**。这样既能缓存昂贵的编译结果，
/// 又不会让多个文件的命中状态互相污染（并发扫描下尤其关键）。
/// </summary>
public sealed class YaraMatchSession
{
    private readonly CompiledYaraRule _template;
    private readonly PatternHitTracker _tracker = new();

    internal YaraMatchSession(CompiledYaraRule template)
    {
        _template = template;
        foreach (var (id, pattern) in template.Patterns)
        {
            _tracker.Add(id, pattern);
        }
    }

    /// <summary>本会话对应的规则模板（含规则元数据）。</summary>
    public CompiledYaraRule Template => _template;

    /// <summary>用于计算分块重叠长度的最长字面模式。</summary>
    public int LongestPatternLength => _tracker.LongestPatternLength;

    /// <summary>是否需要整份文本（存在正则字符串时）。</summary>
    public bool NeedsFullText => _template.Regexes.Count > 0;

    public void FeedChunk(ReadOnlySpan<byte> chunk) => _tracker.Feed(chunk);

    /// <summary>用完整文本补做正则匹配（仅当 <see cref="NeedsFullText"/>）。</summary>
    public void FeedFullText(string text)
    {
        foreach (var (id, regex) in _template.Regexes)
        {
            if (_tracker.Hits.TryGetValue(id, out var hit) && hit)
            {
                continue;
            }

            try
            {
                if (regex.IsMatch(text))
                {
                    _tracker.SetHit(id);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // 超时按不命中处理
            }
        }
    }

    /// <summary>求值 condition，返回本条规则是否命中。</summary>
    public bool Matches(long fileSize) =>
        YaraConditionEvaluator.Evaluate(_template.Template.Condition, _tracker.Hits, new YaraScanContext(fileSize));
}
