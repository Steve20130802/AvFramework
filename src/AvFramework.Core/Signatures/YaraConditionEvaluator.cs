using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace AvFramework.Core.Signatures;

/// <summary>YARA 规则匹配时可见的文件信息（供 condition 中的 filesize 等使用）。</summary>
public sealed record YaraScanContext(long FileSize);

/// <summary>
/// YARA condition 表达式求值器（内置子集）。
///
/// 支持：
///   $a / not $a / $a and $b / $a or $b / all of them / any of them
///   N of them / N of ($a*) / all of ($a*) / any of ($a*)
///   filesize &gt; x / filesize &lt; x / filesize == x（支持 KB/MB 单位）
///   括号分组、not、and、or（and 优先级高于 or）
///
/// 不支持：PE/ELF 等模块（import "pe"）、for 循环、字符串偏移运算、正则条件等。
/// 遇到不支持的语法时**保守地返回 false**，并由调用方记录警告，绝不误报。
/// </summary>
public static class YaraConditionEvaluator
{
    /// <summary>
    /// 求值。stringMatches 为“字符串标识符 -> 是否命中”的字典。
    /// </summary>
    public static bool Evaluate(string condition, IReadOnlyDictionary<string, bool> stringMatches, YaraScanContext context)
    {
        if (string.IsNullOrWhiteSpace(condition))
        {
            return false;
        }

        try
        {
            var tokens = Tokenize(condition);
            var parser = new Parser(tokens, stringMatches, context);
            var result = parser.ParseOr();
            return parser.AtEnd ? result : false;
        }
        catch
        {
            // 任何解析异常都按“不匹配”处理，避免崩溃与误报。
            return false;
        }
    }

    // ---------------- 词法 ----------------

    private enum TokenType { String, Number, Ident, And, Or, Not, Of, Them, LParen, RParen, Comparison, Star }

    private sealed record Token(TokenType Type, string Text);

    private static List<Token> Tokenize(string condition)
    {
        var tokens = new List<Token>();
        var i = 0;
        while (i < condition.Length)
        {
            var c = condition[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            switch (c)
            {
                case '(':
                    tokens.Add(new Token(TokenType.LParen, "("));
                    i++;
                    continue;
                case ')':
                    tokens.Add(new Token(TokenType.RParen, ")"));
                    i++;
                    continue;
                case '*':
                    tokens.Add(new Token(TokenType.Star, "*"));
                    i++;
                    continue;
                case '<' or '>' or '=':
                {
                    var start = i;

                    // 双字符比较符：<=、>=、== 必须整体识别，
                    // 否则 "==" 会被拆成两个 "=" 而永远匹配不上等值比较。
                    if (i + 1 < condition.Length)
                    {
                        var next = condition[i + 1];
                        if ((c is '<' or '>' && next == '=') || (c == '=' && next == '='))
                        {
                            i++;
                        }
                    }

                    tokens.Add(new Token(TokenType.Comparison, condition.Substring(start, i - start + 1)));
                    i++;
                    continue;
                }
            }

            if (c == '$')
            {
                var start = i;
                i++;
                while (i < condition.Length && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_'))
                {
                    i++;
                }
                tokens.Add(new Token(TokenType.String, condition.Substring(start, i - start)));
                continue;
            }

            if (char.IsDigit(c))
            {
                var start = i;
                while (i < condition.Length && (char.IsDigit(condition[i]) || condition[i] == '.'))
                {
                    i++;
                }
                // 单位后缀 KB/MB
                while (i < condition.Length && char.IsLetter(condition[i]))
                {
                    i++;
                }
                tokens.Add(new Token(TokenType.Number, condition.Substring(start, i - start)));
                continue;
            }

            if (char.IsLetter(c) || c == '_')
            {
                var start = i;
                while (i < condition.Length && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_'))
                {
                    i++;
                }
                var word = condition.Substring(start, i - start);
                tokens.Add(word.ToLowerInvariant() switch
                {
                    "and" => new Token(TokenType.And, word),
                    "or" => new Token(TokenType.Or, word),
                    "not" => new Token(TokenType.Not, word),
                    "of" => new Token(TokenType.Of, word),
                    "them" => new Token(TokenType.Them, word),
                    _ => new Token(TokenType.Ident, word)
                });
                continue;
            }

            // 不认识的字符：跳过（宽松处理）
            i++;
        }

        return tokens;
    }

    // ---------------- 语法 ----------------

    private sealed class Parser
    {
        private readonly List<Token> _tokens;
        private readonly IReadOnlyDictionary<string, bool> _matches;
        private readonly YaraScanContext _context;
        private int _pos;

        public Parser(List<Token> tokens, IReadOnlyDictionary<string, bool> matches, YaraScanContext context)
        {
            _tokens = tokens;
            _matches = matches;
            _context = context;
        }

        public bool AtEnd => _pos >= _tokens.Count;

        private Token? Peek => _pos < _tokens.Count ? _tokens[_pos] : null;

        private Token? Next() => _pos < _tokens.Count ? _tokens[_pos++] : null;

        // or 优先级最低
        public bool ParseOr()
        {
            var left = ParseAnd();
            while (Peek?.Type == TokenType.Or)
            {
                Next();
                var right = ParseAnd();
                left = left || right;
            }
            return left;
        }

        private bool ParseAnd()
        {
            var left = ParseUnary();
            while (Peek?.Type == TokenType.And)
            {
                Next();
                var right = ParseUnary();
                left = left && right;
            }
            return left;
        }

        private bool ParseUnary()
        {
            if (Peek?.Type == TokenType.Not)
            {
                Next();
                return !ParseUnary();
            }
            return ParsePrimary();
        }

        private bool ParsePrimary()
        {
            var token = Peek;
            if (token is null)
            {
                return false;
            }

            // ( expr )
            if (token.Type == TokenType.LParen)
            {
                Next();
                var inner = ParseOr();
                if (Peek?.Type == TokenType.RParen)
                {
                    Next();
                }
                return inner;
            }

            // $a
            if (token.Type == TokenType.String)
            {
                Next();
                return _matches.TryGetValue(token.Text, out var hit) && hit;
            }

            // filesize 比较
            if (token.Type == TokenType.Ident && token.Text.Equals("filesize", StringComparison.OrdinalIgnoreCase))
            {
                return ParseFileSizeComparison();
            }

            // N of ... / all of ... / any of ...
            if (token.Type is TokenType.Number or TokenType.Ident or TokenType.Them)
            {
                if (token.Type == TokenType.Them)
                {
                    // 单独 "them" 不合法
                    Next();
                    return false;
                }

                if (token.Text.Equals("all", StringComparison.OrdinalIgnoreCase))
                {
                    Next();
                    return ParseOfGroup(mode: OfMode.All);
                }

                if (token.Text.Equals("any", StringComparison.OrdinalIgnoreCase))
                {
                    Next();
                    return ParseOfGroup(mode: OfMode.Any);
                }

                // 数字 + of
                if (token.Type == TokenType.Number)
                {
                    if (!int.TryParse(token.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n))
                    {
                        Next();
                        return false;
                    }
                    Next();
                    return ParseOfGroup(mode: OfMode.Count, count: n);
                }

                // 其他未知标识符（如模块名 pe.xxx）：保守返回 false
                Next();
                return false;
            }

            Next();
            return false;
        }

        private enum OfMode { All, Any, Count }

        private bool ParseOfGroup(OfMode mode, int count = 0)
        {
            // 期望: of them | of ($a*) | of ($a)
            if (Peek?.Type != TokenType.Of)
            {
                return false;
            }
            Next();

            var target = Peek;
            if (target is null)
            {
                return false;
            }

            List<bool> results;
            if (target.Type == TokenType.Them)
            {
                Next();
                results = _matches.Values.ToList();
            }
            else if (target.Type == TokenType.LParen)
            {
                Next();
                var ids = new List<string>();
                var prefix = "";
                while (Peek is { Type: not TokenType.RParen } && Peek is not null)
                {
                    var t = Next()!;
                    if (t.Type == TokenType.String)
                    {
                        if (Peek?.Type == TokenType.Star)
                        {
                            Next();
                            prefix = t.Text;
                        }
                        else
                        {
                            ids.Add(t.Text);
                        }
                    }
                }
                if (Peek?.Type == TokenType.RParen)
                {
                    Next();
                }

                if (prefix.Length > 0)
                {
                    // $a* 形式：匹配所有以该前缀开头的标识符
                    results = _matches
                        .Where(kv => kv.Key.StartsWith(prefix, StringComparison.Ordinal))
                        .Select(kv => kv.Value)
                        .ToList();
                }
                else
                {
                    results = ids.Select(id => _matches.TryGetValue(id, out var hit) && hit).ToList();
                }
            }
            else if (target.Type == TokenType.String)
            {
                Next();
                results = new List<bool> { _matches.TryGetValue(target.Text, out var hit) && hit };
            }
            else
            {
                return false;
            }

            if (results.Count == 0)
            {
                return false;
            }

            var matched = results.Count(v => v);
            return mode switch
            {
                OfMode.All => matched == results.Count,
                OfMode.Any => matched > 0,
                _ => matched >= count
            };
        }

        private bool ParseFileSizeComparison()
        {
            Next(); // filesize
            var op = Peek;
            if (op?.Type != TokenType.Comparison)
            {
                return false;
            }
            Next();

            var value = Peek;
            if (value?.Type != TokenType.Number)
            {
                return false;
            }
            Next();

            var bytes = ParseNumberWithUnit(value.Text);
            return op.Text switch
            {
                ">" => _context.FileSize > bytes,
                ">=" => _context.FileSize >= bytes,
                "<" => _context.FileSize < bytes,
                "<=" => _context.FileSize <= bytes,
                // 等值比较用精确整数比较，避免浮点误差（1500 == 1500.0 必须为真）。
                "==" => Math.Abs(_context.FileSize - bytes) < 0.5,
                _ => false
            };
        }

        private static double ParseNumberWithUnit(string text)
        {
            var digits = new StringBuilder();
            var unit = "";
            foreach (var c in text)
            {
                if (char.IsDigit(c) || c == '.')
                {
                    digits.Append(c);
                }
                else
                {
                    unit += c;
                }
            }

            if (!double.TryParse(digits.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var number))
            {
                return 0;
            }

            return unit.ToUpperInvariant() switch
            {
                "KB" => number * 1024,
                "MB" => number * 1024 * 1024,
                "GB" => number * 1024 * 1024 * 1024,
                _ => number
            };
        }
    }
}
