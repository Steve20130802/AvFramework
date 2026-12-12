using System.Text;

namespace AvFramework.Core.Analysis;

/// <summary>按文件头魔数判断真实类型（不依赖扩展名）。</summary>
public sealed class FileTypeInfo
{
    /// <summary>真实类型（PE/ZIP/RAR/7Z/GZIP/PDF/文本/未知）。</summary>
    public string Type { get; init; } = "未知";

    /// <summary>该类型常见的扩展名。</summary>
    public IReadOnlyList<string> ExpectedExtensions { get; init; } = Array.Empty<string>();

    /// <summary>实际扩展名是否与内容不符（伪装扩展名是常见规避手法）。</summary>
    public bool ExtensionMismatch { get; init; }

    /// <summary>用于展示的说明。</summary>
    public string Description
    {
        get
        {
            if (!ExtensionMismatch)
            {
                return Type;
            }

            var expected = ExpectedExtensions.Count == 0 ? "?" : string.Join("/", ExpectedExtensions);
            return $"{Type}（扩展名与内容不符，疑似伪装；正常应为 {expected}）";
        }
    }
}

/// <summary>
/// 文件类型识别：读文件头几十字节判断真实类型。
///
/// 为什么重要：攻击者常把可执行文件改成 .txt / .jpg 来绕过"按扩展名"的检测。
/// 本项目很多规则（脚本混淆、云查证扩展名门控）都依赖扩展名，因此需要一层内容识别兜底。
/// </summary>
public static class FileTypeDetector
{
    private const int HeaderBytes = 4096;

    public static FileTypeInfo Detect(string filePath)
    {
        var extension = Path.GetExtension(filePath).ToLowerInvariant();
        var header = ReadHeader(filePath);

        if (header.Length == 0)
        {
            // 文件不存在、无权限或为空：无法判断类型。
            return new FileTypeInfo { Type = "未知" };
        }

        if (header.Length >= 2 && header[0] == 'M' && header[1] == 'Z')
        {
            return Result("PE", new[] { ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl" }, extension);
        }

        if (header.Length >= 4 && header[0] == 0x50 && header[1] == 0x4B &&
            (header[2] == 0x03 || header[2] == 0x05 || header[2] == 0x07))
        {
            return Result("ZIP", new[] { ".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".msi", ".epub" }, extension);
        }

        if (header.Length >= 5 && Encoding.ASCII.GetString(header, 0, 5) == "Rar!\u001a")
        {
            return Result("RAR", new[] { ".rar" }, extension);
        }

        if (header.Length >= 6 && header[0] == 0x37 && header[1] == 0x7A && header[2] == 0xBC &&
            header[3] == 0xAF && header[4] == 0x27 && header[5] == 0x1C)
        {
            return Result("7Z", new[] { ".7z" }, extension);
        }

        if (header.Length >= 2 && header[0] == 0x1F && header[1] == 0x8B)
        {
            return Result("GZIP", new[] { ".gz", ".tgz" }, extension);
        }

        if (header.Length >= 4 && header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F')
        {
            return Result("PDF", new[] { ".pdf" }, extension);
        }

        if (header.Length >= 2 && header[0] == 'B' && header[1] == 'M')
        {
            return Result("BMP 图像", new[] { ".bmp" }, extension);
        }

        if (header.Length >= 6 && header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F')
        {
            return Result("ELF", new[] { ".elf", ".so" }, extension);
        }

        if (LooksLikeText(header))
        {
            var text = Encoding.UTF8.GetString(header).TrimStart();
            if (text.StartsWith("#!", StringComparison.Ordinal))
            {
                return Result("脚本（shebang）", new[] { ".sh", ".py", ".pl", ".rb" }, extension);
            }

            if (text.StartsWith("<?php", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("<%", StringComparison.Ordinal) ||
                text.StartsWith("<script", StringComparison.OrdinalIgnoreCase))
            {
                return Result("脚本（Web）", new[] { ".php", ".asp", ".aspx", ".jsp", ".html", ".js" }, extension);
            }

            return new FileTypeInfo
            {
                Type = "文本",
                ExpectedExtensions = new[] { ".txt", ".log", ".md", ".csv", ".json", ".xml", ".ini" },
                ExtensionMismatch = false
            };
        }

        return new FileTypeInfo { Type = "二进制（未知格式）" };
    }

    private static FileTypeInfo Result(string type, string[] expected, string actualExtension)
    {
        var mismatch = !string.IsNullOrEmpty(actualExtension) &&
                       !expected.Contains(actualExtension, StringComparer.OrdinalIgnoreCase);
        return new FileTypeInfo
        {
            Type = type,
            ExpectedExtensions = expected,
            ExtensionMismatch = mismatch
        };
    }

    private static byte[] ReadHeader(string filePath)
    {
        try
        {
            using var stream = new FileStream(
                filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[HeaderBytes];
            var read = stream.Read(buffer, 0, buffer.Length);
            return read == buffer.Length ? buffer : buffer.AsSpan(0, read).ToArray();
        }
        catch
        {
            return Array.Empty<byte>();
        }
    }

    private static bool LooksLikeText(byte[] header)
    {
        if (header.Length == 0)
        {
            return false;
        }

        var sample = Math.Min(header.Length, 512);
        var controls = 0;
        for (var i = 0; i < sample; i++)
        {
            var b = header[i];
            if (b == 0)
            {
                return false;
            }

            if (b < 0x09 || (b > 0x0D && b < 0x20))
            {
                controls++;
            }
        }

        return controls * 20 < sample; // 控制字符 < 5% 视为文本
    }
}
