using System.IO;

namespace AvFramework.App;

/// <summary>
/// 解析创建快捷方式应当指向的目标。
/// - 正常发布 / 直接运行 exe：指向 AvFramework.App.exe。
/// - 通过 <c>dotnet run</c> 或 <c>dotnet x.dll</c> 启动：ProcessPath 是 dotnet.exe，
///   此时快捷方式应指向 dotnet.exe 并带 dll 参数，否则双击快捷方式会打开 dotnet 而失败。
/// </summary>
internal static class ShortcutTargets
{
    public sealed record Target(string Exe, string? Icon, string? Arguments);

    public static Target? Resolve(string? explicitExe = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitExe))
        {
            return File.Exists(explicitExe)
                ? new Target(explicitExe, IconPathFor(explicitExe), null)
                : null;
        }

        var processPath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(processPath))
        {
            return null;
        }

        var isDotnetHost = string.Equals(
            Path.GetFileNameWithoutExtension(processPath), "dotnet", StringComparison.OrdinalIgnoreCase);

        if (isDotnetHost)
        {
            var dll = Path.Combine(AppContext.BaseDirectory, "AvFramework.App.dll");
            return File.Exists(dll)
                ? new Target(processPath, IconPathFor(processPath), $"\"{dll}\"")
                : null;
        }

        return new Target(processPath, IconPathFor(processPath), null);
    }

    /// <summary>图标优先取 exe 旁边的 app.ico；没有则返回 null（WScript 会回退到 exe 自身图标）。</summary>
    private static string? IconPathFor(string exePath)
    {
        var dir = Path.GetDirectoryName(exePath);
        if (string.IsNullOrEmpty(dir))
        {
            return null;
        }

        var ico = Path.Combine(dir, "app.ico");
        return File.Exists(ico) ? ico : null;
    }
}
