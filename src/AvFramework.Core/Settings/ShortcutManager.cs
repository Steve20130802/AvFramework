using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AvFramework.Core.Settings;

/// <summary>创建快捷方式的结果。</summary>
public sealed record ShortcutResult(bool Success, string Message, string ShortcutPath)
{
    public static ShortcutResult Ok(string path) =>
        new(true, "已创建快捷方式：" + path, path);

    public static ShortcutResult Fail(string message) =>
        new(false, message, "");
}

/// <summary>
/// 通过 WScript.Shell 创建 .lnk 快捷方式（桌面 / 开始菜单）。
/// 使用 COM 自动化，无需额外依赖，也不要求管理员权限
/// （写 <c>%APPDATA%</c> 下的用户级开始菜单即可）。
/// </summary>
[SupportedOSPlatform("windows")]
public class ShortcutManager
{
    public const string ShortcutFileName = "AV Framework.lnk";

    private readonly Func<string> _desktopPath;
    private readonly Func<string> _startMenuPath;
    private readonly Func<string, string, string?, string, ShortcutResult> _creator;

    public ShortcutManager()
        : this(DefaultDesktopPath, DefaultStartMenuPath, CreateWithWScript)
    {
    }

    /// <summary>测试用构造：可注入路径与创建器。</summary>
    public ShortcutManager(
        Func<string> desktopPath,
        Func<string> startMenuPath,
        Func<string, string, string?, string, ShortcutResult> creator)
    {
        _desktopPath = desktopPath;
        _startMenuPath = startMenuPath;
        _creator = creator;
    }

    public string DesktopShortcutPath => Path.Combine(_desktopPath(), ShortcutFileName);

    public string StartMenuShortcutPath => Path.Combine(_startMenuPath(), ShortcutFileName);

    /// <summary>在桌面创建快捷方式。</summary>
    public ShortcutResult CreateOnDesktop(string targetPath, string? iconPath = null) =>
        _creator(_desktopPath(), ShortcutFileName, targetPath, iconPath ?? "");

    /// <summary>在用户级开始菜单创建快捷方式（无需管理员）。</summary>
    public ShortcutResult CreateInStartMenu(string targetPath, string? iconPath = null) =>
        _creator(_startMenuPath(), ShortcutFileName, targetPath, iconPath ?? "");

    /// <summary>桌面 + 开始菜单一起创建。</summary>
    public IReadOnlyList<ShortcutResult> CreateAll(string targetPath, string? iconPath = null) =>
        new[]
        {
            CreateOnDesktop(targetPath, iconPath),
            CreateInStartMenu(targetPath, iconPath)
        };

    public bool DesktopShortcutExists() => File.Exists(DesktopShortcutPath);

    public bool StartMenuShortcutExists() => File.Exists(StartMenuShortcutPath);

    public static string DefaultDesktopPath() =>
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

    public static string DefaultStartMenuPath() =>
        Environment.GetFolderPath(Environment.SpecialFolder.Programs);

    /// <summary>用 WScript.Shell 写出 .lnk，并尽量缩短 PowerShell 的启动延迟（不含闪烁窗口）。</summary>
    private static ShortcutResult CreateWithWScript(string directory, string fileName, string? targetPath, string iconPath)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(targetPath) || !File.Exists(targetPath))
            {
                return ShortcutResult.Fail("目标程序不存在：" + targetPath);
            }

            Directory.CreateDirectory(directory);
            var linkPath = Path.Combine(directory, fileName);

            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null)
            {
                return ShortcutResult.Fail("当前系统不支持 WScript.Shell，无法创建快捷方式。");
            }

            dynamic shell = Activator.CreateInstance(shellType)!;
            try
            {
                dynamic link = shell.CreateShortcut(linkPath);
                link.TargetPath = targetPath;
                link.WorkingDirectory = Path.GetDirectoryName(targetPath);
                link.Description = "AV Framework · 开源杀毒框架演示";
                link.IconLocation = (string.IsNullOrWhiteSpace(iconPath) ? targetPath : iconPath) + ",0";
                link.WindowStyle = 1;
                link.Save();
            }
            finally
            {
                // 释放 COM 对象，避免句柄泄漏
                if (Marshal.IsComObject(shell))
                {
                    Marshal.ReleaseComObject(shell);
                }
            }

            return ShortcutResult.Ok(linkPath);
        }
        catch (Exception ex)
        {
            return ShortcutResult.Fail("创建快捷方式失败：" + ex.Message);
        }
    }
}
