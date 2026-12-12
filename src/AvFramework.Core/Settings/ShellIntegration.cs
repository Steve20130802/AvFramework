using Microsoft.Win32;

namespace AvFramework.Core.Settings;

public sealed class ShellIntegrationResult
{
    public bool Ok { get; init; }
    public string Message { get; init; } = "";

    public static ShellIntegrationResult Success(string message) => new() { Ok = true, Message = message };
    public static ShellIntegrationResult Failure(string message) => new() { Ok = false, Message = message };
}

/// <summary>
/// 资源管理器右键菜单集成（"用 AV Framework 检查"）。
///
/// 只写 HKCU（当前用户），不需要管理员权限、不修改系统级注册表；
/// 卸载时删除自己创建的子键，可完全还原。
///
/// 右键项覆盖：所有文件、目录、驱动器（U 盘/移动盘）。
/// </summary>
public sealed class ShellIntegration
{
    public const string MenuKeyName = "AVFrameworkCheck";
    public const string MenuText = "用 AV Framework 检查";
    public const string CheckUiArgument = "--check-ui";

    private readonly string _exePath;
    private readonly RegistryKey _root;
    private readonly string _classesPath;

    /// <param name="exePath">目标 exe；为空时取当前进程可执行文件。</param>
    /// <param name="root">注册表根（测试时注入，默认 HKCU）。</param>
    /// <param name="classesPath">Classes 相对路径（测试时用独立子键避免污染真实右键菜单）。</param>
    public ShellIntegration(
        string? exePath = null,
        RegistryKey? root = null,
        string classesPath = @"Software\Classes")
    {
        _exePath = exePath ?? Environment.ProcessPath ?? "";
        _root = root ?? Registry.CurrentUser;
        _classesPath = classesPath;
    }

    public string ExePath => _exePath;

    private IEnumerable<string> Targets
    {
        get
        {
            yield return "*";
            yield return "Directory";
            yield return "Drive";
            yield return @"Directory\Background";
        }
    }

    private string KeyPathFor(string target) => $@"{_classesPath}\{target}\shell\{MenuKeyName}";

    /// <summary>右键菜单是否已安装（以"所有文件"这一项为准）。</summary>
    public bool IsInstalled()
    {
        try
        {
            using var key = _root.OpenSubKey(KeyPathFor("*") + @"\command");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    public ShellIntegrationResult Install()
    {
        if (string.IsNullOrWhiteSpace(_exePath) || !File.Exists(_exePath))
        {
            return ShellIntegrationResult.Failure("找不到程序路径，无法写右键菜单");
        }

        try
        {
            foreach (var target in Targets)
            {
                using var key = _root.CreateSubKey(KeyPathFor(target));
                if (key is null)
                {
                    return ShellIntegrationResult.Failure("无法创建注册表项：" + KeyPathFor(target));
                }

                key.SetValue("", MenuText);
                key.SetValue("Icon", "\"" + _exePath + "\"");

                using var command = key.CreateSubKey("command");
                command?.SetValue("", $"\"{_exePath}\" {CheckUiArgument} \"%1\"");
            }

            return ShellIntegrationResult.Success("已添加右键菜单：「" + MenuText + "」");
        }
        catch (Exception ex)
        {
            return ShellIntegrationResult.Failure("写入注册表失败：" + ex.Message);
        }
    }

    public ShellIntegrationResult Uninstall()
    {
        try
        {
            foreach (var target in Targets)
            {
                _root.DeleteSubKeyTree(KeyPathFor(target), throwOnMissingSubKey: false);
            }

            return ShellIntegrationResult.Success("已移除右键菜单");
        }
        catch (Exception ex)
        {
            return ShellIntegrationResult.Failure("删除注册表项失败：" + ex.Message);
        }
    }
}
