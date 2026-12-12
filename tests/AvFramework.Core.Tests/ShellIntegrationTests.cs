using Microsoft.Win32;
using Xunit;
using AvFramework.Core.Settings;

namespace AvFramework.Core.Tests;

/// <summary>
/// 右键菜单集成测试。
///
/// 关键点：测试**不写真实的 Classes\*\shell**，而是注入一个独立子键路径
/// （HKCU\Software\AVFrameworkTests\...），测完删除，避免污染开发机的资源管理器。
/// </summary>
public sealed class ShellIntegrationTests : IDisposable
{
    private readonly TempWorkspace _ws = new();
    private readonly string _testClassesPath;
    private readonly string _exePath;

    public ShellIntegrationTests()
    {
        _testClassesPath = @"Software\AVFrameworkTests-" + Guid.NewGuid().ToString("N")[..8] + @"\Classes";
        _exePath = _ws.GetPath("AvFramework.App.exe");
        File.WriteAllBytes(_exePath, Array.Empty<byte>());
    }

    public void Dispose()
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\" + _testClassesPath.Split('\\')[1],
                throwOnMissingSubKey: false);
        }
        catch
        {
            // 清理失败不影响断言。
        }

        _ws.Dispose();
    }

    private ShellIntegration Create() =>
        new(_exePath, Registry.CurrentUser, _testClassesPath);

    [Fact]
    public void Install_WritesAllTargets_WithCommand()
    {
        var shell = Create();
        Assert.False(shell.IsInstalled());

        var result = shell.Install();

        Assert.True(result.Ok, result.Message);
        Assert.True(shell.IsInstalled());

        using var command = Registry.CurrentUser.OpenSubKey(
            _testClassesPath + @"\*\shell\" + ShellIntegration.MenuKeyName + @"\command");
        var value = command?.GetValue("") as string;
        Assert.NotNull(value);
        Assert.Contains("--check-ui", value);
        Assert.Contains("%1", value);
        Assert.Contains(_exePath, value);

        // 目录与驱动器也要有（U 盘右键检查）。
        Assert.NotNull(Registry.CurrentUser.OpenSubKey(
            _testClassesPath + @"\Drive\shell\" + ShellIntegration.MenuKeyName));
        Assert.NotNull(Registry.CurrentUser.OpenSubKey(
            _testClassesPath + @"\Directory\shell\" + ShellIntegration.MenuKeyName));
    }

    [Fact]
    public void Uninstall_RemovesEverything()
    {
        var shell = Create();
        shell.Install();

        var result = shell.Uninstall();

        Assert.True(result.Ok, result.Message);
        Assert.False(shell.IsInstalled());
        Assert.Null(Registry.CurrentUser.OpenSubKey(
            _testClassesPath + @"\*\shell\" + ShellIntegration.MenuKeyName));
    }

    [Fact]
    public void MissingExe_FailsWithoutWriting()
    {
        var shell = new ShellIntegration(
            _ws.GetPath("does-not-exist.exe"), Registry.CurrentUser, _testClassesPath);

        var result = shell.Install();

        Assert.False(result.Ok);
        Assert.False(shell.IsInstalled());
    }
}
