using AvFramework.Core.Settings;
using Microsoft.Win32;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>可编程的假命令执行器，在不真正调用 schtasks.exe 的前提下测试命令拼装与结果处理。</summary>
internal sealed class FakeCommandRunner : ICommandRunner
{
    private readonly Func<string, string, CommandResult> _handler;

    public FakeCommandRunner(Func<string, string, CommandResult> handler) => _handler = handler;

    public List<(string FileName, string Arguments)> Calls { get; } = new();

    public CommandResult Run(string fileName, string arguments)
    {
        lock (Calls)
        {
            Calls.Add((fileName, arguments));
        }

        return _handler(fileName, arguments);
    }
}

/// <summary>
/// 开机自启管理测试。
/// **重要**：所有测试都写入临时的 HKCU 注册表键（见 <see cref="IsolatedRunKeyPath"/>），
/// 绝不触碰真实的 Run 键，避免在被测机器上意外留下开机自启项。
/// </summary>
public class AutoStartManagerTests : IDisposable
{
    private const string ExePath = @"C:\Program Files\AV Framework\AvFramework.App.exe";

    /// <summary>每个测试独占的注册表键，Dispose 时删除。</summary>
    private readonly string _isolatedRunKey = @"Software\AVFrameworkTests\Run-" + Guid.NewGuid().ToString("N")[..8];

    public void Dispose()
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(_isolatedRunKey, throwOnMissingSubKey: false);
        }
        catch
        {
            // 清理失败不影响断言。
        }
    }

    private AutoStartManager Create(FakeCommandRunner runner, bool elevated) =>
        new(() => AutoStartManager.Quote(ExePath), runner, () => elevated, _isolatedRunKey);

    private string? ReadIsolatedValue()
    {
        using var key = Registry.CurrentUser.OpenSubKey(_isolatedRunKey);
        return key?.GetValue(AutoStartManager.ScheduledTaskName) as string;
    }

    [Fact]
    public void TestsDoNotTouchRealRunKey()
    {
        // 防御性断言：确认隔离键不是真实的 Run 键。
        Assert.NotEqual(AutoStartManager.RunKeyPath, _isolatedRunKey);
        Assert.StartsWith(@"Software\AVFrameworkTests\", _isolatedRunKey);
    }

    [Fact]
    public void BuildLaunchCommand_QuotesPathWithSpaces()
    {
        var manager = Create(new FakeCommandRunner((_, _) => new CommandResult(0, "")), elevated: false);

        Assert.Equal("\"" + ExePath + "\"", manager.BuildLaunchCommand());
        Assert.Equal("\"" + ExePath + "\" --autostart", manager.BuildLaunchCommandWithArgs());
    }

    [Theory]
    [InlineData(@"C:\plain.exe", @"C:\plain.exe")]
    [InlineData(@"C:\with space\a.exe", "\"C:\\with space\\a.exe\"")]
    [InlineData("\"C:\\already quoted.exe\"", "\"C:\\already quoted.exe\"")]
    public void Quote_HandlesSpacesAndExistingQuotes(string input, string expected)
    {
        Assert.Equal(expected, AutoStartManager.Quote(input));
    }

    [Fact]
    public void EnableCurrentUser_WritesValueToRunKey()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(0, ""));
        var manager = Create(runner, elevated: false);

        var result = manager.EnableCurrentUser();

        Assert.True(result.Success);
        Assert.Equal(AutoStartMode.CurrentUser, result.EffectiveMode);
        Assert.Equal("\"" + ExePath + "\" --autostart", ReadIsolatedValue());
        Assert.True(manager.IsCurrentUserEnabled());
    }

    [Fact]
    public void DisableCurrentUser_RemovesValue()
    {
        var manager = Create(new FakeCommandRunner((_, _) => new CommandResult(0, "")), elevated: false);
        manager.EnableCurrentUser();

        var result = manager.DisableCurrentUser();

        Assert.True(result.Success);
        Assert.Null(ReadIsolatedValue());
        Assert.False(manager.IsCurrentUserEnabled());
    }

    [Fact]
    public void DisableCurrentUser_WhenAbsent_IsIdempotent()
    {
        var manager = Create(new FakeCommandRunner((_, _) => new CommandResult(0, "")), elevated: false);

        var first = manager.DisableCurrentUser();
        var second = manager.DisableCurrentUser();

        Assert.True(first.Success);
        Assert.True(second.Success);
    }

    [Fact]
    public void EnableScheduledTask_WhenNotElevated_RefusesWithoutRunningCreate()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(0, ""));
        var manager = Create(runner, elevated: false);

        var result = manager.EnableScheduledTask();

        Assert.False(result.Success);
        Assert.Contains("管理员", result.Message);
        Assert.DoesNotContain(runner.Calls, c => c.Arguments.Contains("/Create"));
    }

    [Fact]
    public void EnableScheduledTask_WhenElevated_BuildsOnLogonHighestCommand()
    {
        var runner = new FakeCommandRunner((_, args) =>
            args.Contains("/Query") ? new CommandResult(1, "not found") : new CommandResult(0, ""));
        var manager = Create(runner, elevated: true);

        var result = manager.EnableScheduledTask();

        Assert.True(result.Success);
        Assert.Equal(AutoStartMode.ScheduledTask, result.EffectiveMode);

        var create = Assert.Single(runner.Calls, c => c.Arguments.Contains("/Create"));
        Assert.Equal("schtasks.exe", create.FileName);
        Assert.Contains("/SC ONLOGON", create.Arguments);
        Assert.Contains("/RL HIGHEST", create.Arguments);
        Assert.Contains(AutoStartManager.ScheduledTaskName, create.Arguments);
        Assert.Contains("--autostart", create.Arguments);
    }

    [Fact]
    public void EnableScheduledTask_Failure_ReturnsErrorInsteadOfThrowing()
    {
        var runner = new FakeCommandRunner((_, args) =>
            args.Contains("/Query") ? new CommandResult(1, "not found") : new CommandResult(1, "拒绝访问"));
        var manager = Create(runner, elevated: true);

        var result = manager.EnableScheduledTask();

        Assert.False(result.Success);
        Assert.Contains("拒绝访问", result.Message);
    }

    [Fact]
    public void DisableScheduledTask_WhenTaskMissing_IsNoOpSuccess()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(1, "任务不存在"));
        var manager = Create(runner, elevated: true);

        var result = manager.DisableScheduledTask();

        Assert.True(result.Success);
        Assert.DoesNotContain(runner.Calls, c => c.Arguments.Contains("/Delete"));
    }

    [Fact]
    public void DisableScheduledTask_WhenNotElevated_ExplainsRequirement()
    {
        var manager = Create(new FakeCommandRunner((_, _) => new CommandResult(0, "")), elevated: false);

        var result = manager.DisableScheduledTask();

        Assert.False(result.Success);
        Assert.Contains("管理员", result.Message);
    }

    [Fact]
    public void Apply_CurrentUser_CleansScheduledTaskToAvoidDoubleStart()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(0, ""));
        var manager = Create(runner, elevated: true);

        var result = manager.Apply(AutoStartMode.CurrentUser);

        Assert.True(result.Success);
        Assert.Contains(runner.Calls, c => c.Arguments.Contains("/Delete"));
        Assert.True(manager.IsCurrentUserEnabled());
    }

    [Fact]
    public void Apply_Disabled_RemovesBothMechanisms()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(0, ""));
        var manager = Create(runner, elevated: true);
        manager.EnableCurrentUser();

        var result = manager.Apply(AutoStartMode.Disabled);

        Assert.True(result.Success);
        Assert.False(manager.IsCurrentUserEnabled());
    }

    [Fact]
    public void DetectCurrentMode_ReflectsRunKey()
    {
        var runner = new FakeCommandRunner((_, _) => new CommandResult(1, "not found"));
        var manager = Create(runner, elevated: false);

        Assert.Equal(AutoStartMode.Disabled, manager.DetectCurrentMode());
        manager.EnableCurrentUser();
        Assert.Equal(AutoStartMode.CurrentUser, manager.DetectCurrentMode());
        manager.DisableCurrentUser();
        Assert.Equal(AutoStartMode.Disabled, manager.DetectCurrentMode());
    }
}
