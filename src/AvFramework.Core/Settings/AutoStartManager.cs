using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;

namespace AvFramework.Core.Settings;

/// <summary>一次开机自启配置/查询的结果。</summary>
public sealed record AutoStartResult(bool Success, string Message, AutoStartMode EffectiveMode)
{
    public static AutoStartResult Ok(string message, AutoStartMode mode) => new(true, message, mode);
    public static AutoStartResult Fail(string message, AutoStartMode mode) => new(false, message, mode);
}

/// <summary>外部命令执行结果。</summary>
public sealed record CommandResult(int ExitCode, string Error)
{
    public bool Succeeded => ExitCode == 0;
}

/// <summary>外部命令执行器抽象，便于在单元测试中替换掉 schtasks.exe。</summary>
public interface ICommandRunner
{
    /// <summary>同步执行命令并返回结果；实现不得抛出异常。</summary>
    CommandResult Run(string fileName, string arguments);
}

/// <summary>真实执行外部命令（30 秒超时，防止 schtasks 卡死界面）。</summary>
public sealed class ProcessCommandRunner : ICommandRunner
{
    public CommandResult Run(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo(fileName, arguments)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardError = true,
                RedirectStandardOutput = true
            };

            using var process = Process.Start(psi);
            if (process is null)
            {
                return new CommandResult(-1, "无法启动 " + fileName);
            }

            var stderr = process.StandardError.ReadToEnd();
            process.StandardOutput.ReadToEnd();
            if (!process.WaitForExit(30_000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // 忽略
                }

                return new CommandResult(-1, fileName + " 执行超时");
            }

            return new CommandResult(
                process.ExitCode,
                string.IsNullOrWhiteSpace(stderr) ? $"退出码 {process.ExitCode}" : stderr.Trim());
        }
        catch (Exception ex)
        {
            return new CommandResult(-1, ex.Message);
        }
    }
}

/// <summary>
/// 开机自启管理，支持两种方式：
///
/// 1. <see cref="AutoStartMode.CurrentUser"/>：写 <c>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</c>，
///    跟随当前用户登录启动，**不需要管理员权限**，也不弹 UAC；缺点是无法提权运行。
/// 2. <see cref="AutoStartMode.ScheduledTask"/>：注册计划任务（登录时触发、最高权限运行），
///    能监控普通用户无权限的目录，但**需要管理员权限**才能创建/删除。
///
/// 设计要点：
/// - 路径含空格时统一加引号，避免登录时命令被拆成多个参数。
/// - 启用一种方式时自动清理另一种，避免“双启动”出现两个实例。
/// - 所有系统调用异常都转成 <see cref="AutoStartResult"/>，界面据此提示，不抛给 UI。
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AutoStartManager
{
    public const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ScheduledTaskName = "AVFrameworkAutoStart";

    /// <summary>自启时附加的参数：安静启动（最小化到托盘并开启防护）。</summary>
    public const string AutoStartArguments = "--autostart";

    private readonly Func<string> _executableCommandProvider;
    private readonly ICommandRunner _runner;
    private readonly Func<bool> _isElevated;
    private readonly string _runKeyPath;

    public AutoStartManager()
        : this(DefaultExecutableCommand, new ProcessCommandRunner(), IsRunningElevated)
    {
    }

    /// <summary>测试用构造：可注入启动命令、命令执行器与提权判断。</summary>
    public AutoStartManager(Func<string> executableCommandProvider, ICommandRunner runner, Func<bool> isElevated)
        : this(executableCommandProvider, runner, isElevated, RunKeyPath)
    {
    }

    /// <summary>
    /// 测试用构造（完整）：可指定注册表键路径，使单元测试完全隔离、不触碰真实的开机启动项。
    /// </summary>
    public AutoStartManager(
        Func<string> executableCommandProvider,
        ICommandRunner runner,
        Func<bool> isElevated,
        string runKeyPath)
    {
        _executableCommandProvider = executableCommandProvider;
        _runner = runner;
        _isElevated = isElevated;
        _runKeyPath = runKeyPath;
    }

    /// <summary>当前使用的注册表键路径（真实运行为 HKCU 的 Run 键）。</summary>
    public string CurrentRunKeyPath => _runKeyPath;

    /// <summary>完整的启动命令（已按需加引号）。</summary>
    public string BuildLaunchCommand() => _executableCommandProvider();

    /// <summary>启动命令 + 自启参数。</summary>
    public string BuildLaunchCommandWithArgs() => $"{BuildLaunchCommand()} {AutoStartArguments}";

    // ---------------- 当前用户 Run 键 ----------------

    public bool IsCurrentUserEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(_runKeyPath, writable: false);
            return !string.IsNullOrWhiteSpace(key?.GetValue(ScheduledTaskName) as string);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    public AutoStartResult EnableCurrentUser()
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(_runKeyPath, writable: true)
                            ?? throw new InvalidOperationException("无法打开注册表 Run 键");
            key.SetValue(ScheduledTaskName, BuildLaunchCommandWithArgs(), RegistryValueKind.String);
            return AutoStartResult.Ok("已设置：当前用户登录时自动启动（无需管理员权限）", AutoStartMode.CurrentUser);
        }
        catch (Exception ex)
        {
            return AutoStartResult.Fail("写入注册表失败：" + ex.Message, AutoStartMode.CurrentUser);
        }
    }

    public AutoStartResult DisableCurrentUser()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(_runKeyPath, writable: true);
            key?.DeleteValue(ScheduledTaskName, throwOnMissingValue: false);
            return AutoStartResult.Ok("已取消当前用户自启", AutoStartMode.Disabled);
        }
        catch (Exception ex)
        {
            return AutoStartResult.Fail("删除注册表项失败：" + ex.Message, AutoStartMode.CurrentUser);
        }
    }

    // ---------------- 计划任务（需管理员） ----------------

    public bool IsScheduledTaskEnabled() =>
        _runner.Run("schtasks.exe", $"/Query /TN \"{ScheduledTaskName}\"").Succeeded;

    public AutoStartResult EnableScheduledTask()
    {
        if (!_isElevated())
        {
            return AutoStartResult.Fail(
                "创建最高权限计划任务需要管理员身份。请以管理员身份运行本程序，或改用“当前用户登录自启”。",
                AutoStartMode.ScheduledTask);
        }

        // /SC ONLOGON 登录触发；/RL HIGHEST 以最高权限运行；/F 覆盖同名任务。
        var result = _runner.Run(
            "schtasks.exe",
            $"/Create /TN \"{ScheduledTaskName}\" /TR \"{BuildLaunchCommandWithArgs()}\" /SC ONLOGON /RL HIGHEST /F");

        return result.Succeeded
            ? AutoStartResult.Ok("已创建计划任务：登录时以最高权限自动启动", AutoStartMode.ScheduledTask)
            : AutoStartResult.Fail("创建计划任务失败：" + result.Error, AutoStartMode.ScheduledTask);
    }

    public AutoStartResult DisableScheduledTask()
    {
        if (!IsScheduledTaskEnabled())
        {
            return AutoStartResult.Ok("计划任务不存在", AutoStartMode.Disabled);
        }

        if (!_isElevated())
        {
            return AutoStartResult.Fail("删除计划任务需要管理员身份，请以管理员运行本程序。", AutoStartMode.ScheduledTask);
        }

        var result = _runner.Run("schtasks.exe", $"/Delete /TN \"{ScheduledTaskName}\" /F");
        return result.Succeeded
            ? AutoStartResult.Ok("已删除计划任务", AutoStartMode.Disabled)
            : AutoStartResult.Fail("删除计划任务失败：" + result.Error, AutoStartMode.ScheduledTask);
    }

    // ---------------- 统一入口 ----------------

    /// <summary>切换到指定自启方式，同时清理另一种，避免重复启动。</summary>
    public AutoStartResult Apply(AutoStartMode mode)
    {
        switch (mode)
        {
            case AutoStartMode.Disabled:
                DisableCurrentUser();
                var deletion = DisableScheduledTask();
                return deletion.Success
                    ? AutoStartResult.Ok("开机自启已关闭", AutoStartMode.Disabled)
                    : deletion;

            case AutoStartMode.CurrentUser:
                DisableScheduledTask();
                return EnableCurrentUser();

            case AutoStartMode.ScheduledTask:
                DisableCurrentUser();
                return EnableScheduledTask();

            default:
                return AutoStartResult.Fail("未知的自启方式", AutoStartMode.Disabled);
        }
    }

    /// <summary>查询当前实际生效的自启方式。</summary>
    public AutoStartMode DetectCurrentMode()
    {
        if (IsScheduledTaskEnabled())
        {
            return AutoStartMode.ScheduledTask;
        }

        return IsCurrentUserEnabled() ? AutoStartMode.CurrentUser : AutoStartMode.Disabled;
    }

    public static bool IsElevated() => IsRunningElevated();

    private static bool IsRunningElevated()
    {
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(identity)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>给含空格的路径加引号；已带引号则不重复添加。</summary>
    public static string Quote(string path)
    {
        var trimmed = (path ?? "").Trim();
        if (trimmed.Length >= 2 && trimmed.StartsWith('"') && trimmed.EndsWith('"'))
        {
            return trimmed;
        }

        return trimmed.Contains(' ') ? $"\"{trimmed}\"" : trimmed;
    }

    private static string DefaultExecutableCommand()
    {
        var main = Environment.ProcessPath;
        if (string.IsNullOrEmpty(main))
        {
            return "AvFramework.App.exe";
        }

        // dotnet run / dll 启动时 ProcessPath 是 dotnet.exe，需要带上本程序 dll。
        if (string.Equals(Path.GetFileNameWithoutExtension(main), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var dll = Path.Combine(AppContext.BaseDirectory, "AvFramework.App.dll");
            return $"{Quote(main)} {Quote(dll)}";
        }

        return Quote(main);
    }
}
