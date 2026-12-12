using System.Windows;
using AvFramework.Core;
using AvFramework.Core.Settings;

// WinForms（托盘图标）引入后，Application/MessageBox 等类型与 WPF 重名，这里显式指定 WPF 版本。
using Application = System.Windows.Application;
using MessageBox = System.Windows.MessageBox;

namespace AvFramework.App;

public partial class App : Application
{
    private AvFrameworkServices? _services;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // 无界面自检模式：AvFramework.App.exe --selftest
        if (e.Args.Any(a => string.Equals(a, "--selftest", StringComparison.OrdinalIgnoreCase)))
        {
            RunHeadless(() => SelfTest.RunAsync(e.Args));
            return;
        }

        // 内存基准模式：AvFramework.App.exe --benchmark --size-mb 200
        if (e.Args.Any(a => string.Equals(a, "--benchmark", StringComparison.OrdinalIgnoreCase)))
        {
            RunHeadless(() => Benchmark.RunAsync(e.Args));
            return;
        }

        // 特征库 / 增强引擎工具模式（统计/导入/导出/白名单/特征提取/扫描/启发式/云查证/通知演示/EICAR）
        if (e.Args.Any(a => a.StartsWith("--db-", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--extract", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--scan", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--heuristic", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--cloud-check", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--notify-sim", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--guard-", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--analyze", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--check-ui", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--check-update", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--install-shell-menu", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => a.StartsWith("--uninstall-shell-menu", StringComparison.OrdinalIgnoreCase)) ||
            e.Args.Any(a => string.Equals(a, "--eicar-test", StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var toolCode = DictionaryTool.Run(e.Args);
            Shutdown(toolCode);
            return;
        }

        // 创建桌面/开始菜单快捷方式：AvFramework.App.exe --install-shortcut
        if (e.Args.Any(a => string.Equals(a, "--install-shortcut", StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                Console.OutputEncoding = System.Text.Encoding.UTF8;
            }
            catch
            {
                // 无控制台时忽略
            }

            var code = InstallShortcut();
            Shutdown(code);
            return;
        }

        // 开机自启时的安静启动：最小化到托盘并自动开启实时防护。
        var isAutoStart = e.Args.Any(a => string.Equals(a, "--autostart", StringComparison.OrdinalIgnoreCase));

        try
        {
            _services = AvFrameworkServices.CreateDefault();
            var window = new MainWindow(_services, isAutoStart);
            MainWindow = window;
            window.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show("初始化失败：\n\n" + ex, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    /// <summary>在桌面与开始菜单创建快捷方式，作为程序入口。</summary>
    private static int InstallShortcut(string? targetOverride = null)
    {
        var manager = new ShortcutManager();
        var target = ShortcutTargets.Resolve(targetOverride);
        if (target is null)
        {
            Console.WriteLine("无法定位可执行文件，快捷方式创建失败。");
            return 1;
        }

        var ok = true;
        foreach (var result in manager.CreateAll(target.Exe, target.Icon))
        {
            Console.WriteLine((result.Success ? "[PASS] " : "[FAIL] ") + result.Message);
            ok &= result.Success;
        }

        return ok ? 0 : 1;
    }

    /// <summary>控制台模式统一入口：不创建主窗口，跑完即退出。</summary>
    private void RunHeadless(Func<Task<int>> body)
    {
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        // WPF 程序的 stdout 默认不按 UTF-8 输出，中文在 GBK 控制台会变成乱码。
        try
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
        }
        catch
        {
            // 无控制台（双击运行）时忽略。
        }

        var exitCode = Task.Run(body).GetAwaiter().GetResult();
        Shutdown(exitCode);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _services?.Dispose();
        base.OnExit(e);
    }
}
