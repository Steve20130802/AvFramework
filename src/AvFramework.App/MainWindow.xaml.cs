using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Forms;
using System.Windows.Threading;
using AvFramework.Core;
using AvFramework.Core.Cloud;
using AvFramework.Core.Guard;
using AvFramework.Core.Heuristics;
using AvFramework.Core.Models;
using AvFramework.Core.Notifications;
using AvFramework.Core.RealTime;
using AvFramework.Core.Settings;

// WinForms（NotifyIcon 托盘）与 WPF 有大量重名类型，统一显式限定 WPF 版本。
using MessageBox = System.Windows.MessageBox;
using MessageBoxButton = System.Windows.MessageBoxButton;
using MessageBoxImage = System.Windows.MessageBoxImage;
using MessageBoxResult = System.Windows.MessageBoxResult;
using Window = System.Windows.Window;
using WindowState = System.Windows.WindowState;

namespace AvFramework.App;

public partial class MainWindow : Window
{
    private readonly AvFrameworkServices _services;
    private readonly ObservableCollection<Detection> _detections = new();
    private readonly ObservableCollection<QuarantineItem> _quarantineItems = new();
    private readonly ObservableCollection<LogEntry> _logs = new();
    private readonly ObservableCollection<SignatureRule> _rules = new();
    private readonly ObservableCollection<string> _realtimeEvents = new();

    private readonly bool _startHidden;
    private NotifyIcon? _trayIcon;
    private DispatcherTimer? _notificationTimer;
    private int _digestTickCounter;

    private CancellationTokenSource? _scanCts;
    private bool _realtimeSubscribed;
    private bool _closingForReal;

    public MainWindow(AvFrameworkServices services)
        : this(services, startHidden: false)
    {
    }

    /// <param name="startHidden">true 表示开机自启/托盘启动：不显示主窗口，只驻留托盘并开启防护。</param>
    public MainWindow(AvFrameworkServices services, bool startHidden)
    {
        InitializeComponent();
        _services = services;
        _startHidden = startHidden;

        ScanResultsGrid.ItemsSource = _detections;
        QuarantineGrid.ItemsSource = _quarantineItems;
        LogGrid.ItemsSource = _logs;
        SignatureGrid.ItemsSource = _rules;
        RealtimeEventList.ItemsSource = _realtimeEvents;

        DataRootText.Text = "数据目录：" + _services.Paths.Root;
        QuarantineDirText.Text = _services.Quarantine.QuarantineDirectory;
        LogDirText.Text = _services.Logger.LogDirectory;
        SignatureFileText.Text = _services.Signatures.FilePath;

        ScanKindCombo.SelectedIndex = 1;
        ScanPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        ThreadBox.Text = Math.Max(2, Environment.ProcessorCount / 2).ToString();

        // 安全默认：监控目录默认指向数据目录下的 demo 子目录，而不是“下载/文档”。
        // 内置特征库是演示标记，对真实目录开启自动隔离会误伤真实文件。
        var demoDir = Path.Combine(_services.Paths.Root, "demo");
        try
        {
            Directory.CreateDirectory(demoDir);
        }
        catch
        {
            // 创建失败时仍保留路径，稍后由实时防护的目录存在性检查过滤。
        }

        RealtimePathsBox.Text = _services.Settings.RealTimePaths.Count > 0
            ? string.Join(Environment.NewLine, _services.Settings.RealTimePaths)
            : demoDir;

        _services.Scanner.ProgressChanged += OnScanProgress;
        _services.UsbScanCompleted += OnUsbScanCompleted;

        RefreshQuarantine();
        RefreshLogs();
        RefreshSignatures();
        UpdateStatusBar();
        LoadSettingsIntoUi();
        StartNotificationTimer();
        CreateTrayIcon();
        UpdateShellMenuButton();
        CheckUpdatesOnStartupAsync();
    }

    // ---------------- 启动与防护设置 ----------------

    private void LoadSettingsIntoUi()
    {
        AutoQuarantineCheck.IsChecked = _services.Settings.AutoQuarantine;
        AutoQuarantineCheck2.IsChecked = _services.Settings.AutoQuarantine;
        StartRealTimeOnLaunchCheck.IsChecked = _services.Settings.StartRealTimeOnLaunch;

        // 以系统中**实际生效**的状态回显，而不是配置文件里写的值。
        var mode = _services.AutoStart.DetectCurrentMode();
        AutoStartDisabledRadio.IsChecked = mode == AutoStartMode.Disabled;
        AutoStartCurrentUserRadio.IsChecked = mode == AutoStartMode.CurrentUser;
        AutoStartTaskRadio.IsChecked = mode == AutoStartMode.ScheduledTask;

        UpdateAutoStartStatus(mode);
        UpdateRuntimeInfo();
        LoadEnhancementSettingsIntoUi();
        UpdateGuardStatus();
    }

    private void UpdateAutoStartStatus(AutoStartMode mode)
    {
        var elevated = AutoStartManager.IsElevated();
        var modeText = mode switch
        {
            AutoStartMode.CurrentUser => "当前用户登录自启（注册表 Run）",
            AutoStartMode.ScheduledTask => "计划任务（最高权限）",
            _ => "已关闭"
        };

        AutoStartStatusText.Text =
            $"当前状态：{modeText}\n" +
            $"管理员权限：{(elevated ? "是" : "否（计划任务方式需要管理员）")}\n" +
            $"启动命令：{_services.AutoStart.BuildLaunchCommandWithArgs()}";
    }

    private void UpdateRuntimeInfo()
    {
        var p = Process.GetCurrentProcess();
        p.Refresh();
        RuntimeInfoText.Text =
            $"进程：{p.ProcessName}（PID {p.Id}）\n" +
            $"工作集：{p.WorkingSet64 / 1024.0 / 1024.0:F1} MB\n" +
            $"内存策略：扫描与实时分析均为流式分块匹配（64KB/块），内存占用不随文件大小增长\n" +
            $"实时分析并发上限：{_services.RealTime.Settings.MaxConcurrentAnalyzes}\n" +
            $"实时防护：{(_services.RealTime.IsRunning ? "运行中" : "未启动")}\n" +
            $"启发式：{(_services.HeuristicOptions.Enabled ? "开启" : "关闭")}" +
            $"（{_services.HeuristicOptions.Sensitivity}，阈值 {_services.HeuristicOptions.Threshold} 分）\n" +
            $"云查杀：{(_services.CloudOptions.Enabled ? $"开启（{_services.Cloud.Providers.Count} 个服务商）" : "关闭")}\n" +
            $"通知：{_services.NotificationOptions.Verbosity}，每小时上限 {_services.NotificationOptions.MaxNotificationsPerHour} 条\n" +
            $"特征规则：{_services.Signatures.Rules.Count} 条";
    }

    private void ApplyStartupSettings_Click(object sender, RoutedEventArgs e)
    {
        // 1) 自动隔离
        var autoQuarantine = AutoQuarantineCheck2.IsChecked == true;
        _services.Settings.AutoQuarantine = autoQuarantine;
        AutoQuarantineCheck.IsChecked = autoQuarantine;

        // 2) 启动时是否自动开启实时防护
        _services.Settings.StartRealTimeOnLaunch = StartRealTimeOnLaunchCheck.IsChecked == true;

        // 3) 自启方式
        var mode = AutoStartTaskRadio.IsChecked == true
            ? AutoStartMode.ScheduledTask
            : AutoStartCurrentUserRadio.IsChecked == true
                ? AutoStartMode.CurrentUser
                : AutoStartMode.Disabled;

        var result = _services.AutoStart.Apply(mode);
        _services.Settings.AutoStart = result.Success ? result.EffectiveMode : _services.AutoStart.DetectCurrentMode();

        try
        {
            _services.SaveSettings();
        }
        catch (Exception ex)
        {
            MessageBox.Show("配置保存失败：\n" + ex.Message, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        LoadSettingsIntoUi();

        MessageBox.Show(result.Message, "启动与防护",
            MessageBoxButton.OK,
            result.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void OpenStartupFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // 打开“启动”文件夹，让用户能看到当前用户自启的实际效果。
            var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            Directory.CreateDirectory(startup);
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = startup,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show("无法打开启动文件夹：\n" + ex.Message, "AV Framework",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ---------------- 快捷方式 ----------------

    private void CreateShortcuts_Click(object sender, RoutedEventArgs e) => CreateShortcuts(both: true);

    private void CreateDesktopShortcutOnly_Click(object sender, RoutedEventArgs e) => CreateShortcuts(both: false);

    private void CreateShortcuts(bool both)
    {
        var target = ShortcutTargets.Resolve();
        if (target is null)
        {
            MessageBox.Show("无法定位可执行文件，快捷方式创建失败。", "快捷启动",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var manager = new ShortcutManager();
        var results = both
            ? manager.CreateAll(target.Exe, target.Icon)
            : new[] { manager.CreateOnDesktop(target.Exe, target.Icon) };

        ShortcutStatusText.Text = string.Join("　|　", results.Select(r => (r.Success ? "✔ " : "✘ ") + r.Message));

        var failed = results.Where(r => !r.Success).ToList();
        if (failed.Count == 0)
        {
            MessageBox.Show("快捷方式已创建，可关闭本窗口后从桌面或开始菜单启动。", "快捷启动",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show("部分快捷方式创建失败：\n\n" +
                            string.Join("\n", failed.Select(f => f.Message)),
                "快捷启动", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenProjectFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            // AppContext.BaseDirectory 在 bin\...\net9.0-windows 下，向上 4 级到项目根。
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (var i = 0; i < 4 && dir?.Parent is not null; i++)
            {
                dir = dir.Parent;
            }

            var target = dir?.FullName ?? AppContext.BaseDirectory;
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = target,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show("无法打开项目文件夹：\n" + ex.Message, "AV Framework",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ---------------- 托盘 ----------------

    private void CreateTrayIcon()
    {
        _trayIcon = new NotifyIcon
        {
            Text = "AV Framework · 自动防护",
            Visible = true,
            Icon = LoadAppIcon() ?? System.Drawing.SystemIcons.Shield
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主界面", null, (_, _) => RestoreFromTray());
        menu.Items.Add("开启实时防护", null, (_, _) => StartRealtimeFromTray());
        menu.Items.Add("停止实时防护", null, (_, _) => StopRealtimeFromTray());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出", null, (_, _) => CloseForReal());

        _trayIcon.ContextMenuStrip = menu;
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();

        if (_startHidden)
        {
            // 开机自启：不弹窗口，直接进入托盘并开启防护。
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
            Hide();
            StartRealtimeFromTray();
        }
    }

    /// <summary>从程序资源加载应用图标；失败时返回 null，调用方回退到系统图标。</summary>
    private static System.Drawing.Icon? LoadAppIcon()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/AvFramework.App;component/Assets/app.ico", UriKind.Absolute);
            using var stream = System.Windows.Application.GetResourceStream(uri)?.Stream;
            if (stream is null)
            {
                return null;
            }

            // 取 32x32（高 DPI 托盘清晰），失败则退回默认尺寸。
            return new System.Drawing.Icon(stream, new System.Drawing.Size(32, 32));
        }
        catch
        {
            return null;
        }
    }

    private void RestoreFromTray()
    {
        Show();
        ShowInTaskbar = true;
        WindowState = WindowState.Normal;
        Activate();
    }

    private void StartRealtimeFromTray()
    {
        var paths = RealtimePathsBox.Text
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(Directory.Exists)
            .ToList();

        if (paths.Count == 0)
        {
            return;
        }

        SubscribeRealtime();

        // 安全保护：演示特征库只在“受控目录”内自动隔离。
        // 若用户把监控目录设成了真实目录（下载/文档等），自动隔离会自动降级为“仅告警”。
        var autoQuarantine = _services.Settings.AutoQuarantine;
        var outsideAllowed = paths.Any(p => !_services.RealTime.Settings.IsAutoQuarantineAllowed(p));
        if (autoQuarantine && outsideAllowed)
        {
            autoQuarantine = false;
            _services.Logger.Log(AvFramework.Core.Models.LogCategory.RealTime, "WARN",
                "监控目录包含受控演示目录之外的路径，已自动关闭自动隔离（仅告警），避免误伤真实文件。");
        }

        _services.RealTime.Start(paths, autoQuarantine);
        StartRealtimeButton.IsEnabled = false;
        StopRealtimeButton.IsEnabled = true;
        RealtimeStatusText.Text = $"运行中，监控 {_services.RealTime.WatchedPaths.Count} 个目录" +
                                  (autoQuarantine ? "（自动隔离已开启）" : "（仅告警，不自动隔离）");
        UpdateRuntimeInfo();
        RefreshLogs();
    }

    private void StopRealtimeFromTray()
    {
        _services.RealTime.Stop();
        _services.Notifications.Reset();
        StartRealtimeButton.IsEnabled = true;
        StopRealtimeButton.IsEnabled = false;
        RealtimeStatusText.Text = "已停止";
        UpdateRuntimeInfo();
        UpdateNotificationState();
        RefreshLogs();
    }

    private void SubscribeRealtime()
    {
        if (_realtimeSubscribed)
        {
            return;
        }

        _services.RealTime.ThreatDetected += OnRealtimeThreat;
        _realtimeSubscribed = true;
    }

    private void CloseForReal()
    {
        _closingForReal = true;
        Close();
    }

    // ---------------- 扫描 ----------------

    private void OnScanProgress(object? sender, ScanProgress progress)
    {
        Dispatcher.BeginInvoke(() =>
        {
            ScanProgressBar.Value = progress.Percent;
            var current = string.IsNullOrEmpty(progress.CurrentFile)
                ? "..."
                : Truncate(progress.CurrentFile, 90);
            ScanProgressText.Text =
                $"{progress.FilesScanned}/{progress.FilesTotal} · 威胁 {progress.ThreatsFound} · " +
                $"{progress.Elapsed.TotalSeconds:F1}s · {current}";
        });
    }

    private async void StartScan_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCts is not null)
        {
            return;
        }

        var kind = (ScanTargetKind)Math.Clamp(ScanKindCombo.SelectedIndex, 0, 2);
        var paths = new List<string>();

        if (kind != ScanTargetKind.FullScan)
        {
            var path = ScanPathBox.Text?.Trim() ?? "";
            if (string.IsNullOrWhiteSpace(path))
            {
                MessageBox.Show("请先选择扫描目标路径。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (kind == ScanTargetKind.File && !File.Exists(path))
            {
                MessageBox.Show("目标文件不存在。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (kind == ScanTargetKind.Directory && !Directory.Exists(path))
            {
                MessageBox.Show("目标目录不存在。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            paths.Add(path);
        }

        if (!int.TryParse(ThreadBox.Text, out var threadCount))
        {
            threadCount = 4;
        }
        threadCount = Math.Clamp(threadCount, 1, 64);

        if (!int.TryParse(MaxSizeBox.Text, out var maxSizeMb))
        {
            maxSizeMb = 64;
        }
        maxSizeMb = Math.Clamp(maxSizeMb, 1, 2048);

        var request = new ScanRequest
        {
            Kind = kind,
            Paths = paths,
            ThreadCount = threadCount,
            MaxFileSizeBytes = maxSizeMb * 1024L * 1024L
        };

        await ExecuteScanAsync(request);
    }

    /// <summary>把文件/文件夹拖进窗口即扫描（日常"查一下这个文件"的快捷入口）。</summary>
    private async void OnFilesDropped(object sender, System.Windows.DragEventArgs e)
    {
        if (_scanCts is not null || !e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            return;
        }

        if (e.Data.GetData(System.Windows.DataFormats.FileDrop) is not string[] dropped || dropped.Length == 0)
        {
            return;
        }

        var files = dropped.Where(File.Exists).ToList();
        var directories = dropped.Where(Directory.Exists).ToList();
        if (files.Count == 0 && directories.Count == 0)
        {
            return;
        }

        // 单个文件：切到"文件"模式并回填路径，用户能看到将要扫描什么。
        if (files.Count == 1 && directories.Count == 0)
        {
            ScanKindCombo.SelectedIndex = 2;
            ScanPathBox.Text = files[0];
        }
        else if (directories.Count == 1 && files.Count == 0)
        {
            ScanKindCombo.SelectedIndex = 1;
            ScanPathBox.Text = directories[0];
        }

        var paths = files.Concat(directories).ToList();
        await ExecuteScanAsync(new ScanRequest
        {
            Kind = paths.Count == 1 ? (File.Exists(paths[0]) ? ScanTargetKind.File : ScanTargetKind.Directory)
                                    : ScanTargetKind.File,
            Paths = paths,
            ThreadCount = Math.Max(2, Environment.ProcessorCount / 2),
            MaxFileSizeBytes = 64L * 1024 * 1024
        });
    }

    /// <summary>扫描主体：扫描 → 记录 → 更新界面（命令行/拖放/按钮共用）。</summary>
    private async Task ExecuteScanAsync(ScanRequest request)
    {
        if (_scanCts is not null)
        {
            return;
        }

        _detections.Clear();
        ScanProgressBar.Value = 0;
        ScanSummaryText.Text = "扫描中...";
        StatusBarText.Text = "正在扫描...";
        _scanCts = new CancellationTokenSource();
        SetScanningUi(true);

        try
        {
            var result = await _services.Scanner.ScanAsync(request, _scanCts.Token);
            foreach (var detection in result.Detections)
            {
                _detections.Add(detection);
            }

            // 计入个人守护统计（扫描只告警、不自动处置）。
            _services.Guard.RecordScan(result.FilesScanned);
            foreach (var detection in result.Detections)
            {
                _services.Guard.RecordThreat(detection, quarantined: false);
            }

            UpdateGuardStatus();

            var state = result.Canceled ? "已中断" : "完成";
            var summary =
                $"扫描{state}：文件 {result.FilesScanned}，威胁 {result.Detections.Count}，" +
                $"跳过 {result.FilesSkipped}，错误 {result.Errors}，耗时 {result.Duration.TotalSeconds:F1}s";

            // 有路径无法枚举时明确提示，避免“扫描完成”掩盖被跳过的区域。
            if (!result.IsComplete && result.ErrorDetails.Count > 0)
            {
                var sample = string.Join("\n", result.ErrorDetails.Take(5).Select(e => "  " + e.Display));
                var more = result.ErrorDetails.Count > 5 ? $"\n  …共 {result.ErrorDetails.Count} 处" : "";
                summary += "（扫描范围不完整：部分路径无权限或无法访问）";
                MessageBox.Show(
                    $"以下 {result.ErrorDetails.Count} 处路径无法枚举，其中的文件未被扫描：\n\n{sample}{more}",
                    "扫描范围不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            }

            ScanSummaryText.Text = summary;
            StatusBarText.Text = summary;
        }
        catch (OperationCanceledException)
        {
            ScanSummaryText.Text = "扫描已中断";
            StatusBarText.Text = "扫描已中断";
        }
        catch (Exception ex)
        {
            MessageBox.Show("扫描失败：\n" + ex.Message, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _scanCts?.Dispose();
            _scanCts = null;
            SetScanningUi(false);
            RefreshLogs();
        }
    }

    private void StopScan_Click(object sender, RoutedEventArgs e)
    {
        _scanCts?.Cancel();
    }

    private void SetScanningUi(bool running)
    {
        StartScanButton.IsEnabled = !running;
        StopScanButton.IsEnabled = running;
        ScanKindCombo.IsEnabled = !running;
        ThreadBox.IsEnabled = !running;
        MaxSizeBox.IsEnabled = !running;

        if (running)
        {
            ScanPathBox.IsEnabled = false;
            BrowseButton.IsEnabled = false;
        }
        else
        {
            ApplyKindUi();
        }
    }

    private void ScanKindCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded && BrowseButton is null)
        {
            return;
        }

        if (_scanCts is null)
        {
            ApplyKindUi();
        }
    }

    private void ApplyKindUi()
    {
        if (ScanKindCombo is null || ScanPathBox is null || BrowseButton is null)
        {
            return;
        }

        var kind = (ScanTargetKind)Math.Max(0, ScanKindCombo.SelectedIndex);
        var isFullScan = kind == ScanTargetKind.FullScan;
        ScanPathBox.IsEnabled = !isFullScan;
        BrowseButton.IsEnabled = !isFullScan;

        if (isFullScan)
        {
            ScanPathBox.Text = "全部固定磁盘（引擎自动枚举）";
        }
        else if (string.IsNullOrWhiteSpace(ScanPathBox.Text) || ScanPathBox.Text.StartsWith("全部固定磁盘"))
        {
            ScanPathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        }
    }

    private void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var kind = (ScanTargetKind)Math.Max(0, ScanKindCombo.SelectedIndex);

        if (kind == ScanTargetKind.File)
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "选择要扫描的文件",
                CheckFileExists = true,
                Multiselect = false
            };
            if (dialog.ShowDialog(this) == true)
            {
                ScanPathBox.Text = dialog.FileName;
            }
            return;
        }

        var folderDialog = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择要扫描的目录",
            Multiselect = false
        };
        if (folderDialog.ShowDialog(this) == true)
        {
            ScanPathBox.Text = folderDialog.FolderName;
        }
    }

    private async void QuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not Detection detection)
        {
            MessageBox.Show("请先在结果列表中选择一条威胁。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            var item = await _services.Quarantine.QuarantineAsync(detection.FilePath, detection);
            _detections.Remove(detection);
            RefreshQuarantine();
            RefreshLogs();
            MessageBox.Show(
                $"已隔离：{detection.FileName}\n威胁：{detection.RuleName}\n隔离 ID：{item.Id}",
                "隔离完成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show("隔离失败：\n" + ex.Message, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ---------------- 隔离区 ----------------

    private void RefreshQuarantine()
    {
        _quarantineItems.Clear();
        foreach (var item in _services.Quarantine.GetItems())
        {
            _quarantineItems.Add(item);
        }

        var active = _quarantineItems.Count(i => i.Status == QuarantineStatus.Quarantined);
        QuarantineStatusText.Text = $"共 {_quarantineItems.Count} 条记录，其中隔离中 {active} 条";
    }

    private void RefreshQuarantine_Click(object sender, RoutedEventArgs e) => RefreshQuarantine();

    private void OpenQuarantineFolder_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_services.Quarantine.QuarantineDirectory);
        Process.Start(new ProcessStartInfo
        {
            FileName = "explorer.exe",
            Arguments = _services.Quarantine.QuarantineDirectory,
            UseShellExecute = true
        });
    }

    private async void RestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineItem item || item.Status != QuarantineStatus.Quarantined)
        {
            MessageBox.Show("请选择一条“已隔离”状态的记录。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (MessageBox.Show($"确定要还原 {item.FileName} 吗？", "还原文件",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            var restored = await _services.Quarantine.RestoreAsync(item.Id);
            RefreshQuarantine();
            RefreshLogs();
            MessageBox.Show(
                restored is null ? "记录不存在或状态不允许还原。" : "已还原到：\n" + restored.RestoredPath,
                "还原结果", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show("还原失败：\n" + ex.Message, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void DeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineItem item || item.Status != QuarantineStatus.Quarantined)
        {
            MessageBox.Show("请选择一条“已隔离”状态的记录。", "AV Framework", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (MessageBox.Show($"将永久删除隔离副本 {item.FileName}，且无法恢复。继续吗？", "永久删除",
                MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        var deleted = await _services.Quarantine.DeleteAsync(item.Id);
        RefreshQuarantine();
        RefreshLogs();
        QuarantineStatusText.Text = deleted ? "已永久删除所选项目" : "删除失败：记录不存在";
    }

    // ---------------- 日志 ----------------

    private void RefreshLogs()
    {
        LogCategory? category = LogCategoryCombo.SelectedIndex switch
        {
            1 => LogCategory.Scan,
            2 => LogCategory.Quarantine,
            3 => LogCategory.RealTime,
            4 => LogCategory.System,
            _ => null
        };

        _logs.Clear();
        foreach (var entry in _services.Logger.Tail(category, 500))
        {
            _logs.Add(entry);
        }
    }

    private void RefreshLogs_Click(object sender, RoutedEventArgs e) => RefreshLogs();

    // ---------------- 实时防护 ----------------

    private void StartRealtime_Click(object sender, RoutedEventArgs e)
    {
        var paths = RealtimePathsBox.Text
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(Directory.Exists)
            .ToList();

        if (paths.Count == 0)
        {
            MessageBox.Show("请至少填写一个存在的监控目录（每行一个）。", "AV Framework",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SubscribeRealtime();

        // 以界面上的“自动隔离”复选框为准，并写回配置，保持界面与配置一致。
        var autoQuarantine = AutoQuarantineCheck.IsChecked == true;

        // 安全保护：目标目录若超出受控演示目录，自动隔离降级为仅告警。
        if (autoQuarantine && paths.Any(p => !_services.RealTime.Settings.IsAutoQuarantineAllowed(p)))
        {
            autoQuarantine = false;
            MessageBox.Show(
                "所选监控目录中包含“受控演示目录”之外的路径。\n\n" +
                "为避免内置演示特征库误伤真实文件，本次启动将只告警、不自动隔离。\n" +
                "如需自动隔离，请把监控目录设为演示目录（默认在数据目录的 demo 子目录下）。",
                "安全提示", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        _services.Settings.AutoQuarantine = autoQuarantine;
        AutoQuarantineCheck2.IsChecked = autoQuarantine;
        _services.Settings.RealTimePaths = paths;
        try
        {
            _services.SaveSettings();
        }
        catch
        {
            // 配置保存失败不应阻止启动防护。
        }

        _services.RealTime.Start(paths, autoQuarantine);
        StartRealtimeButton.IsEnabled = false;
        StopRealtimeButton.IsEnabled = true;
        RealtimeStatusText.Text = $"运行中，监控 {_services.RealTime.WatchedPaths.Count} 个目录" +
                                  (autoQuarantine ? "（自动隔离已开启）" : "");
        StatusBarText.Text = "实时防护运行中";
        UpdateRuntimeInfo();
        RefreshLogs();
    }

    private void StopRealtime_Click(object sender, RoutedEventArgs e)
    {
        StopRealtimeFromTray();
    }

    private void OnRealtimeThreat(object? sender, RealTimeThreatEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            var line = $"{DateTime.Now:HH:mm:ss}  {e.Detection.RuleName}  {e.FilePath}" +
                       (e.Quarantined ? "  [已隔离]" : "  [待处理]");
            _realtimeEvents.Insert(0, line);
            while (_realtimeEvents.Count > 200)
            {
                _realtimeEvents.RemoveAt(_realtimeEvents.Count - 1);
            }

            if (_trayIcon is not null)
            {
                _trayIcon.Text = e.Quarantined
                    ? "AV Framework · 已自动隔离威胁"
                    : "AV Framework · 发现威胁，请处理";
            }

            // 通知策略：是否弹窗由 NotificationCenter 决定（合并/限频/免打扰），
            // 但威胁内容无论如何都会进入上面的列表与日志。
            _services.Guard.RecordThreat(e.Detection, e.Quarantined);
            var decision = _services.Notifications.Decide(e.Detection);
            if (decision.Batch is not null)
            {
                ShowBalloon(decision.Batch);
            }

            RefreshQuarantine();
            RefreshLogs();
            UpdateRuntimeInfo();
            UpdateNotificationState();
        });
    }

    // ---------------- 增强防护（安静模式 / 启发式 / 云查杀） ----------------

    private void LoadEnhancementSettingsIntoUi()
    {
        NotificationVerbosityCombo.SelectedIndex = _services.NotificationOptions.Verbosity switch
        {
            NotificationVerbosity.Silent => 0,
            NotificationVerbosity.Quiet => 1,
            NotificationVerbosity.Normal => 2,
            _ => 3
        };
        SuppressFullScreenCheck.IsChecked = _services.NotificationOptions.SuppressWhenFullScreen;
        MaxNotifyPerHourBox.Text = _services.NotificationOptions.MaxNotificationsPerHour.ToString();

        HeuristicsEnabledCheck.IsChecked = _services.HeuristicOptions.Enabled;
        HeuristicSensitivityCombo.SelectedIndex = _services.HeuristicOptions.Sensitivity switch
        {
            HeuristicSensitivity.Lenient => 0,
            HeuristicSensitivity.Balanced => 1,
            _ => 2
        };
        AutoQuarantineHeuristicsCheck.IsChecked = _services.HeuristicOptions.AllowAutoQuarantine;

        CloudEnabledCheck.IsChecked = _services.CloudOptions.Enabled;
        CloudMinPositivesBox.Text = _services.CloudOptions.MinPositives.ToString();
        CloudAutoQuarantineCheck.IsChecked = _services.CloudOptions.AllowAutoQuarantine;
        // PasswordBox 不会从绑定回显，这里显式填回（仅本机展示）。
        VirusTotalKeyBox.Password = _services.Settings.VirusTotalApiKey;
        MalwareBazaarKeyBox.Password = _services.Settings.MalwareBazaarAuthKey;

        UpdateNotificationState();
    }

    private void UpdateNotificationState()
    {
        NotificationStateText.Text = _services.Notifications.DescribeState();
    }

    private void ApplyEnhancementSettings_Click(object sender, RoutedEventArgs e)
    {
        var settings = _services.Settings;

        settings.NotificationVerbosity =
            (NotificationVerbosity)Math.Clamp(NotificationVerbosityCombo.SelectedIndex, 0, 3);
        settings.SuppressNotificationsFullScreen = SuppressFullScreenCheck.IsChecked == true;
        if (int.TryParse(MaxNotifyPerHourBox.Text.Trim(), out var maxPerHour))
        {
            settings.MaxNotificationsPerHour = maxPerHour;
        }

        settings.HeuristicsEnabled = HeuristicsEnabledCheck.IsChecked == true;
        settings.HeuristicSensitivity = HeuristicSensitivityCombo.SelectedIndex switch
        {
            0 => HeuristicSensitivity.Lenient,
            2 => HeuristicSensitivity.Aggressive,
            _ => HeuristicSensitivity.Balanced
        };
        settings.AutoQuarantineHeuristics = AutoQuarantineHeuristicsCheck.IsChecked == true;

        settings.CloudEnabled = CloudEnabledCheck.IsChecked == true;
        settings.VirusTotalApiKey = VirusTotalKeyBox.Password.Trim();
        settings.MalwareBazaarAuthKey = MalwareBazaarKeyBox.Password.Trim();
        if (int.TryParse(CloudMinPositivesBox.Text.Trim(), out var minPositives))
        {
            settings.CloudMinPositives = minPositives;
        }

        settings.CloudAutoQuarantine = CloudAutoQuarantineCheck.IsChecked == true;

        try
        {
            _services.SaveSettings();
        }
        catch (Exception ex)
        {
            MessageBox.Show("配置保存失败：\n" + ex.Message, "增强防护",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        LoadEnhancementSettingsIntoUi();
        UpdateRuntimeInfo();

        var providerCount = _services.Cloud.Providers.Count;
        CloudStatusText.Text = settings.CloudEnabled
            ? providerCount > 0
                ? $"已保存：云查杀开启，当前 {providerCount} 个云端服务商。"
                : "已保存：云查杀已勾选，但没有任何 API Key，实际不会发起查询。"
            : "已保存：云查杀关闭（不会向外部发送任何信息）。";

        var warning = settings.AutoQuarantineHeuristics
            ? "\n\n注意：已允许自动隔离启发式结论，误报会直接移走文件。除非你清楚在做什么，否则建议关闭。"
            : "";

        MessageBox.Show("增强防护设置已保存并立即生效。" + warning, "增强防护",
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void TestNotification_Click(object sender, RoutedEventArgs e)
    {
        var demo = new Detection
        {
            FilePath = Path.Combine(Path.GetTempPath(), "demo-threat.exe"),
            RuleId = "DEMO.NOTIFY",
            RuleName = "通知演示（不是真实威胁）",
            Severity = ThreatSeverity.High,
            Description = "用于验证托盘通知是否正常显示",
            Engine = "Demo",
            AutoQuarantineAllowed = false
        };

        var decision = _services.Notifications.Decide(demo);
        var batch = decision.Batch ?? new NotificationBatch { Items = new[] { demo } };
        ShowBalloon(batch);
        UpdateNotificationState();
        StatusBarText.Text = "通知测试：" + decision.Reason;
    }

    private async void TestCloud_Click(object sender, RoutedEventArgs e)
    {
        // 空文件的 SHA-256：稳定、无害、云端大概率有记录的测试向量。
        const string emptyFileSha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        if (!_services.CloudOptions.Enabled)
        {
            CloudStatusText.Text = "云查杀未启用：先勾选「启用云查杀」并填写 API Key，再点“保存并应用”。";
            return;
        }

        if (_services.Cloud.Providers.Count == 0)
        {
            CloudStatusText.Text = "没有可用服务商：VirusTotal / MalwareBazaar 的 Key 都为空。";
            return;
        }

        CloudStatusText.Text = "正在查询（只发送哈希，不上传文件内容）…";
        try
        {
            var result = await _services.Cloud.CheckAsync(emptyFileSha256);
            CloudStatusText.Text =
                $"测试完成：{result.Status}｜{result.Message}\n" +
                $"哈希 {emptyFileSha256[..16]}…｜来源 {(result.Sources.Count == 0 ? "无" : string.Join(", ", result.Sources))}｜" +
                $"缓存命中 {(result.FromCache ? "是" : "否")}";
        }
        catch (Exception ex)
        {
            CloudStatusText.Text = "测试失败：" + ex.Message;
        }
    }

    private void StartNotificationTimer()
    {
        _notificationTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
        _notificationTimer.Tick += (_, _) =>
        {
            var batch = _services.Notifications.TryTakeDue();
            if (batch is not null)
            {
                ShowBalloon(batch);
            }

            UpdateNotificationState();

            // 每约 60 秒检查一次安全周报：这是静默模式下唯一允许的打扰。
            if (++_digestTickCounter >= 40)
            {
                _digestTickCounter = 0;
                var digest = _services.Guard.TryEmitDigest();
                if (digest is not null)
                {
                    ShowBalloonText(digest.Title, digest.ShortText);
                    UpdateGuardStatus();
                }
            }
        };
        _notificationTimer.Start();
    }

    private void ShowBalloon(NotificationBatch batch) => ShowBalloonText(batch.Title, batch.Text);

    private void ShowBalloonText(string title, string text)
    {
        if (_trayIcon is null)
        {
            return;
        }

        if (text.Length > 250)
        {
            text = text[..250];
        }

        try
        {
            _trayIcon.ShowBalloonTip(5000, title, text, ToolTipIcon.Warning);
        }
        catch
        {
            // 气泡显示失败不影响检测与隔离。
        }
    }

    // ---------------- 个人静默守护 ----------------

    private void UpdateGuardStatus()
    {
        var mode = _services.Settings.PersonalGuardEnabled ? "个人静默守护（已开启）" : "自定义";
        var paths = _services.Settings.RealTimePaths;
        GuardStatusText.Text =
            $"模式：{mode}｜U 盘监视：{(_services.Settings.MonitorUsb ? "开" : "关")}｜周报周期：每 {_services.Settings.GuardDigestDays} 天\n" +
            _services.Guard.DescribeState() + "\n" +
            $"监控目录：{(paths.Count == 0 ? "未设置" : string.Join("、", paths))}" +
            $"｜右键菜单：{(_services.Shell.IsInstalled() ? "已添加" : "未添加")}";
    }

    private void EnablePersonalGuard_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _services.ApplyPersonalGuardPreset();
        }
        catch (Exception ex)
        {
            MessageBox.Show("应用个人守护预设失败：\n" + ex.Message, "个人静默守护",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        LoadSettingsIntoUi();
        UpdateRuntimeInfo();
        UpdateGuardStatus();

        // 实时防护若已在运行，按新的监控目录重启一次；否则保持原状态。
        if (_services.RealTime.IsRunning)
        {
            _services.RealTime.Start(_services.Settings.RealTimePaths, _services.Settings.AutoQuarantine);
        }

        MessageBox.Show(
            "已开启个人静默守护：\n\n" +
            "· 自动隔离：仅对签名命中 / 云端多引擎共识等高置信结论生效\n" +
            "· 启发式：只告警，不会处置你的文件\n" +
            "· 通知：完全静默，每周只给一份安全报告\n" +
            "· 监控：" + string.Join("、", _services.Settings.RealTimePaths) + "\n" +
            "· U 盘：插入后自动扫描，只告警不处置\n\n" +
            "建议再点一次「导入最新恶意哈希库」，补一层确定性检测。",
            "个人静默守护", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ShowGuardReport_Click(object sender, RoutedEventArgs e)
    {
        MessageBox.Show(_services.Guard.BuildDigest().FullText, "本周安全报告",
            MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void ImportMalwareHashes_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_services.Settings.MalwareBazaarAuthKey))
        {
            MessageBox.Show(
                "需要先配置 abuse.ch Auth-Key：\n\n「增强防护 → 云查杀」里填写 MalwareBazaar Auth-Key 并保存。",
                "导入恶意哈希库", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        StatusBarText.Text = "正在从 MalwareBazaar 拉取最近样本哈希…";
        try
        {
            var summary = await _services.ImportMalwareHashFeedAsync();
            StatusBarText.Text = summary.Message;
            MessageBox.Show(
                (summary.Ok ? "导入完成：\n" : "导入失败：\n") + summary.Message,
                "恶意哈希库", MessageBoxButton.OK,
                summary.Ok ? MessageBoxImage.Information : MessageBoxImage.Warning);

            if (summary.Ok)
            {
                RefreshSignatures();
            }

            UpdateGuardStatus();
        }
        catch (Exception ex)
        {
            StatusBarText.Text = "导入失败";
            MessageBox.Show("导入失败：\n" + ex.Message, "恶意哈希库",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnUsbScanCompleted(object? sender, UsbScanCompletedEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            var line = e.HasThreats
                ? $"{DateTime.Now:HH:mm:ss}  [U 盘] {e.DisplayName}：发现 {e.Threats.Count} 个威胁（仅告警）"
                : $"{DateTime.Now:HH:mm:ss}  [U 盘] {e.DisplayName}：扫描 {e.FilesScanned} 个文件，未发现威胁";
            _realtimeEvents.Insert(0, line);
            while (_realtimeEvents.Count > 200)
            {
                _realtimeEvents.RemoveAt(_realtimeEvents.Count - 1);
            }

            // 静默模式下不弹窗（周报里会体现）；其他模式提示一下。
            if (e.HasThreats && _services.NotificationOptions.Verbosity != NotificationVerbosity.Silent)
            {
                var names = string.Join("、", e.Threats.Take(3).Select(t => t.FileName));
                ShowBalloonText("U 盘发现威胁（仅告警）", e.DisplayName + "\n" + names);
            }

            UpdateGuardStatus();
            RefreshLogs();
            UpdateRuntimeInfo();
        });
    }

    // ---------------- 右键菜单 / 深度分析 / 更新检查 ----------------

    private void UpdateShellMenuButton()
    {
        try
        {
            ShellMenuButton.Content = _services.Shell.IsInstalled() ? "移除右键菜单" : "添加右键菜单";
        }
        catch
        {
            // 读取注册表失败时保持默认文案。
        }
    }

    private void ToggleShellMenu_Click(object sender, RoutedEventArgs e)
    {
        var result = _services.Shell.IsInstalled()
            ? _services.Shell.Uninstall()
            : _services.Shell.Install();
        UpdateShellMenuButton();
        UpdateGuardStatus();
        MessageBox.Show(result.Message, "资源管理器右键菜单", MessageBoxButton.OK,
            result.Ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private async void CheckUpdate_Click(object sender, RoutedEventArgs e)
    {
        StatusBarText.Text = "正在检查更新…";
        var result = await _services.CheckForUpdatesAsync();
        StatusBarText.Text = result.Message;

        if (result.HasUpdate)
        {
            ShowBalloonText("发现新版本 " + result.LatestVersion, result.Message);
            var answer = MessageBox.Show(result.Message + "\n\n是否打开发布页查看更新说明？", "检查更新",
                MessageBoxButton.YesNo, MessageBoxImage.Information);
            if (answer == MessageBoxResult.Yes && !string.IsNullOrWhiteSpace(result.ReleaseUrl))
            {
                OpenUrl(result.ReleaseUrl!);
            }
        }
        else
        {
            MessageBox.Show(result.Message, "检查更新", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    /// <summary>启动时静默检查更新（每天最多一次；不打扰，只有发现新版本才提示）。</summary>
    private async void CheckUpdatesOnStartupAsync()
    {
        if (!_services.Settings.AutoCheckUpdates)
        {
            return;
        }

        try
        {
            var result = await _services.CheckForUpdatesAsync(force: false);
            if (result.HasUpdate)
            {
                ShowBalloonText("发现新版本 " + result.LatestVersion,
                    result.Message + "\n可在「启动与防护 → 检查更新」查看");
                StatusBarText.Text = result.Message;
            }
        }
        catch
        {
            // 更新检查失败不打扰用户。
        }
    }

    private static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
        }
        catch
        {
            // 打不开浏览器时忽略。
        }
    }

    private Detection? SelectedDetection => ScanResultsGrid.SelectedItem as Detection;

    private void AnalyzeSelected_Click(object sender, RoutedEventArgs e)
    {
        var detection = SelectedDetection;
        if (detection is null)
        {
            MessageBox.Show("请先在结果列表中选择一个文件。", "深度分析",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _services.Analysis.IncludeCloud =
            _services.CloudOptions.Enabled && _services.Cloud.Providers.Count > 0;
        var report = _services.Analysis.AnalyzeAsync(detection.FilePath).GetAwaiter().GetResult();
        MessageBox.Show(report.ToText(), "文件深度分析", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void CopyDiagnostics_Click(object sender, RoutedEventArgs e)
    {
        var detection = SelectedDetection;
        if (detection is null)
        {
            MessageBox.Show("请先在结果列表中选择一个文件。", "复制诊断信息",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var text =
            "引擎: " + detection.Engine + "\n" +
            "规则: " + detection.RuleName + " (" + detection.RuleId + ")\n" +
            "级别: " + detection.SeverityText + "\n" +
            "文件: " + detection.FileName + "\n" +
            "路径: " + detection.FilePath + "\n" +
            "SHA-256: " + detection.Sha256 + "\n" +
            "大小: " + detection.SizeText + "\n" +
            "时间: " + detection.DetectedAtText;
        try
        {
            System.Windows.Clipboard.SetText(text);
            StatusBarText.Text = "诊断信息已复制到剪贴板";
        }
        catch
        {
            MessageBox.Show("复制到剪贴板失败。", "复制诊断信息",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>误报放行：加入白名单并立即从当前结果列表移除。</summary>
    private void WhitelistSelected_Click(object sender, RoutedEventArgs e)
    {
        var detection = SelectedDetection;
        if (detection is null)
        {
            MessageBox.Show("请先在结果列表中选择一个文件。", "误报放行",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var answer = MessageBox.Show(
            "确定把以下文件加入白名单（以后不再告警）？\n\n" + detection.FilePath,
            "误报放行", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (answer != MessageBoxResult.Yes)
        {
            return;
        }

        _services.WhitelistPath(detection.FilePath, "用户误报放行");
        _detections.Remove(detection);
        StatusBarText.Text = "已加入白名单：" + detection.FileName;
        RefreshSignatures();
        UpdateGuardStatus();
    }

    // ---------------- 特征库 ----------------

    private void RefreshSignatures()
    {
        _rules.Clear();
        foreach (var rule in _services.Signatures.Rules)
        {
            _rules.Add(rule);
        }

        var db = _services.Signatures.Database;
        if (db is not null)
        {
            var stats = db.GetStatistics();
            SignatureCountText.Text = $"版本 v{db.Info.Version} · " + stats.Describe();
        }
        else
        {
            SignatureCountText.Text = $"共 {_rules.Count} 条规则（启用 {_rules.Count(r => r.Enabled)} 条）";
        }
    }

    // ---------------- 特征库管理 ----------------

    private void ImportSignatures_Click(object sender, RoutedEventArgs e)
    {
        var db = _services.Signatures.Database;
        if (db is null)
        {
            MessageBox.Show("当前特征库实现不支持导入。", "特征库", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择要导入的规则文件（JSON 或 YARA）",
            Filter = "规则文件 (*.json;*.yar;*.yara)|*.json;*.yar;*.yara|JSON (*.json)|*.json|YARA (*.yar;*.yara)|*.yar;*.yara|所有文件 (*.*)|*.*",
            CheckFileExists = true,
            Multiselect = false
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var result = db.ImportFile(dialog.FileName);
            _services.Signatures.Reload();
            RefreshSignatures();
            RefreshLogs();

            var detail = result.Summary;
            if (result.Issues.Count > 0)
            {
                detail += "\n\n问题明细：\n" +
                          string.Join("\n", result.Issues.Take(10).Select(i => i.ToString()));
            }

            MessageBox.Show(detail, "导入结果", MessageBoxButton.OK,
                result.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            MessageBox.Show("导入失败：\n" + ex.Message, "特征库", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportJson_Click(object sender, RoutedEventArgs e) => ExportSignatures(".json");

    private void ExportYara_Click(object sender, RoutedEventArgs e) => ExportSignatures(".yar");

    private void ExportSignatures(string extension)
    {
        var db = _services.Signatures.Database;
        if (db is null)
        {
            MessageBox.Show("当前特征库实现不支持导出。", "特征库", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出特征库",
            Filter = extension == ".yar" ? "YARA (*.yar)|*.yar" : "JSON (*.json)|*.json",
            FileName = extension == ".yar" ? "avframework-rules.yar" : "avframework-rules.json"
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            var content = extension == ".yar" ? db.ExportYara() : db.ExportJson();
            File.WriteAllText(dialog.FileName, content, new System.Text.UTF8Encoding(false));
            MessageBox.Show("已导出：\n" + dialog.FileName, "特征库", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show("导出失败：\n" + ex.Message, "特征库", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OpenSignatureFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var dir = Path.GetDirectoryName(_services.Signatures.FilePath) ?? _services.Paths.Root;
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = "/select,\"" + _services.Signatures.FilePath + "\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show("无法打开目录：\n" + ex.Message, "特征库", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ReloadSignatures_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _services.Signatures.Reload();
            RefreshSignatures();
            UpdateStatusBar();
            StatusBarText.Text = $"特征库已重新加载，共 {_services.Signatures.Rules.Count} 条规则";
            RefreshLogs();
        }
        catch (Exception ex)
        {
            MessageBox.Show("特征库加载失败：\n" + ex.Message, "AV Framework", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ---------------- 其他 ----------------

    private void UpdateStatusBar()
    {
        StatusBarText.Text = $"就绪 · 特征规则 {_services.Signatures.Rules.Count} 条";
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        // 点窗口的 X 时最小化到托盘，保持自动防护持续运行；
        // 真正退出通过托盘菜单“退出”（CloseForReal）或应用关闭流程。
        if (!_closingForReal && _trayIcon is not null)
        {
            e.Cancel = true;
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
            Hide();
            return;
        }

        _scanCts?.Cancel();
        _notificationTimer?.Stop();
        _notificationTimer = null;
        _services.Scanner.ProgressChanged -= OnScanProgress;
        _services.UsbScanCompleted -= OnUsbScanCompleted;
        _services.Guard.Flush();
        if (_realtimeSubscribed)
        {
            _services.RealTime.ThreatDetected -= OnRealtimeThreat;
            _realtimeSubscribed = false;
        }

        _services.RealTime.Stop();

        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        base.OnClosing(e);
    }

    private static string Truncate(string text, int max)
        => text.Length <= max ? text : "..." + text[^Math.Max(0, max - 3)..];
}
