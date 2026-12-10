namespace AvFramework.Core;

/// <summary>运行期数据目录（特征库、隔离区、日志）。默认在 %LOCALAPPDATA%\AvFrameworkDemo。</summary>
public sealed class AvFrameworkPaths
{
    public string Root { get; }
    public string QuarantineDirectory => Path.Combine(Root, "quarantine");
    public string LogDirectory => Path.Combine(Root, "logs");
    public string SignaturesFile => Path.Combine(Root, "signatures.json");
    public string SettingsFile => Path.Combine(Root, "settings.json");

    public AvFrameworkPaths(string? root = null)
    {
        Root = string.IsNullOrWhiteSpace(root)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AvFrameworkDemo")
            : Path.GetFullPath(root);
    }

    public void EnsureCreated()
    {
        Directory.CreateDirectory(Root);
        Directory.CreateDirectory(QuarantineDirectory);
        Directory.CreateDirectory(LogDirectory);
    }
}
