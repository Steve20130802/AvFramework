using AvFramework.Core.Settings;
using Xunit;

namespace AvFramework.Core.Tests;

/// <summary>
/// 快捷方式管理测试。
/// 用注入的“创建器”替代真实 WScript.Shell，避免在测试机上真的往桌面丢文件；
/// 另有一个真实调用 WScript 的集成测试，写到临时目录后自行清理。
/// </summary>
public class ShortcutManagerTests : IDisposable
{
    private sealed record ShortcutCall(string Dir, string Name, string Target, string Icon);

    private readonly TempWorkspace _ws = new();

    public void Dispose() => _ws.Dispose();

    private ShortcutManager CreateRecording(List<ShortcutCall> calls, bool succeed = true) =>
        new(
            () => _ws.GetPath("desktop"),
            () => _ws.GetPath("startmenu"),
            (dir, name, target, icon) =>
            {
                calls.Add(new ShortcutCall(dir, name, target ?? "", icon));
                return succeed
                    ? ShortcutResult.Ok(Path.Combine(dir, name))
                    : ShortcutResult.Fail("模拟失败");
            });

    [Fact]
    public void CreateOnDesktop_UsesDesktopDirectoryAndStandardName()
    {
        var calls = new List<ShortcutCall>();
        var manager = CreateRecording(calls);
        var target = _ws.GetPath("app.exe");

        var result = manager.CreateOnDesktop(target, _ws.GetPath("app.ico"));

        Assert.True(result.Success);
        var call = Assert.Single(calls);
        Assert.Equal(_ws.GetPath("desktop"), call.Dir);
        Assert.Equal(ShortcutManager.ShortcutFileName, call.Name);
        Assert.Equal(target, call.Target);
    }

    [Fact]
    public void CreateInStartMenu_UsesProgramsDirectory()
    {
        var calls = new List<ShortcutCall>();
        var manager = CreateRecording(calls);

        manager.CreateInStartMenu(_ws.GetPath("app.exe"));

        Assert.Equal(_ws.GetPath("startmenu"), Assert.Single(calls).Dir);
    }

    [Fact]
    public void CreateAll_CreatesBothEntries()
    {
        var calls = new List<ShortcutCall>();
        var manager = CreateRecording(calls);

        var results = manager.CreateAll(_ws.GetPath("app.exe"));

        Assert.Equal(2, results.Count);
        Assert.All(results, r => Assert.True(r.Success));
        Assert.Equal(2, calls.Count);
    }

    [Fact]
    public void CreateAll_WhenCreatorFails_PropagatesFailure()
    {
        var calls = new List<ShortcutCall>();
        var manager = CreateRecording(calls, succeed: false);

        var results = manager.CreateAll(_ws.GetPath("app.exe"));

        Assert.All(results, r => Assert.False(r.Success));
        Assert.All(results, r => Assert.Contains("模拟失败", r.Message));
    }

    [Fact]
    public void ShortcutPath_HasLnkExtension()
    {
        var manager = CreateRecording(new List<ShortcutCall>());

        Assert.EndsWith(".lnk", manager.DesktopShortcutPath);
        Assert.EndsWith(".lnk", manager.StartMenuShortcutPath);
        Assert.Equal("AV Framework.lnk", ShortcutManager.ShortcutFileName);
    }

    /// <summary>真实走 WScript.Shell 的集成测试：写到临时目录，随后清理。</summary>
    [Fact]
    public void CreateWithWScript_ReallyWritesLnkFile()
    {
        var target = _ws.WriteFile("fake-target.exe", "not a real exe, just needs to exist");
        var desktopDir = _ws.GetPath("real-desktop");
        Directory.CreateDirectory(desktopDir);

        var manager = new ShortcutManager(
            () => desktopDir,
            () => desktopDir,
            (dir, name, targetPath, icon) => InvokeRealCreator(dir, name, targetPath, icon));

        var result = manager.CreateOnDesktop(target);

        if (!result.Success)
        {
            // 极少数精简系统没有 WScript.Shell，跳过而不是误报失败。
            Assert.Contains("WScript.Shell", result.Message);
            return;
        }

        Assert.True(File.Exists(result.ShortcutPath));
        Assert.True(new FileInfo(result.ShortcutPath).Length > 0);
    }

    private static ShortcutResult InvokeRealCreator(string dir, string name, string? target, string icon)
    {
        // 直接复用产品实现的真实分支：构造默认创建器不便，这里用反射调用私有静态方法。
        var method = typeof(ShortcutManager).GetMethod(
            "CreateWithWScript",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        Assert.NotNull(method);

        var result = (ShortcutResult)method!.Invoke(null, new object?[] { dir, name, target, icon ?? "" })!;
        return result;
    }
}
