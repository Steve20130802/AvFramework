using System.Runtime.InteropServices;

namespace AvFramework.Core.Notifications;

/// <summary>当前是否处于"不要打扰"状态（全屏游戏、演示、锁屏等）。</summary>
public interface IFocusStateProvider
{
    bool IsDoNotDisturb();
}

/// <summary>测试与演示用的固定状态源。</summary>
public sealed class StaticFocusStateProvider : IFocusStateProvider
{
    public bool DoNotDisturb { get; set; }

    public bool IsDoNotDisturb() => DoNotDisturb;
}

/// <summary>
/// 通过 <c>SHQueryUserNotificationState</c> 查询系统当前的"通知适宜度"。
///
/// 这是 Windows 官方给通知弹出方用的接口（也是系统 toast 判断全屏的方式），
/// 不需要注入钩子或读注册表，开销可忽略。
/// </summary>
public sealed class WindowsFocusStateProvider : IFocusStateProvider
{
    private const int QunsNotPresent = 1;
    private const int QunsBusy = 2;
    private const int QunsRunningD3DFullScreen = 3;
    private const int QunsPresentationMode = 4;
    private const int QunsQuietTime = 6;

    public bool IsDoNotDisturb()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            if (SHQueryUserNotificationState(out var state) != 0)
            {
                return false;
            }

            return state is QunsNotPresent or QunsBusy or QunsRunningD3DFullScreen
                or QunsPresentationMode or QunsQuietTime;
        }
        catch
        {
            // 查询失败按"可以打扰"处理，不因为探测失败而丢掉告警。
            return false;
        }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHQueryUserNotificationState(out int state);
}
