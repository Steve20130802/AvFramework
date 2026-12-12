using System.Text.Json;

namespace AvFramework.Core.Updates;

public sealed class UpdateCheckResult
{
    public bool Ok { get; init; }
    public string Message { get; init; } = "";
    public bool HasUpdate { get; init; }
    public string CurrentVersion { get; init; } = "";
    public string? LatestVersion { get; init; }
    public string? ReleaseUrl { get; init; }
    public string? Notes { get; init; }
}

/// <summary>
/// 检查 GitHub Releases 是否有新版本。
///
/// 设计：不自建更新服务器、不后台静默下载；只查一次 API，把"有新版本 + 下载链接"告诉用户。
/// 这符合本项目的定位——用户可以不知道更新，但不能被偷偷更新。
/// </summary>
public sealed class UpdateChecker
{
    private readonly HttpClient _http;
    private readonly Version _currentVersion;
    private readonly string _owner;
    private readonly string _repo;

    public UpdateChecker(
        HttpClient http,
        Version currentVersion,
        string owner = "Steve20130802",
        string repo = "AvFramework")
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _currentVersion = currentVersion;
        _owner = owner;
        _repo = repo;
    }

    public async Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        var current = _currentVersion.ToString(3);

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"https://api.github.com/repos/{_owner}/{_repo}/releases/latest");
        request.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");
        request.Headers.TryAddWithoutValidation("User-Agent", "AvFramework-UpdateChecker");

        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Failed(current, "查询超时（网络不可用）");
        }
        catch (Exception ex)
        {
            return Failed(current, "网络错误：" + ex.Message);
        }

        using (response)
        {
            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                return Failed(current, "仓库没有已发布的版本");
            }

            if (!response.IsSuccessStatusCode)
            {
                return Failed(current, $"GitHub 返回 HTTP {(int)response.StatusCode}");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                var root = document.RootElement;
                var tag = ReadString(root, "tag_name");
                var url = ReadString(root, "html_url");
                var notes = ReadString(root, "body");
                var prerelease = root.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True;

                if (!TryParseVersion(tag, out var latest))
                {
                    return Failed(current, $"无法解析版本号：{tag}");
                }

                var hasUpdate = latest > _currentVersion && !prerelease;
                var message = hasUpdate
                    ? $"发现新版本 {latest}（当前 {current}）"
                    : prerelease
                        ? $"最新发布是预发布版 {latest}，已忽略"
                        : $"已是最新版本（{current}）";

                return new UpdateCheckResult
                {
                    Ok = true,
                    HasUpdate = hasUpdate,
                    CurrentVersion = current,
                    LatestVersion = latest.ToString(3),
                    ReleaseUrl = url,
                    Notes = notes,
                    Message = message
                };
            }
            catch (JsonException ex)
            {
                return Failed(current, "响应解析失败：" + ex.Message);
            }
        }
    }

    /// <summary>把 "v0.0.7" / "0.0.7" 解析成 Version；无法解析时返回 false。</summary>
    public static bool TryParseVersion(string? tag, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(tag))
        {
            return false;
        }

        var text = tag.Trim().TrimStart('v', 'V');
        var digits = new string(text.TakeWhile(c => char.IsDigit(c) || c == '.').ToArray()).TrimEnd('.');
        if (digits.Length == 0 || !Version.TryParse(digits, out var parsed))
        {
            return false;
        }

        version = parsed;
        return true;
    }

    private static UpdateCheckResult Failed(string current, string message) => new()
    {
        Ok = false,
        CurrentVersion = current,
        Message = message
    };

    private static string ReadString(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? ""
            : "";
}
