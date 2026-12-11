using System.Net;
using System.Text.Json;

namespace AvFramework.Core.Cloud;

/// <summary>
/// VirusTotal v3 按哈希查询。
///
/// 选择它的原因：VT 聚合了 70+ 引擎，**其中包含 360、腾讯、火绒等国内引擎**。
/// 这就是本项目能"借到 360 的判定结果"的唯一合法途径——360 没有公开的云查杀 API，
/// 与其伪造一个"360 引擎"，不如用多引擎投票得到同等信息量的结论。
///
/// 隐私边界：只发送 SHA-256，不发送文件内容，也不发送文件名/路径。
/// </summary>
public sealed class VirusTotalProvider : ICloudReputationProvider
{
    private readonly HttpClient _http;
    private readonly string _apiKey;

    public VirusTotalProvider(HttpClient http, string apiKey)
    {
        _http = http ?? throw new ArgumentNullException(nameof(http));
        _apiKey = apiKey ?? "";
    }

    public string Name => "VirusTotal";

    public async Task<ProviderVerdict> QueryAsync(string sha256, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(_apiKey))
        {
            return new ProviderVerdict { Provider = Name, Error = "未配置 VirusTotal API Key" };
        }

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"https://www.virustotal.com/api/v3/files/{Uri.EscapeDataString(sha256)}");
        request.Headers.TryAddWithoutValidation("x-apikey", _apiKey);

        using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return new ProviderVerdict { Provider = Name, Found = false };
        }

        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return new ProviderVerdict { Provider = Name, Error = "VirusTotal API Key 无效或额度受限" };
        }

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            return new ProviderVerdict { Provider = Name, Error = "VirusTotal 限流（公共 Key 每分钟 4 次）" };
        }

        if (!response.IsSuccessStatusCode)
        {
            return new ProviderVerdict { Provider = Name, Error = $"VirusTotal 返回 HTTP {(int)response.StatusCode}" };
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        if (!document.RootElement.TryGetProperty("data", out var data) ||
            !data.TryGetProperty("attributes", out var attributes) ||
            !attributes.TryGetProperty("last_analysis_stats", out var stats))
        {
            return new ProviderVerdict { Provider = Name, Error = "VirusTotal 响应结构异常" };
        }

        var malicious = ReadInt(stats, "malicious");
        var suspicious = ReadInt(stats, "suspicious");
        var harmless = ReadInt(stats, "harmless");
        var undetected = ReadInt(stats, "undetected");

        // 超时/不支持的引擎不计入分母，避免小样本被稀释。
        var total = malicious + suspicious + harmless + undetected;
        var positives = malicious + suspicious;

        string? threatName = null;
        if (attributes.TryGetProperty("popular_threat_classification", out var classification) &&
            classification.TryGetProperty("suggested_threat_label", out var label) &&
            label.ValueKind == JsonValueKind.String)
        {
            threatName = label.GetString();
        }

        return new ProviderVerdict
        {
            Provider = Name,
            Found = true,
            Positives = positives,
            TotalEngines = total,
            ThreatName = threatName
        };
    }

    private static int ReadInt(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;
}
