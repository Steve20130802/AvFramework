using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>
/// 特征库存储。内部委托给 <see cref="SignatureDatabase"/>，从而获得
/// 版本/白名单/YARA/导入导出等“库”级能力；对外仍保持 <see cref="ISignatureStore"/> 的最小接口。
/// </summary>
public sealed class JsonSignatureStore : ISignatureStore
{
    private readonly SignatureDatabase _database;
    private IReadOnlyList<SignatureRule> _rules = Array.Empty<SignatureRule>();

    public string FilePath => _database.FilePath;

    public IReadOnlyList<SignatureRule> Rules => _rules;

    /// <summary>底层特征库（用于界面/工具的高级操作）。</summary>
    public SignatureDatabase Database => _database;
    public JsonSignatureStore(string filePath)
    {
        _database = new SignatureDatabase(filePath);
        _database.Changed += (_, _) => _rules = _database.Rules;
    }

    public void Load()
    {
        _database.Load();
        _rules = _database.Rules;
    }

    public void Reload() => Load();
}
