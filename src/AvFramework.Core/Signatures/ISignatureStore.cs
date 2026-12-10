using AvFramework.Core.Models;

namespace AvFramework.Core.Signatures;

/// <summary>特征库读取接口。后续可替换为本地数据库、云端下发、增量更新等实现。</summary>
public interface ISignatureStore
{
    IReadOnlyList<SignatureRule> Rules { get; }
    string FilePath { get; }

    /// <summary>
    /// 可选的“库级”管理能力（导入导出、白名单、统计、版本）。
    /// 纯只读实现可以返回 null；默认实现即可满足最小接口。
    /// </summary>
    SignatureDatabase? Database => null;

    /// <summary>加载（首次调用时若文件不存在会写入内置示例数据）。</summary>
    void Load();

    /// <summary>重新加载。</summary>
    void Reload();
}
