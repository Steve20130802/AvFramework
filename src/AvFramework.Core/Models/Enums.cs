namespace AvFramework.Core.Models;

/// <summary>威胁等级。</summary>
public enum ThreatSeverity
{
    Low,
    Medium,
    High,
    Critical
}

/// <summary>扫描目标类型。</summary>
public enum ScanTargetKind
{
    FullScan,
    Directory,
    File
}

/// <summary>特征规则类型。</summary>
public enum SignatureKind
{
    Sha256,
    HexPattern,
    TextPattern,
    Regex,

    /// <summary>
    /// YARA 规则（内置子集解析器）。Pattern 存放 YARA 原文，
    /// 支持 strings 段中的文本/十六进制/正则字符串与基础 condition 表达式。
    /// </summary>
    Yara
}

/// <summary>隔离项状态。</summary>
public enum QuarantineStatus
{
    Quarantined,
    Restored,
    Deleted
}

/// <summary>日志分类。</summary>
public enum LogCategory
{
    Scan,
    Quarantine,
    RealTime,
    System,

    /// <summary>云查证（外部服务商查询记录）。</summary>
    Cloud
}
