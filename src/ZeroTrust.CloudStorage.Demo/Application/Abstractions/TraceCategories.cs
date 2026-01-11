namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Well-known trace categories for diagnostics routing and filtering.
/// </summary>
public static class TraceCategories
{
    public const string Cli = "Cli";
    public const string Crypto = "Crypto";
    public const string Ratchet = "Ratchet";
    public const string Envelope = "Envelope";
    public const string Keys = "Keys";
    public const string Storage = "Storage";
    public const string Manifest = "Manifest";
    public const string Offboarding = "Offboarding";
}
