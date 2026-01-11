using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Grants a user access to a vault.</summary>
/// <remarks>
/// Authorization is server-side; vault keys remain wrapped under the TRK.
/// </remarks>
public sealed class GrantVaultAccessUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the vault grant use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep key wrapping and metadata decoupled.
    /// </remarks>
    public GrantVaultAccessUseCase(
        IMetadataStore metadataStore,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _trace = trace;
    }

    /// <summary>
    /// Grants vault access by creating a vault grant.
    /// </summary>
    /// <remarks>
    /// Vault metadata and wrapped keys are only returned when a grant exists.
    /// </remarks>
    public async Task ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        UserId grantingUserId,
        byte[] grantingUserAccessKey,
        UserId userId,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);

        _ = await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, grantingUserId, cancellationToken);
        await _metadataStore.CreateVaultGrantAsync(new VaultGrant(tenantId, vaultId, userId), cancellationToken);
        _trace.Trace(TraceCategories.Keys, $"Granted vault '{vaultId}' to user '{userId}'.");
    }
}
