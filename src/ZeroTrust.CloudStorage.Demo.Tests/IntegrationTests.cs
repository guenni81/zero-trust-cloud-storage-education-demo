using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Application.Replay;
using ZeroTrust.CloudStorage.Demo.Application.UseCases;
using ZeroTrust.CloudStorage.Demo.Cli;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Envelope;
using ZeroTrust.CloudStorage.Demo.Crypto.Pq;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Crypto.Ratchet;
using ZeroTrust.CloudStorage.Demo.Domain;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class IntegrationTests
{
    [Fact]
    public async Task BackupAndRestore_RoundTrip_Works()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-it");
        var vaultId = new VaultId("vault-it");
        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-it",
            "Integration User",
            "integration-passphrase");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        var content = TestHelpers.DeterministicBytes(2048, 0x10203040u);
        await File.WriteAllBytesAsync(inputPath, content);

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        await restore.ExecuteAsync(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            userId,
            userAccessKey,
            outputPath,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var restored = await File.ReadAllBytesAsync(outputPath);
        Assert.Equal(content, restored);
    }

    [Fact]
    public async Task DeleteSnapshot_CryptoErasure_BreaksRestore()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-erase");
        var vaultId = new VaultId("vault-erase");
        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-erase",
            "Erase User",
            "erase-passphrase");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        var content = TestHelpers.DeterministicBytes(1024, 0x55667788u);
        await File.WriteAllBytesAsync(inputPath, content);

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var deleteSnapshot = new DeleteSnapshotUseCase(metadataStore, trace);
        await deleteSnapshot.ExecuteAsync(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            userId,
            userAccessKey,
            CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                userId,
                userAccessKey,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });

        Assert.Contains("deleted", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ListSnapshots_Default_HidesDeleted_ButAllShowsTombstone()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-list");
        var vaultId = new VaultId("vault-list");
        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-list",
            "List User",
            "list-passphrase");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var content = TestHelpers.DeterministicBytes(1024, 0x33445566u);
        await File.WriteAllBytesAsync(inputPath, content);

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var deleteSnapshot = new DeleteSnapshotUseCase(metadataStore, trace);
        await deleteSnapshot.ExecuteAsync(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            userId,
            userAccessKey,
            CancellationToken.None);

        var listSnapshots = new ListSnapshotsUseCase(metadataStore, harness.CreateAead(), trace);
        var activeOnly = await listSnapshots.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            includeDeleted: false,
            CancellationToken.None);
        Assert.Empty(activeOnly);

        var allSnapshots = await listSnapshots.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            includeDeleted: true,
            CancellationToken.None);
        var deleted = Assert.Single(allSnapshots);
        Assert.Equal(SnapshotStatus.Deleted, deleted.Status);
        Assert.True(deleted.IsCryptoErased);
    }

    [Fact]
    public async Task Offboarding_RotatesTrk_RemovedUserCannotDecrypt()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-offboard");
        var vaultId = new VaultId("vault-offboard");
        var userId = new UserId("user-offboard");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        var content = TestHelpers.DeterministicBytes(1536, 0x90ABCDEFu);
        await File.WriteAllBytesAsync(inputPath, content);

        var adminPassword = "admin-passphrase";
        var removedPassword = "removed-passphrase";
        var (adminId, adminUakId, adminUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-admin",
            "Admin User",
            adminPassword);
        var (removedId, removedUakId, removedUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            userId.Value,
            "Removed User",
            removedPassword);

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, adminId, adminUakId, adminUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, adminId, adminUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(
            metadataStore,
            harness.CreateAead(),
            trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            adminId,
            adminUak,
            removedId,
            removedUakId,
            removedUak,
            TenantRole.Member,
            CancellationToken.None);

        var grantVault = new GrantVaultAccessUseCase(
            metadataStore,
            trace);
        await grantVault.ExecuteAsync(
            tenantId,
            vaultId,
            adminId,
            adminUak,
            removedId,
            CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            adminId,
            adminUak,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var offboard = new RemoveUserFromTenantUseCase(
            metadataStore,
            harness.CreateAead(),
            trace);
        var remaining = new Dictionary<UserId, RemoveUserFromTenantUseCase.UserAccessKeyMaterial>
        {
            [adminId] = new RemoveUserFromTenantUseCase.UserAccessKeyMaterial(adminUakId, adminUak)
        };
        await offboard.ExecuteAsync(tenantId, removedId, adminId, adminUak, remaining, CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                removedId,
                removedUak,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });
        Assert.Contains("authorized", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TraceAndReplay_Strict_Passes()
    {
        using var temp = new TempDirectory();
        var correlationId = Guid.NewGuid().ToString("N");
        var tracePath = Path.Combine(temp.Path, "trace", "log.jsonl");
        var traceOptions = new TraceOptions(true, true, Array.Empty<string>(), correlationId, true);
        var trace = new FileTraceSink(traceOptions, tracePath);
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-trace");
        var vaultId = new VaultId("vault-trace");
        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-trace",
            "Trace User",
            "trace-passphrase");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var content = TestHelpers.DeterministicBytes(1024, 0x11223344u);
        await File.WriteAllBytesAsync(inputPath, content);

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        _ = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var replay = new ReplayEngine();
        var report = replay.Replay(new ReplayInput(tracePath, correlationId, true, false));

        Assert.NotEmpty(report.ValidationResults);
        Assert.All(report.ValidationResults, result => Assert.True(result.Passed, result.Details));
    }

    [Fact]
    public async Task VaultGrantRequired_ForRestore()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-grants");
        var vaultId = new VaultId("vault-grants");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        await File.WriteAllBytesAsync(inputPath, TestHelpers.DeterministicBytes(1024, 0xABCDEF12u));

        var (adminId, adminUakId, adminUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-admin-grant",
            "Admin Grant User",
            "admin-grant-passphrase");
        var (otherId, otherUakId, otherUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-no-vault",
            "No Vault User",
            "no-vault-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, adminId, adminUakId, adminUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, adminId, adminUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            adminId,
            adminUak,
            otherId,
            otherUakId,
            otherUak,
            TenantRole.Member,
            CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            adminId,
            adminUak,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                otherId,
                otherUak,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });
        Assert.Contains("authorized", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ListTenantUsers_ReturnsExpectedUsers()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var tenantId = new TenantId("tenant-users");

        var (aliceId, aliceUakId, aliceUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "alice-users",
            "Alice Users",
            "alice-users-passphrase");
        var (bobId, bobUakId, bobUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "bob-users",
            "Bob Users",
            "bob-users-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, aliceId, aliceUakId, aliceUak, 512, 4, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            aliceId,
            aliceUak,
            bobId,
            bobUakId,
            bobUak,
            TenantRole.Member,
            CancellationToken.None);

        var listUsers = new ListTenantUsersUseCase(metadataStore, trace);
        var users = await listUsers.ExecuteAsync(tenantId, aliceId, CancellationToken.None);

        Assert.Equal(2, users.Count);
        Assert.Contains(users, user => user.UserId == aliceId && user.Role == TenantRole.Owner);
        Assert.Contains(users, user => user.UserId == bobId && user.Role == TenantRole.Member);
    }

    [Fact]
    public async Task ListUserVaults_ReflectsGrantsAndRevocation()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var tenantId = new TenantId("tenant-vaults");
        var vaultId = new VaultId("vault-vaults");

        var (aliceId, aliceUakId, aliceUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "alice-vaults",
            "Alice Vaults",
            "alice-vaults-passphrase");
        var (bobId, bobUakId, bobUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "bob-vaults",
            "Bob Vaults",
            "bob-vaults-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, aliceId, aliceUakId, aliceUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            aliceId,
            aliceUak,
            bobId,
            bobUakId,
            bobUak,
            TenantRole.Member,
            CancellationToken.None);

        var grantVault = new GrantVaultAccessUseCase(metadataStore, trace);
        await grantVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, bobId, CancellationToken.None);

        var listVaults = new ListUserVaultsUseCase(metadataStore, trace);
        var before = await listVaults.ExecuteAsync(tenantId, bobId, bobId, CancellationToken.None);
        var vault = Assert.Single(before);
        Assert.Equal(vaultId, vault.VaultId);
        Assert.True(vault.HasAccess);

        var revoke = new RevokeVaultAccessUseCase(metadataStore, trace);
        var revoked = await revoke.ExecuteAsync(tenantId, vaultId, bobId, aliceId, CancellationToken.None);
        Assert.True(revoked);

        var after = await listVaults.ExecuteAsync(tenantId, bobId, bobId, CancellationToken.None);
        Assert.Empty(after);
    }

    [Fact]
    public async Task RevokeVaultAccess_PreventsRestore()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-revoke");
        var vaultId = new VaultId("vault-revoke");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        await File.WriteAllBytesAsync(inputPath, TestHelpers.DeterministicBytes(1024, 0x11224488u));

        var (aliceId, aliceUakId, aliceUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "alice-revoke",
            "Alice Revoke",
            "alice-revoke-passphrase");
        var (bobId, bobUakId, bobUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "bob-revoke",
            "Bob Revoke",
            "bob-revoke-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, aliceId, aliceUakId, aliceUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            aliceId,
            aliceUak,
            bobId,
            bobUakId,
            bobUak,
            TenantRole.Member,
            CancellationToken.None);

        var grantVault = new GrantVaultAccessUseCase(metadataStore, trace);
        await grantVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, bobId, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);
        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            aliceId,
            aliceUak,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        await restore.ExecuteAsync(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            bobId,
            bobUak,
            outputPath,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var revoke = new RevokeVaultAccessUseCase(metadataStore, trace);
        await revoke.ExecuteAsync(tenantId, vaultId, bobId, aliceId, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                bobId,
                bobUak,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });
        Assert.Contains("authorized", ex.Message, StringComparison.OrdinalIgnoreCase);

        var listSnapshots = new ListSnapshotsUseCase(metadataStore, harness.CreateAead(), trace);
        await Assert.ThrowsAsync<MetadataNotFoundException>(async () =>
        {
            await listSnapshots.ExecuteAsync(
                tenantId,
                vaultId,
                bobId,
                bobUak,
                includeDeleted: false,
                CancellationToken.None);
        });
    }

    [Fact]
    public async Task Tracing_WhenEnabled_ProducesTraceFile()
    {
        using var temp = new TempDirectory();
        var tracePath = Path.Combine(temp.Path, "trace", "log.jsonl");
        var options = new TraceOptions(true, false, Array.Empty<string>(), "trace-enabled", false);
        var trace = new FileTraceSink(options, tracePath);
        var traceContext = new TraceContext(options, trace, options.CorrelationId);
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var tenantId = new TenantId("tenant-trace-enabled");
        var vaultId = new VaultId("vault-trace-enabled");

        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-trace-enabled",
            "Trace Enabled",
            "trace-enabled-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        var initRequest = new InitTenantRequest(
            tenantId,
            userId,
            userAccessKeyId,
            userAccessKey,
            512,
            4);
        var tracedInit = new TracingUseCaseDecorator<InitTenantRequest, TenantRecord>(
            "InitTenant",
            new DelegateUseCase<InitTenantRequest, TenantRecord>((req, ct) => initTenant.ExecuteAsync(
                req.TenantId,
                req.UserId,
                req.UserAccessKeyId,
                req.UserAccessKey,
                req.ChunkSize,
                req.BlockChunks,
                ct)),
            traceContext);
        await tracedInit.ExecuteAsync(initRequest, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        var vaultRequest = new CreateVaultRequest(
            tenantId,
            vaultId,
            userId,
            userAccessKey);
        var tracedVault = new TracingUseCaseDecorator<CreateVaultRequest, VaultRecord>(
            "CreateVault",
            new DelegateUseCase<CreateVaultRequest, VaultRecord>((req, ct) => createVault.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.UserId,
                req.UserAccessKey,
                ct)),
            traceContext);
        await tracedVault.ExecuteAsync(vaultRequest, CancellationToken.None);

        Assert.True(File.Exists(tracePath));
        var lines = await File.ReadAllLinesAsync(tracePath);
        Assert.NotEmpty(lines);

        var hasCompleted = lines.Any(line =>
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty("eventType", out var eventType)
                   && eventType.GetString() == "CommandCompleted"
                   && doc.RootElement.TryGetProperty("data", out var data)
                   && data.TryGetProperty("success", out var success)
                   && success.GetBoolean();
        });

        Assert.True(hasCompleted, "Expected a CommandCompleted event for a successful command.");
    }

    [Fact]
    public async Task Tracing_WhenDisabled_ProducesNoTraceFile()
    {
        using var temp = new TempDirectory();
        var tracePath = Path.Combine(temp.Path, "trace", "log.jsonl");
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var tenantId = new TenantId("tenant-trace-disabled");
        var vaultId = new VaultId("vault-trace-disabled");

        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-trace-disabled",
            "Trace Disabled",
            "trace-disabled-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        Assert.False(File.Exists(tracePath));
    }

    [Fact]
    public async Task Tracing_WithSecrets_WritesWarningAndSecretEvents()
    {
        using var temp = new TempDirectory();
        var tracePath = Path.Combine(temp.Path, "trace", "log.jsonl");
        var originalOut = Console.Out;
        var output = new StringWriter();

        TraceContext context;
        try
        {
            Console.SetOut(output);
            (context, _) = TraceContextFactory.Create(new[]
            {
                "--trace-secrets",
                "--trace-file",
                tracePath,
                "init-tenant"
            });
        }
        finally
        {
            Console.SetOut(originalOut);
        }

        var warning = output.ToString();
        Assert.Contains("WARNING: Tracing with secrets enabled. Do not use on real data.", warning, StringComparison.OrdinalIgnoreCase);

        var trace = context.Sink;
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var tenantId = new TenantId("tenant-trace-secrets");
        var vaultId = new VaultId("vault-trace-secrets");

        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-trace-secrets",
            "Trace Secrets",
            "trace-secrets-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        Assert.True(File.Exists(tracePath));
        var lines = await File.ReadAllLinesAsync(tracePath);
        Assert.NotEmpty(lines);

        var hasSecrets = lines.Any(line =>
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty("data", out var data)
                   && data.TryGetProperty("secrets", out _);
        });

        Assert.True(hasSecrets, "Expected trace output to include secret data when tracing secrets is enabled.");
    }

    [Fact]
    public async Task Tracing_CommandFailure_RecordsCommandCompletedWithError()
    {
        using var temp = new TempDirectory();
        var tracePath = Path.Combine(temp.Path, "trace", "log.jsonl");
        var options = new TraceOptions(true, false, Array.Empty<string>(), "trace-failure", false);
        var trace = new FileTraceSink(options, tracePath);
        var traceContext = new TraceContext(options, trace, options.CorrelationId);
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-trace-failure");
        var vaultId = new VaultId("vault-trace-failure");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        await File.WriteAllBytesAsync(inputPath, TestHelpers.DeterministicBytes(512, 0x12345678u));

        var (userId, userAccessKeyId, userAccessKey) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-trace-failure",
            "Trace Failure",
            "trace-failure-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, userId, userAccessKeyId, userAccessKey, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, userId, userAccessKey, CancellationToken.None);

        var backup = new BackupFileUseCase(metadataStore, objectStore, chunkProcessor, harness.CreateAead(), trace);
        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            userId,
            userAccessKey,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var deleteSnapshot = new DeleteSnapshotUseCase(metadataStore, trace);
        await deleteSnapshot.ExecuteAsync(tenantId, vaultId, snapshot.SnapshotId, userId, userAccessKey, CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(metadataStore, objectStore, chunkProcessor, harness.CreateAead(), trace);
        var restoreRequest = new RestoreSnapshotRequest(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            userId,
            userAccessKey,
            outputPath,
            new ChunkPipelineOptions(1, 1));
        var tracedRestore = new TracingUseCaseDecorator<RestoreSnapshotRequest, Unit>(
            "RestoreSnapshot",
            new DelegateUseCase<RestoreSnapshotRequest, Unit>(async (req, ct) =>
            {
                await restore.ExecuteAsync(
                    req.TenantId,
                    req.VaultId,
                    req.SnapshotId,
                    req.UserId,
                    req.UserAccessKey,
                    req.OutputPath,
                    req.PipelineOptions,
                    ct);
                return default;
            }),
            traceContext);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await tracedRestore.ExecuteAsync(restoreRequest, CancellationToken.None);
        });

        var lines = await File.ReadAllLinesAsync(tracePath);
        var hasFailure = lines.Any(line =>
        {
            using var doc = JsonDocument.Parse(line);
            if (!doc.RootElement.TryGetProperty("eventType", out var eventType))
            {
                return false;
            }

            if (!string.Equals(eventType.GetString(), "CommandCompleted", StringComparison.Ordinal))
            {
                return false;
            }

            if (!doc.RootElement.TryGetProperty("data", out var data))
            {
                return false;
            }

            return data.TryGetProperty("success", out var success)
                   && !success.GetBoolean()
                   && data.TryGetProperty("exceptionType", out _);
        });

        Assert.True(hasFailure, "Expected CommandCompleted event with failure details.");
    }

    [Fact]
    public void GlobalTraceFlags_WorkBeforeOrAfterCommand()
    {
        using var temp = new TempDirectory();
        var previousDirectory = Directory.GetCurrentDirectory();
        Directory.SetCurrentDirectory(temp.Path);

        try
        {
            var dispatcher = new CommandDispatcher();
            var inputPath = Path.Combine(temp.Path, "input.txt");
            File.WriteAllBytes(inputPath, TestHelpers.DeterministicBytes(256, 0x11223344u));

            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "create-user", "--user", "alice", "--name", "Alice", "--password", "test-pass"
            }));
            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "init-tenant", "--tenant", "t1", "--user", "alice", "--password", "test-pass", "--chunk-size", "512", "--block-chunks", "4"
            }));
            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "create-vault", "--tenant", "t1", "--vault", "v1", "--user", "alice", "--password", "test-pass"
            }));
            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "backup-file", "--tenant", "t1", "--vault", "v1", "--user", "alice", "--password", "test-pass", "--path", inputPath
            }));

            var traceFileBefore = Path.Combine(temp.Path, "trace-before.jsonl");
            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "--trace",
                "--trace-secrets",
                "--trace-file",
                traceFileBefore,
                "list-snapshots",
                "--tenant",
                "t1",
                "--vault",
                "v1",
                "--user",
                "alice",
                "--password",
                "test-pass"
            }));

            Assert.True(File.Exists(traceFileBefore));
            Assert.True(new FileInfo(traceFileBefore).Length > 0);

            var traceFileAfter = Path.Combine(temp.Path, "trace-after.jsonl");
            Assert.Equal(0, dispatcher.Dispatch(new[]
            {
                "list-snapshots",
                "--tenant",
                "t1",
                "--vault",
                "v1",
                "--user",
                "alice",
                "--password",
                "test-pass",
                "--trace",
                "--trace-secrets",
                "--trace-file",
                traceFileAfter
            }));

            Assert.True(File.Exists(traceFileAfter));
            Assert.True(new FileInfo(traceFileAfter).Length > 0);
        }
        finally
        {
            Directory.SetCurrentDirectory(previousDirectory);
        }
    }

    [Fact]
    public async Task Offboarding_RemovesRestoreAccess_ForBob()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-bob");
        var vaultId = new VaultId("vault-bob");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        await File.WriteAllBytesAsync(inputPath, TestHelpers.DeterministicBytes(1024, 0x44556677u));

        var (aliceId, aliceUakId, aliceUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "alice",
            "Alice",
            "alice-passphrase");
        var (bobId, bobUakId, bobUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "bob",
            "Bob",
            "bob-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, aliceId, aliceUakId, aliceUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            aliceId,
            aliceUak,
            bobId,
            bobUakId,
            bobUak,
            TenantRole.Member,
            CancellationToken.None);

        var grantVault = new GrantVaultAccessUseCase(metadataStore, trace);
        await grantVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, bobId, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);
        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            aliceId,
            aliceUak,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        await restore.ExecuteAsync(
            tenantId,
            vaultId,
            snapshot.SnapshotId,
            bobId,
            bobUak,
            outputPath,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var offboard = new RemoveUserFromTenantUseCase(metadataStore, harness.CreateAead(), trace);
        var remaining = new Dictionary<UserId, RemoveUserFromTenantUseCase.UserAccessKeyMaterial>
        {
            [aliceId] = new RemoveUserFromTenantUseCase.UserAccessKeyMaterial(aliceUakId, aliceUak)
        };
        await offboard.ExecuteAsync(tenantId, bobId, aliceId, aliceUak, remaining, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                bobId,
                bobUak,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });
        Assert.Contains("authorized", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeviceEnrollment_Works()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var passphrase = "device-passphrase";
        var deviceKeysPath = Path.Combine(temp.Path, "device-keys");
        var protector = LocalSecretProtectorFactory.Create(passphrase, trace);
        var deviceKeyStore = new FileDeviceKeyStore(protector, deviceKeysPath);

        var (userId, uakId, uak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "user-enroll",
            "Enroll User",
            "enroll-passphrase");
        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(new TenantId("tenant-enroll"), userId, uakId, uak, 512, 4, CancellationToken.None);

        var register = new RegisterDeviceUseCase(
            metadataStore,
            deviceKeyStore,
            protector,
            trace);
        var deviceId = new DeviceId("device-enroll");
        _ = await register.ExecuteAsync(
            userId,
            deviceId,
            uakId,
            uak,
            "Enroll Device",
            CancellationToken.None);

        var enrollCreate = new EnrollmentCreateUseCase(
            metadataStore,
            new HybridEnvelope(new X25519KeyAgreement(trace), new MlKem768Adapter(trace), harness.CreateAead(), new HkdfSha256(trace), trace),
            harness.CreateAead(),
            trace);
        var package = await enrollCreate.ExecuteAsync(
            new TenantId("tenant-enroll"),
            userId,
            deviceId,
            uakId,
            uak,
            CancellationToken.None);

        var enrollAccept = new EnrollmentAcceptUseCase(
            metadataStore,
            deviceKeyStore,
            protector,
            new FileEnrollmentReplayCache(deviceKeysPath),
            new HybridEnvelope(new X25519KeyAgreement(trace), new MlKem768Adapter(trace), harness.CreateAead(), new HkdfSha256(trace), trace),
            harness.CreateAead(),
            trace);
        await enrollAccept.ExecuteAsync(package, CancellationToken.None);

        var unlock = new UnlockDeviceUseCase(metadataStore, protector, trace);
        var unlocked = await unlock.ExecuteAsync(deviceId, CancellationToken.None);
        Assert.Equal(uak, unlocked);
    }

    [Fact]
    public async Task DeviceWithoutGrant_CannotRestore_AfterOffboarding()
    {
        using var temp = new TempDirectory();
        var trace = new NullTraceSink();
        var harness = new DemoTestHarness(temp.Path, trace);

        var metadataStore = harness.CreateMetadataStore();
        var objectStore = harness.CreateObjectStore();
        var chunkProcessor = harness.CreateChunkProcessor();

        var tenantId = new TenantId("tenant-device-offboard");
        var vaultId = new VaultId("vault-device-offboard");
        var inputPath = Path.Combine(temp.Path, "input.txt");
        var outputPath = Path.Combine(temp.Path, "output.txt");
        await File.WriteAllBytesAsync(inputPath, TestHelpers.DeterministicBytes(1024, 0x55667799u));

        var (aliceId, aliceUakId, aliceUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "alice-device",
            "Alice Device",
            "alice-device-passphrase");
        var (bobId, bobUakId, bobUak) = await CreateUserAndAuthenticateAsync(
            metadataStore,
            harness.CreateAead(),
            trace,
            "bob-device",
            "Bob Device",
            "bob-device-passphrase");

        var initTenant = new InitTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await initTenant.ExecuteAsync(tenantId, aliceId, aliceUakId, aliceUak, 512, 4, CancellationToken.None);

        var createVault = new CreateVaultUseCase(metadataStore, harness.CreateAead(), trace);
        await createVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, CancellationToken.None);

        var addUserToTenant = new AddUserToTenantUseCase(metadataStore, harness.CreateAead(), trace);
        await addUserToTenant.ExecuteAsync(
            tenantId,
            aliceId,
            aliceUak,
            bobId,
            bobUakId,
            bobUak,
            TenantRole.Member,
            CancellationToken.None);

        var grantVault = new GrantVaultAccessUseCase(metadataStore, trace);
        await grantVault.ExecuteAsync(tenantId, vaultId, aliceId, aliceUak, bobId, CancellationToken.None);

        var backup = new BackupFileUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);
        var snapshot = await backup.ExecuteAsync(
            tenantId,
            vaultId,
            aliceId,
            aliceUak,
            inputPath,
            PrivacyLevel.Standard,
            new ChunkPipelineOptions(1, 1),
            CancellationToken.None);

        var passphrase = "bob-device-pass";
        var deviceKeysPath = Path.Combine(temp.Path, "bob-device-keys");
        var protector = LocalSecretProtectorFactory.Create(passphrase, trace);
        var deviceKeyStore = new FileDeviceKeyStore(protector, deviceKeysPath);
        var register = new RegisterDeviceUseCase(metadataStore, deviceKeyStore, protector, trace);
        var deviceId = new DeviceId("bob-device-1");
        _ = await register.ExecuteAsync(
            bobId,
            deviceId,
            bobUakId,
            bobUak,
            "Bob Device",
            CancellationToken.None);

        var unlock = new UnlockDeviceUseCase(metadataStore, protector, trace);
        var deviceUak = await unlock.ExecuteAsync(deviceId, CancellationToken.None);

        var offboard = new RemoveUserFromTenantUseCase(metadataStore, harness.CreateAead(), trace);
        var remaining = new Dictionary<UserId, RemoveUserFromTenantUseCase.UserAccessKeyMaterial>
        {
            [aliceId] = new RemoveUserFromTenantUseCase.UserAccessKeyMaterial(aliceUakId, aliceUak)
        };
        await offboard.ExecuteAsync(tenantId, bobId, aliceId, aliceUak, remaining, CancellationToken.None);

        var restore = new RestoreSnapshotUseCase(
            metadataStore,
            objectStore,
            chunkProcessor,
            harness.CreateAead(),
            trace);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await restore.ExecuteAsync(
                tenantId,
                vaultId,
                snapshot.SnapshotId,
                bobId,
                deviceUak,
                outputPath,
                new ChunkPipelineOptions(1, 1),
                CancellationToken.None);
        });
        Assert.Contains("authorized", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class DemoTestHarness
    {
        internal DemoTestHarness(string rootPath, ITraceSink trace)
        {
            RootPath = rootPath;
            Trace = trace;
            MetaPath = Path.Combine(rootPath, "meta");
            ObjectPath = Path.Combine(rootPath, "objects");
            KeysPath = Path.Combine(rootPath, "keys");
        }

        internal string RootPath { get; }
        internal string MetaPath { get; }
        internal string ObjectPath { get; }
        internal string KeysPath { get; }
        internal ITraceSink Trace { get; }

        internal FileMetadataStore CreateMetadataStore()
            => new(Trace, MetaPath);

        internal FileObjectStore CreateObjectStore()
            => new(Trace, ObjectPath);

        internal ChannelChunkPipeline CreateChunkProcessor()
            => new(new AesGcmAead(Trace), new BlockKeyDerivation(new HkdfSha256(Trace), Trace), Trace);

        internal AesGcmAead CreateAead()
            => new(Trace);
    }

    private sealed record InitTenantRequest(
        TenantId TenantId,
        UserId UserId,
        string UserAccessKeyId,
        byte[] UserAccessKey,
        int ChunkSize,
        int BlockChunks);

    private sealed record CreateVaultRequest(
        TenantId TenantId,
        VaultId VaultId,
        UserId UserId,
        byte[] UserAccessKey);

    private sealed record RestoreSnapshotRequest(
        TenantId TenantId,
        VaultId VaultId,
        SnapshotId SnapshotId,
        UserId UserId,
        byte[] UserAccessKey,
        string OutputPath,
        ChunkPipelineOptions PipelineOptions);

    private sealed class DelegateUseCase<TRequest, TResponse> : IUseCase<TRequest, TResponse>
    {
        private readonly Func<TRequest, CancellationToken, Task<TResponse>> _handler;

        public DelegateUseCase(Func<TRequest, CancellationToken, Task<TResponse>> handler)
        {
            _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        }

        public Task<TResponse> ExecuteAsync(TRequest request, CancellationToken cancellationToken)
            => _handler(request, cancellationToken);
    }

    private static async Task<(UserId UserId, string UakId, byte[] Uak)> CreateUserAndAuthenticateAsync(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace,
        string userId,
        string displayName,
        string password)
    {
        var id = new UserId(userId);
        var createUser = new CreateUserUseCase(metadataStore, aead, trace);
        await createUser.ExecuteAsync(id, displayName, password, CancellationToken.None);

        var authenticate = new AuthenticateUserUseCase(metadataStore, aead, trace);
        var (uakId, uak) = await authenticate.ExecuteAsync(id, password, CancellationToken.None);
        return (id, uakId, uak);
    }
}
