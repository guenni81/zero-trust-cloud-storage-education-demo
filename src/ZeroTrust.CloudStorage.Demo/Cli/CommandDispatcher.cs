using System.Reflection;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Envelope;
using ZeroTrust.CloudStorage.Demo.Crypto.Pq;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Crypto.Ratchet;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Cli;

/// <summary>Minimal CLI command dispatcher for the demo.</summary>
/// <remarks>
/// Keeps command parsing lightweight to focus on crypto and storage behavior.
/// </remarks>
public sealed class CommandDispatcher
{
    private TraceContext _traceContext = new(TraceOptions.Disabled, new NullTraceSink(), string.Empty);
    private UseCaseFactory _useCaseFactory = new(new TraceContext(TraceOptions.Disabled, new NullTraceSink(), string.Empty));
    private static readonly HashSet<string> CreateUserOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "user",
        "name",
        "password"
    };
    private static readonly HashSet<string> InitTenantOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "user",
        "password",
        "chunk-size",
        "block-chunks"
    };
    private static readonly HashSet<string> CreateVaultOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "user",
        "password"
    };
    private static readonly HashSet<string> BackupFileOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "user",
        "password",
        "path",
        "privacy",
        "dop",
        "queue"
    };
    private static readonly HashSet<string> ListSnapshotsOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "user",
        "password",
        "all"
    };
    private static readonly HashSet<string> RestoreOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "snapshot",
        "user",
        "password",
        "out",
        "dop",
        "queue"
    };
    private static readonly HashSet<string> DeleteSnapshotOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "snapshot",
        "user",
        "password"
    };
    private static readonly HashSet<string> ReplayOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "trace-file",
        "correlation",
        "strict",
        "show-secrets",
        "format"
    };
    private static readonly HashSet<string> TenantListUsersOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "user",
        "password"
    };
    private static readonly HashSet<string> TenantAddUserOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "actor",
        "password",
        "user",
        "user-password",
        "role"
    };
    private static readonly HashSet<string> UserListVaultsOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "user",
        "password",
        "actor"
    };
    private static readonly HashSet<string> VaultGrantAccessOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "actor",
        "password",
        "user"
    };
    private static readonly HashSet<string> VaultRevokeAccessOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "vault",
        "user",
        "actor",
        "password"
    };
    private static readonly HashSet<string> DeviceRegisterOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "user",
        "device",
        "password"
    };
    private static readonly HashSet<string> DeviceUnlockOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "device"
    };
    private static readonly HashSet<string> DeviceEnrollCreateOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant",
        "user",
        "device",
        "password"
    };
    private static readonly HashSet<string> DeviceEnrollAcceptOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "package"
    };

    public CommandDispatcher()
    {
    }
    /// <summary>
    /// Dispatches CLI arguments to the appropriate command handler.
    /// </summary>
    /// <remarks>
    /// This keeps user interaction isolated from core use case logic.
    /// </remarks>
    public int Dispatch(string[] args)
    {
        var (context, remainingArgs) = TraceContextFactory.Create(args);
        _traceContext = context;
        _useCaseFactory = new UseCaseFactory(_traceContext);

        args = remainingArgs;
        if (args.Length == 0 || string.Equals(args[0], "help", StringComparison.OrdinalIgnoreCase))
        {
            PrintHelp();
            return 0;
        }

        if (string.Equals(args[0], "version", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine(Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "0.0.0");
            return 0;
        }

        try
        {
            return ExecuteCommand(args);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private int ExecuteCommand(string[] args)
    {
        var command = args[0].ToLowerInvariant();

        switch (command)
        {
            case "device":
                return RunDeviceCommand(args.Skip(1).ToArray());
            case "tenant":
                return RunTenantCommand(args.Skip(1).ToArray());
            case "user":
                return RunUserCommand(args.Skip(1).ToArray());
            case "vault":
                return RunVaultCommand(args.Skip(1).ToArray());
            case "create-user":
                return RunCreateUser(ParseOptions(args.Skip(1), CreateUserOptions));
            case "init-tenant":
                return RunInitTenant(ParseOptions(args.Skip(1), InitTenantOptions));
            case "create-vault":
                return RunCreateVault(ParseOptions(args.Skip(1), CreateVaultOptions));
            case "backup-file":
                return RunBackupFile(ParseOptions(args.Skip(1), BackupFileOptions));
            case "list-snapshots":
                return RunListSnapshots(ParseOptions(args.Skip(1), ListSnapshotsOptions));
            case "restore":
                return RunRestore(ParseOptions(args.Skip(1), RestoreOptions));
            case "delete-snapshot":
                return RunDeleteSnapshot(ParseOptions(args.Skip(1), DeleteSnapshotOptions));
            case "replay":
                return RunReplay(ParseOptions(args.Skip(1), ReplayOptions));
            case "gc":
                return RunGc();
            default:
                Console.WriteLine("Unknown command. Use 'help' to see available commands.");
                return 1;
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("ZeroTrust.CloudStorage.Demo");
        Console.WriteLine("Usage: dotnet run -- [command]");
        Console.WriteLine("Global options (may appear before or after the command):");
        Console.WriteLine("  Trace flags are global and can appear anywhere in the argument list.");
        Console.WriteLine("  --trace");
        Console.WriteLine("  --trace-secrets");
        Console.WriteLine("  --trace-categories <list>");
        Console.WriteLine("  --trace-file <path>");
        Console.WriteLine("  --trace-object-bytes");
        Console.WriteLine("Commands:");
        Console.WriteLine("  help      Show this help.");
        Console.WriteLine("  version   Show version info.");
        Console.WriteLine("  create-user --user <id> --name <display> --password <pwd>");
        Console.WriteLine("  init-tenant --tenant <id> --user <id> --password <pwd> --chunk-size <bytes> --block-chunks <count>");
        Console.WriteLine("  create-vault --tenant <id> --vault <id> --user <id> --password <pwd>");
        Console.WriteLine("  tenant list-users --tenant <id> --user <id> --password <pwd>");
        Console.WriteLine("  tenant add-user --tenant <id> --actor <id> --password <pwd> --user <id> --user-password <pwd> [--role Owner|Admin|Member|ReadOnly]");
        Console.WriteLine("  user list-vaults --tenant <id> --user <id> --password <pwd> [--actor <id>]");
        Console.WriteLine("  vault grant-access --tenant <id> --vault <id> --actor <id> --password <pwd> --user <id>");
        Console.WriteLine("  vault revoke-access --tenant <id> --vault <id> --user <id> --actor <id> --password <pwd>");
        Console.WriteLine("  backup-file --tenant <id> --vault <id> --user <id> --password <pwd> --path <file> [--privacy off|standard|strict] [--dop N] [--queue N]");
        Console.WriteLine("  list-snapshots --tenant <id> --vault <id> --user <id> --password <pwd> [--all]");
        Console.WriteLine("  restore --tenant <id> --vault <id> --snapshot <id> --user <id> --password <pwd> --out <file> [--dop N] [--queue N]");
        Console.WriteLine("  delete-snapshot --tenant <id> --vault <id> --snapshot <id> --user <id> --password <pwd>");
        Console.WriteLine("  replay --trace-file <path> [--correlation <id>] [--strict] [--show-secrets] [--format text|json]");
        Console.WriteLine("  gc   Run the garbage collection stub.");
        Console.WriteLine("  device register --user <id> --device <id> --password <pwd>");
        Console.WriteLine("  device unlock --device <id>");
        Console.WriteLine("  device enroll-create --tenant <id> --user <id> --device <id> --password <pwd>");
        Console.WriteLine("  device enroll-accept --package <file>");
    }

    private static Dictionary<string, string> ParseOptions(IEnumerable<string> args, HashSet<string> allowedKeys)
    {
        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? currentKey = null;

        foreach (var arg in args)
        {
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                var key = arg[2..];
                if (!allowedKeys.Contains(key))
                {
                    throw new ArgumentException($"Unknown option '--{key}'. Use 'help' to see available options.");
                }

                currentKey = key;
                options[currentKey] = string.Empty;
                continue;
            }

            if (currentKey is null)
            {
                throw new ArgumentException($"Unexpected argument '{arg}'.");
            }

            options[currentKey] = arg;
            currentKey = null;
        }

        return options;
    }

    private int RunInitTenant(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var chunkSize = RequireIntOption(options, "chunk-size");
        var blockChunks = RequireIntOption(options, "block-chunks");
        var (uakId, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.InitTenantUseCase(
            CreateMetadataStore(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            UserId = new Domain.UserId(userId),
            UserAccessKeyId = uakId,
            UserAccessKey = uak,
            ChunkSize = chunkSize,
            BlockChunks = blockChunks
        };

        var record = ExecuteTraced(
            "InitTenant",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.UserId,
                req.UserAccessKeyId,
                req.UserAccessKey,
                req.ChunkSize,
                req.BlockChunks,
                ct));

        Console.WriteLine($"Tenant '{record.TenantId}' initialized.");
        return 0;
    }

    private int RunCreateUser(Dictionary<string, string> options)
    {
        var userId = RequireOption(options, "user");
        var displayName = RequireOption(options, "name");
        var password = ResolvePassword(options);

        var useCase = new Application.UseCases.CreateUserUseCase(
            CreateMetadataStore(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            UserId = new Domain.UserId(userId),
            DisplayName = displayName,
            Password = password
        };

        var record = ExecuteTraced(
            "CreateUser",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.UserId,
                req.DisplayName,
                req.Password,
                ct));

        Console.WriteLine($"User '{record.UserId}' created.");
        return 0;
    }

    private int RunCreateVault(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var (_, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.CreateVaultUseCase(
            CreateMetadataStore(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            UserId = new Domain.UserId(userId),
            UserAccessKey = uak
        };

        var record = ExecuteTraced(
            "CreateVault",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.UserId,
                req.UserAccessKey,
                ct));

        Console.WriteLine($"Vault '{record.VaultId}' created for tenant '{record.TenantId}'.");
        return 0;
    }

    private int RunBackupFile(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var path = RequireOption(options, "path");
        var privacy = ParsePrivacyLevel(options);
        var pipelineOptions = BuildPipelineOptions(options);
        var (_, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.BackupFileUseCase(
            CreateMetadataStore(),
            CreateObjectStore(),
            CreateChunkProcessor(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            UserId = new Domain.UserId(userId),
            UserAccessKey = uak,
            Path = path,
            Privacy = privacy,
            PipelineOptions = pipelineOptions
        };

        var snapshot = ExecuteTraced(
            "BackupFile",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.UserId,
                req.UserAccessKey,
                req.Path,
                req.Privacy,
                req.PipelineOptions,
                ct));

        Console.WriteLine($"Snapshot '{snapshot.SnapshotId}' created.");
        return 0;
    }

    private int RunListSnapshots(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var (_, uak) = AuthenticateUser(userId, password);

        var includeDeleted = options.ContainsKey("all");
        var useCase = new Application.UseCases.ListSnapshotsUseCase(CreateMetadataStore(), CreateAead(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            UserId = new Domain.UserId(userId),
            UserAccessKey = uak,
            IncludeDeleted = includeDeleted
        };
        var snapshots = ExecuteTraced(
            "ListSnapshots",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.UserId,
                req.UserAccessKey,
                req.IncludeDeleted,
                ct));

        if (snapshots.Count == 0)
        {
            Console.WriteLine("No snapshots found.");
            return 0;
        }

        var ordered = snapshots.OrderBy(s => s.SnapshotId.Value).ToList();
        var rows = ordered.Select(snapshot => new[]
        {
            snapshot.SnapshotId.Value,
            snapshot.Status.ToString(),
            snapshot.IsCryptoErased ? "true" : "false",
            snapshot.CreatedAtUtc?.ToString("O") ?? "-",
            snapshot.DeletedAtUtc?.ToString("O") ?? "-"
        }).ToList();

        var headers = new[] { "snapshotId", "status", "cryptoErased", "createdAtUtc", "deletedAtUtc" };
        var widths = new int[headers.Length];
        for (var i = 0; i < headers.Length; i++)
        {
            widths[i] = headers[i].Length;
        }

        foreach (var row in rows)
        {
            for (var i = 0; i < row.Length; i++)
            {
                widths[i] = Math.Max(widths[i], row[i].Length);
            }
        }

        Console.WriteLine(string.Join("  ", headers.Select((header, index) => header.PadRight(widths[index]))));
        Console.WriteLine(string.Join("  ", widths.Select(width => new string('-', width))));
        foreach (var row in rows)
        {
            Console.WriteLine(string.Join("  ", row.Select((value, index) => value.PadRight(widths[index]))));
        }

        if (rows.Any(row => string.Equals(row[2], "true", StringComparison.Ordinal)))
        {
            Console.WriteLine("Note: crypto-erased snapshots cannot be restored.");
        }

        return 0;
    }

    private int RunRestore(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var snapshotId = RequireOption(options, "snapshot");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var outputPath = RequireOption(options, "out");
        var pipelineOptions = BuildPipelineOptions(options);
        var (_, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.RestoreSnapshotUseCase(
            CreateMetadataStore(),
            CreateObjectStore(),
            CreateChunkProcessor(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            SnapshotId = new Domain.SnapshotId(snapshotId),
            UserId = new Domain.UserId(userId),
            UserAccessKey = uak,
            OutputPath = outputPath,
            PipelineOptions = pipelineOptions
        };

        ExecuteTraced(
            "RestoreSnapshot",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.SnapshotId,
                req.UserId,
                req.UserAccessKey,
                req.OutputPath,
                req.PipelineOptions,
                ct));

        Console.WriteLine($"Snapshot '{snapshotId}' restored to '{outputPath}'.");
        return 0;
    }

    private int RunDeleteSnapshot(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var snapshotId = RequireOption(options, "snapshot");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        var (_, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.DeleteSnapshotUseCase(CreateMetadataStore(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            SnapshotId = new Domain.SnapshotId(snapshotId),
            UserId = new Domain.UserId(userId),
            UserAccessKey = uak
        };
        ExecuteTraced(
            "DeleteSnapshot",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.SnapshotId,
                req.UserId,
                req.UserAccessKey,
                ct));

        Console.WriteLine($"Snapshot '{snapshotId}' erased.");
        return 0;
    }

    private int RunGc()
    {
        var useCase = new Application.UseCases.GarbageCollectUseCase(_traceContext.Sink);
        ExecuteTraced(
            "GarbageCollect",
            new object(),
            (_, ct) => useCase.ExecuteAsync(ct));
        Console.WriteLine("Garbage collection stub executed.");
        return 0;
    }

    private int RunReplay(Dictionary<string, string> options)
    {
        var traceFile = RequireOption(options, "trace-file");
        options.TryGetValue("correlation", out var correlationId);
        var strict = options.ContainsKey("strict");
        var showSecrets = options.ContainsKey("show-secrets");
        var format = options.TryGetValue("format", out var formatValue) ? formatValue : "text";

        var request = new
        {
            TraceFile = traceFile,
            CorrelationId = string.IsNullOrWhiteSpace(correlationId) ? null : correlationId,
            Strict = strict,
            ShowSecrets = showSecrets
        };
        var engine = new Application.Replay.ReplayEngine();
        var report = ExecuteTraced(
            "Replay",
            request,
            (req, _) => Task.FromResult(engine.Replay(new Application.Replay.ReplayInput(
                req.TraceFile,
                req.CorrelationId,
                req.Strict,
                req.ShowSecrets))));

        var formatter = CreateReplayFormatter(format);
        formatter.Write(new Application.Replay.ReplayInput(
                request.TraceFile,
                request.CorrelationId,
                request.Strict,
                request.ShowSecrets),
            report,
            Console.Out);
        return 0;
    }

    private static HashSet<string> ResolveTenantOptions(string subcommand)
        => subcommand switch
        {
            "list-users" => TenantListUsersOptions,
            "add-user" => TenantAddUserOptions,
            _ => throw new ArgumentException("Unknown tenant subcommand.")
        };

    private int RunTenantCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("Tenant command is required.");
        }

        var subcommand = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1), ResolveTenantOptions(subcommand));

        return subcommand switch
        {
            "list-users" => RunTenantListUsers(options),
            "add-user" => RunTenantAddUser(options),
            _ => throw new ArgumentException("Unknown tenant subcommand.")
        };
    }

    private static HashSet<string> ResolveUserOptions(string subcommand)
        => subcommand switch
        {
            "list-vaults" => UserListVaultsOptions,
            _ => throw new ArgumentException("Unknown user subcommand.")
        };

    private int RunUserCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("User command is required.");
        }

        var subcommand = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1), ResolveUserOptions(subcommand));

        return subcommand switch
        {
            "list-vaults" => RunUserListVaults(options),
            _ => throw new ArgumentException("Unknown user subcommand.")
        };
    }

    private static HashSet<string> ResolveVaultOptions(string subcommand)
        => subcommand switch
        {
            "grant-access" => VaultGrantAccessOptions,
            "revoke-access" => VaultRevokeAccessOptions,
            _ => throw new ArgumentException("Unknown vault subcommand.")
        };

    private int RunVaultCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("Vault command is required.");
        }

        var subcommand = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1), ResolveVaultOptions(subcommand));

        return subcommand switch
        {
            "grant-access" => RunVaultGrantAccess(options),
            "revoke-access" => RunVaultRevokeAccess(options),
            _ => throw new ArgumentException("Unknown vault subcommand.")
        };
    }

    private int RunTenantListUsers(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var userId = RequireOption(options, "user");
        var password = ResolvePassword(options);
        _ = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.ListTenantUsersUseCase(CreateMetadataStore(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            RequestingUserId = new Domain.UserId(userId)
        };
        var users = ExecuteTraced(
            "ListTenantUsers",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.RequestingUserId,
                ct));

        if (users.Count == 0)
        {
            Console.WriteLine("No users found.");
            return 0;
        }

        var rows = users
            .OrderBy(user => user.UserId.Value)
            .Select(user => new[]
            {
                user.UserId.Value,
                user.Role.ToString(),
                user.AddedAtUtc.ToString("O")
            })
            .ToList();

        var headers = new[] { "userId", "role", "createdAtUtc" };
        PrintTable(headers, rows);
        return 0;
    }

    private int RunTenantAddUser(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var actorId = RequireOption(options, "actor");
        var actorPassword = ResolvePassword(options);
        var targetUserId = RequireOption(options, "user");
        var targetPassword = RequireOption(options, "user-password");
        var role = ParseTenantRole(options);

        var (_, actorUak) = AuthenticateUser(actorId, actorPassword);
        var (targetUakId, targetUak) = AuthenticateUser(targetUserId, targetPassword);

        var useCase = new Application.UseCases.AddUserToTenantUseCase(
            CreateMetadataStore(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            ActorId = new Domain.UserId(actorId),
            ActorUak = actorUak,
            TargetUserId = new Domain.UserId(targetUserId),
            TargetUakId = targetUakId,
            TargetUak = targetUak,
            Role = role
        };
        ExecuteTraced(
            "AddUserToTenant",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.ActorId,
                req.ActorUak,
                req.TargetUserId,
                req.TargetUakId,
                req.TargetUak,
                req.Role,
                ct));

        Console.WriteLine($"User '{targetUserId}' added to tenant '{tenantId}' as '{role}'.");
        return 0;
    }

    private int RunUserListVaults(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var userId = RequireOption(options, "user");
        var actorId = options.TryGetValue("actor", out var actorValue) && !string.IsNullOrWhiteSpace(actorValue)
            ? actorValue
            : userId;
        var password = ResolvePassword(options);
        _ = AuthenticateUser(actorId, password);

        var useCase = new Application.UseCases.ListUserVaultsUseCase(CreateMetadataStore(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            UserId = new Domain.UserId(userId),
            RequestingUserId = new Domain.UserId(actorId)
        };
        var vaults = ExecuteTraced(
            "ListUserVaults",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.UserId,
                req.RequestingUserId,
                ct));

        if (vaults.Count == 0)
        {
            Console.WriteLine("No vaults found.");
            return 0;
        }

        var rows = vaults
            .OrderBy(vault => vault.VaultId.Value)
            .Select(vault => new[]
            {
                vault.VaultId.Value,
                vault.Role.ToString(),
                vault.Status.ToString(),
                vault.HasAccess ? "true" : "false"
            })
            .ToList();

        var headers = new[] { "vaultId", "role", "status", "hasAccess" };
        PrintTable(headers, rows);
        return 0;
    }

    private int RunVaultGrantAccess(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var actorId = RequireOption(options, "actor");
        var password = ResolvePassword(options);
        var userId = RequireOption(options, "user");
        var (_, actorUak) = AuthenticateUser(actorId, password);

        var useCase = new Application.UseCases.GrantVaultAccessUseCase(CreateMetadataStore(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            ActorId = new Domain.UserId(actorId),
            ActorUak = actorUak,
            TargetUserId = new Domain.UserId(userId)
        };
        ExecuteTraced(
            "GrantVaultAccess",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.ActorId,
                req.ActorUak,
                req.TargetUserId,
                ct));

        Console.WriteLine($"Vault '{vaultId}' access granted to user '{userId}'.");
        return 0;
    }

    private int RunVaultRevokeAccess(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var vaultId = RequireOption(options, "vault");
        var userId = RequireOption(options, "user");
        var actorId = RequireOption(options, "actor");
        var password = ResolvePassword(options);
        _ = AuthenticateUser(actorId, password);

        var useCase = new Application.UseCases.RevokeVaultAccessUseCase(CreateMetadataStore(), _traceContext.Sink);
        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            VaultId = new Domain.VaultId(vaultId),
            TargetUserId = new Domain.UserId(userId),
            ActorId = new Domain.UserId(actorId)
        };
        var revoked = ExecuteTraced(
            "RevokeVaultAccess",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.VaultId,
                req.TargetUserId,
                req.ActorId,
                ct));

        if (revoked)
        {
            Console.WriteLine($"Vault '{vaultId}' access revoked for user '{userId}' in tenant '{tenantId}'.");
        }
        else
        {
            Console.WriteLine($"No vault access existed for user '{userId}' in vault '{vaultId}' for tenant '{tenantId}'.");
        }

        return 0;
    }

    private static HashSet<string> ResolveDeviceOptions(string subcommand)
        => subcommand switch
        {
            "register" => DeviceRegisterOptions,
            "unlock" => DeviceUnlockOptions,
            "enroll-create" => DeviceEnrollCreateOptions,
            "enroll-accept" => DeviceEnrollAcceptOptions,
            _ => throw new ArgumentException("Unknown device subcommand.")
        };

    private int RunDeviceCommand(string[] args)
    {
        if (args.Length == 0)
        {
            throw new ArgumentException("Device command is required.");
        }

        var subcommand = args[0].ToLowerInvariant();
        var options = ParseOptions(args.Skip(1), ResolveDeviceOptions(subcommand));

        return subcommand switch
        {
            "register" => RunDeviceRegister(options),
            "unlock" => RunDeviceUnlock(options),
            "enroll-create" => RunDeviceEnrollCreate(options),
            "enroll-accept" => RunDeviceEnrollAccept(options),
            _ => throw new ArgumentException("Unknown device subcommand.")
        };
    }

    private int RunDeviceRegister(Dictionary<string, string> options)
    {
        var userId = RequireOption(options, "user");
        var deviceId = RequireOption(options, "device");
        var password = ResolvePassword(options);
        var passphrase = ResolvePassphrase();
        var (uakId, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.RegisterDeviceUseCase(
            CreateMetadataStore(),
            CreateDeviceKeyStore(passphrase),
            LocalSecretProtectorFactory.Create(passphrase, _traceContext.Sink),
            _traceContext.Sink);

        var request = new
        {
            UserId = new Domain.UserId(userId),
            DeviceId = new Domain.DeviceId(deviceId),
            UserAccessKeyId = uakId,
            UserAccessKey = uak,
            DeviceName = deviceId
        };
        var record = ExecuteTraced(
            "RegisterDevice",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.UserId,
                req.DeviceId,
                req.UserAccessKeyId,
                req.UserAccessKey,
                req.DeviceName,
                ct));

        Console.WriteLine($"Device '{record.DeviceId}' registered for user '{record.UserId}'.");
        return 0;
    }

    private int RunDeviceUnlock(Dictionary<string, string> options)
    {
        var deviceId = RequireOption(options, "device");
        var passphrase = ResolvePassphrase();

        var useCase = new Application.UseCases.UnlockDeviceUseCase(
            CreateMetadataStore(),
            LocalSecretProtectorFactory.Create(passphrase, _traceContext.Sink),
            _traceContext.Sink);

        var request = new
        {
            DeviceId = new Domain.DeviceId(deviceId)
        };
        ExecuteTraced(
            "UnlockDevice",
            request,
            (req, ct) => useCase.ExecuteAsync(req.DeviceId, ct));
        Console.WriteLine($"Device '{deviceId}' unlocked.");
        return 0;
    }

    private int RunDeviceEnrollCreate(Dictionary<string, string> options)
    {
        var tenantId = RequireOption(options, "tenant");
        var userId = RequireOption(options, "user");
        var deviceId = RequireOption(options, "device");
        var password = ResolvePassword(options);
        var (uakId, uak) = AuthenticateUser(userId, password);

        var useCase = new Application.UseCases.EnrollmentCreateUseCase(
            CreateMetadataStore(),
            CreateHybridEnvelope(),
            CreateAead(),
            _traceContext.Sink);

        var request = new
        {
            TenantId = new Domain.TenantId(tenantId),
            UserId = new Domain.UserId(userId),
            DeviceId = new Domain.DeviceId(deviceId),
            UserAccessKeyId = uakId,
            UserAccessKey = uak
        };
        var package = ExecuteTraced(
            "DeviceEnrollCreate",
            request,
            (req, ct) => useCase.ExecuteAsync(
                req.TenantId,
                req.UserId,
                req.DeviceId,
                req.UserAccessKeyId,
                req.UserAccessKey,
                ct));

        var json = System.Text.Json.JsonSerializer.Serialize(package, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
        var path = Path.Combine("./store/keys/", "enroll", $"enroll_{deviceId}.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, json);

        Console.WriteLine($"Enrollment package written to '{path}'.");
        return 0;
    }

    private int RunDeviceEnrollAccept(Dictionary<string, string> options)
    {
        var packagePath = RequireOption(options, "package");
        var passphrase = ResolvePassphrase();

        var json = File.ReadAllText(packagePath);
        var package = System.Text.Json.JsonSerializer.Deserialize<Crypto.Envelope.EnrollmentPackageRecord>(json);
        if (package is null)
        {
            throw new ArgumentException("Enrollment package could not be parsed.");
        }

        var useCase = new Application.UseCases.EnrollmentAcceptUseCase(
            CreateMetadataStore(),
            CreateDeviceKeyStore(passphrase),
            LocalSecretProtectorFactory.Create(passphrase, _traceContext.Sink),
            new FileEnrollmentReplayCache(),
            CreateHybridEnvelope(),
            CreateAead(),
            _traceContext.Sink);

        ExecuteTraced(
            "DeviceEnrollAccept",
            package,
            (req, ct) => useCase.ExecuteAsync(req, ct));

        Console.WriteLine($"Enrollment package '{package.EnrollmentId}' accepted.");
        return 0;
    }

    private static string RequireOption(Dictionary<string, string> options, string name)
    {
        if (!options.TryGetValue(name, out var value) || string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"Missing required option '--{name}'.");
        }

        return value;
    }

    private static int RequireIntOption(Dictionary<string, string> options, string name)
    {
        var value = RequireOption(options, name);
        if (!int.TryParse(value, out var parsed))
        {
            throw new ArgumentException($"Option '--{name}' must be an integer.");
        }

        return parsed;
    }

    private (string KeyId, byte[] UserAccessKey) AuthenticateUser(string userId, string password)
    {
        var useCase = new Application.UseCases.AuthenticateUserUseCase(
            CreateMetadataStore(),
            CreateAead(),
            _traceContext.Sink);

        return useCase.ExecuteAsync(new Domain.UserId(userId), password, CancellationToken.None).GetAwaiter().GetResult();
    }

    private FileMetadataStore CreateMetadataStore()
        => new(_traceContext.Sink);

    private FileObjectStore CreateObjectStore()
        => new(_traceContext.Sink);

    private IDeviceKeyStore CreateDeviceKeyStore(string passphrase)
        => new FileDeviceKeyStore(LocalSecretProtectorFactory.Create(passphrase, _traceContext.Sink));

    private Application.Abstractions.IChunkProcessor CreateChunkProcessor()
        => new Application.UseCases.ChannelChunkPipeline(CreateAead(), CreateRatchet(), _traceContext.Sink);

    private AesGcmAead CreateAead()
        => new(_traceContext.Sink);

    private IHkdf CreateHkdf()
        => new HkdfSha256(_traceContext.Sink);

    private BlockKeyDerivation CreateRatchet()
        => new(CreateHkdf(), _traceContext.Sink);

    private HybridEnvelope CreateHybridEnvelope()
        => new(new X25519KeyAgreement(_traceContext.Sink), new MlKem768Adapter(_traceContext.Sink), CreateAead(), CreateHkdf(), _traceContext.Sink);

    private static string ResolvePassword(Dictionary<string, string> options)
    {
        if (options.TryGetValue("password", out var value) && !string.IsNullOrWhiteSpace(value))
        {
            return value;
        }

        var env = Environment.GetEnvironmentVariable("ZT_DEMO_PASSWORD");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }

        Console.Write("Password: ");
        var input = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(input))
        {
            throw new ArgumentException("Password must not be empty.");
        }

        return input;
    }

    private static string ResolvePassphrase()
    {
        var env = Environment.GetEnvironmentVariable("ZT_DEMO_PASSPHRASE");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }

        Console.Write("Passphrase: ");
        var input = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(input))
        {
            throw new ArgumentException("Passphrase must not be empty.");
        }

        return input;
    }

    private static ChunkPipelineOptions BuildPipelineOptions(Dictionary<string, string> options)
    {
        var dop = TryGetIntOption(options, "dop");
        var queue = TryGetIntOption(options, "queue");

        if (dop.HasValue || queue.HasValue)
        {
            return new ChunkPipelineOptions(dop ?? 0, queue ?? 0);
        }

        return ChunkPipelineOptions.Default;
    }

    private static int? TryGetIntOption(Dictionary<string, string> options, string name)
    {
        if (!options.TryGetValue(name, out var value) || string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (!int.TryParse(value, out var parsed))
        {
            throw new ArgumentException($"Option '--{name}' must be an integer.");
        }

        return parsed;
    }

    private static Domain.PrivacyLevel ParsePrivacyLevel(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("privacy", out var value) || string.IsNullOrWhiteSpace(value))
        {
            return Domain.PrivacyLevel.Standard;
        }

        return value.ToLowerInvariant() switch
        {
            "off" => Domain.PrivacyLevel.Off,
            "standard" => Domain.PrivacyLevel.Standard,
            "strict" => Domain.PrivacyLevel.Strict,
            _ => throw new ArgumentException("Privacy must be one of: off, standard, strict.")
        };
    }

    private static Domain.TenantRole ParseTenantRole(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("role", out var value) || string.IsNullOrWhiteSpace(value))
        {
            return Domain.TenantRole.Member;
        }

        if (Enum.TryParse<Domain.TenantRole>(value, true, out var role))
        {
            return role;
        }

        throw new ArgumentException("Option '--role' must be one of Owner, Admin, Member, or ReadOnly.");
    }

    private static void PrintTable(string[] headers, List<string[]> rows)
    {
        var widths = new int[headers.Length];
        for (var i = 0; i < headers.Length; i++)
        {
            widths[i] = headers[i].Length;
        }

        foreach (var row in rows)
        {
            for (var i = 0; i < row.Length; i++)
            {
                widths[i] = Math.Max(widths[i], row[i].Length);
            }
        }

        Console.WriteLine(string.Join("  ", headers.Select((header, index) => header.PadRight(widths[index]))));
        Console.WriteLine(string.Join("  ", widths.Select(width => new string('-', width))));
        foreach (var row in rows)
        {
            Console.WriteLine(string.Join("  ", row.Select((value, index) => value.PadRight(widths[index]))));
        }
    }

    private TResponse ExecuteTraced<TRequest, TResponse>(
        string useCaseName,
        TRequest request,
        Func<TRequest, CancellationToken, Task<TResponse>> handler)
    {
        var useCase = _useCaseFactory.Create(useCaseName, new DelegateUseCase<TRequest, TResponse>(handler));
        return useCase.ExecuteAsync(request, CancellationToken.None).GetAwaiter().GetResult();
    }

    private void ExecuteTraced<TRequest>(
        string useCaseName,
        TRequest request,
        Func<TRequest, CancellationToken, Task> handler)
    {
        var useCase = _useCaseFactory.Create(useCaseName, new DelegateUseCase<TRequest, Unit>(async (req, ct) =>
        {
            await handler(req, ct);
            return default;
        }));

        _ = useCase.ExecuteAsync(request, CancellationToken.None).GetAwaiter().GetResult();
    }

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


    private static Application.Replay.Formatting.IReplayFormatter CreateReplayFormatter(string format)
    {
        if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
        {
            return new Application.Replay.Formatting.JsonReplayFormatter();
        }

        if (string.Equals(format, "explain", StringComparison.OrdinalIgnoreCase))
        {
            return new Application.Replay.Formatting.ExplainReplayFormatter();
        }

        return new Application.Replay.Formatting.TextReplayFormatter();
    }
}
