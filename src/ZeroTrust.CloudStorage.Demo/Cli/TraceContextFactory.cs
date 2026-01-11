using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Cli;

/// <summary>
/// Creates a trace context from CLI arguments.
/// </summary>
public static class TraceContextFactory
{
    public static (TraceContext Context, string[] RemainingArgs) Create(string[] args)
    {
        var correlationId = Guid.NewGuid().ToString("N");
        var traceEnabled = false;
        var traceSecrets = false;
        string? categoriesCsv = null;
        string? traceFile = null;
        var recordObjectBytes = false;
        var remaining = new List<string>();

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                remaining.Add(arg);
                continue;
            }

            switch (arg)
            {
                case "--trace":
                    traceEnabled = true;
                    break;
                case "--trace-secrets":
                    traceEnabled = true;
                    traceSecrets = true;
                    break;
                case "--trace-categories":
                    if (i + 1 >= args.Length)
                    {
                        throw new ArgumentException("Missing value for '--trace-categories'.");
                    }

                    categoriesCsv = ReadOptionValue(args, ref i, arg);
                    traceEnabled = true;
                    break;
                case "--trace-file":
                    if (i + 1 >= args.Length)
                    {
                        throw new ArgumentException("Missing value for '--trace-file'.");
                    }

                    traceFile = ReadOptionValue(args, ref i, arg);
                    traceEnabled = true;
                    break;
                case "--trace-object-bytes":
                    recordObjectBytes = true;
                    traceEnabled = true;
                    break;
                default:
                    remaining.Add(arg);
                    if (arg.StartsWith("--trace", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new ArgumentException($"Unknown global option '{arg}'. Use 'help' to see available options.");
                    }
                    break;
            }
        }

        if (!traceEnabled)
        {
            return (new TraceContext(TraceOptions.Disabled, new NullTraceSink(), correlationId), remaining.ToArray());
        }

        var categories = string.IsNullOrWhiteSpace(categoriesCsv)
            ? Array.Empty<string>()
            : categoriesCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (categories.Length > 0 && !categories.Contains(TraceCategories.Cli, StringComparer.OrdinalIgnoreCase))
        {
            categories = categories.Concat(new[] { TraceCategories.Cli }).ToArray();
        }

        var options = new TraceOptions(true, traceSecrets, categories, correlationId, recordObjectBytes);
        var sinks = new List<ITraceSink>
        {
            new ConsoleTraceSink(options)
        };

        if (!string.IsNullOrWhiteSpace(traceFile))
        {
            sinks.Add(new FileTraceSink(options, traceFile));
        }

        ITraceSink sink = sinks.Count == 1
            ? sinks[0]
            : new CompositeTraceSink(sinks, options);

        if (traceSecrets)
        {
            Console.WriteLine("WARNING: Tracing with secrets enabled. Do not use on real data.");
        }

        if (recordObjectBytes)
        {
            Console.WriteLine("WARNING: Object byte tracing enabled. Logs may be very large.");
        }

        return (new TraceContext(options, sink, correlationId), remaining.ToArray());
    }

    private static string ReadOptionValue(string[] args, ref int index, string option)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"Missing value for '{option}'.");
        }

        var value = args[++index];
        if (value.StartsWith("--", StringComparison.Ordinal))
        {
            throw new ArgumentException($"Missing value for '{option}'.");
        }

        return value;
    }
}
