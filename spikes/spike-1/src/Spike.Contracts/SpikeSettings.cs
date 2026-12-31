namespace Spike.Contracts;

public static class SpikeSettings
{
    public static string Env(string name, string? fallback = null) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : fallback ?? throw new InvalidOperationException($"{name} is required.");
}
