using MPAudit.Collector;

const string Usage = """
    mpaudit profile validate <file>            Checks an audit profile.
    mpaudit profile render <file> <producer>   Writes the settings of one service as JSON.
    """;

try
{
    switch (args)
    {
        case ["profile", "validate", var file]:
            var profile = AuditProfile.Load(file);
            Console.WriteLine($"{file} is valid: product {profile.Product} with {string.Join(", ", profile.Producers)}.");
            return 0;
        case ["profile", "render", var file, var producer]:
            Console.WriteLine(AuditProfile.Load(file).SettingsFor(producer));
            return 0;
        case ["--help" or "-h"]:
            Console.WriteLine(Usage);
            return 0;
        default:
            Console.Error.WriteLine(Usage);
            return 2;
    }
}
catch (Exception exception) when (exception is AuditProfileException or ArgumentException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}
