using Kusto.Language;

if (args.Length != 1)
{
    Console.WriteLine(
        "Usage: KqlValidator <directory-containing-kql-files>");
    return 2;
}

string targetDirectory = Path.GetFullPath(args[0]);

if (!Directory.Exists(targetDirectory))
{
    Console.WriteLine($"[ERROR] Directory not found: {targetDirectory}");
    return 2;
}

var queryFiles = Directory.GetFiles(
    targetDirectory,
    "*.kql",
    SearchOption.AllDirectories);

Console.WriteLine("=================================================");
Console.WriteLine("WIPRO MDR - KQL SYNTAX VALIDATOR");
Console.WriteLine("=================================================");

if (queryFiles.Length == 0)
{
    Console.WriteLine("[ERROR] No .kql files found.");
    return 1;
}

int errorCount = 0;
int warningCount = 0;

foreach (string file in queryFiles)
{
    string relativePath = Path.GetRelativePath(
        Directory.GetCurrentDirectory(), file);

    Console.WriteLine($"\n[INFO] Validating: {relativePath}");

    try
    {
        string query = File.ReadAllText(file);

        if (string.IsNullOrWhiteSpace(query))
        {
            Console.WriteLine("[ERROR] Query file is empty.");
            errorCount++;
            continue;
        }

        // Parse KQL using Microsoft's official Kusto parser.
        // This performs syntax parsing, not workspace schema analysis.
        var parsedQuery = KustoCode.Parse(query);

        var diagnostics = parsedQuery.GetDiagnostics();

        bool fileHasErrors = false;

        foreach (var diagnostic in diagnostics)
        {
            string severity = diagnostic.Severity.ToString();

            if (severity.Equals(
                "Error", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"[ERROR] {diagnostic}");
                errorCount++;
                fileHasErrors = true;
            }
            else if (severity.Equals(
                "Warning", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"[WARNING] {diagnostic}");
                warningCount++;
            }
        }

        if (!fileHasErrors)
        {
            Console.WriteLine("[PASS] KQL syntax validation passed.");
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[ERROR] Unable to validate query: {ex.Message}");
        errorCount++;
    }
}

Console.WriteLine("\n=================================================");
Console.WriteLine("KQL VALIDATION SUMMARY");
Console.WriteLine("=================================================");
Console.WriteLine($"Query files : {queryFiles.Length}");
Console.WriteLine($"Errors      : {errorCount}");
Console.WriteLine($"Warnings    : {warningCount}");
Console.WriteLine("=================================================");

if (errorCount > 0)
{
    Console.WriteLine("[FAIL] KQL VALIDATION FAILED.");
    return 1;
}

Console.WriteLine("[PASS] KQL VALIDATION SUCCESSFUL.");
return 0;
