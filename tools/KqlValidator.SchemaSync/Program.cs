using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using KqlValidator.SchemaSync;

const string xdrSchemaUrl = "https://xdrinternals.com/FullSchema-latest.json";
const string actionTypesUrl = "https://xdrinternals.com/ActionTypeSchema-latest.json";
const string logAnalyticsEndpoint = "https://api.loganalytics.azure.com/v1";
const string logAnalyticsResource = "https://api.loganalytics.io";
// MicrosoftDocs/defender-docs is no longer public; use the Microsoft Learn Markdown mirror.
const string defenderXdrContentsUrl = "https://api.github.com/repos/merill/defender-docs-mirror/contents/defender-xdr?ref=main";
const int maxConcurrentFetches = 8;
JsonSerializerOptions indentedJsonOptions = new() { WriteIndented = true };

var arguments = ParseArguments(args);
if (arguments.ContainsKey("sentinel-dir") && arguments.ContainsKey("sentinel-workspace-id"))
    throw new ArgumentException("Use either --sentinel-dir or --sentinel-workspace-id.");
if (arguments.ContainsKey("sentinel-only") && !arguments.ContainsKey("sentinel-dir") && !arguments.ContainsKey("sentinel-workspace-id"))
    throw new ArgumentException("--sentinel-only requires --sentinel-dir or --sentinel-workspace-id.");
var outputDirectory = arguments.GetValueOrDefault("out")
    ?? throw new ArgumentException("--out is required");
Directory.CreateDirectory(outputDirectory);

using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
http.DefaultRequestHeaders.UserAgent.ParseAdd("kql-validator-schema-sync/1.0");
var pendingWrites = new List<(string Path, JsonObject Value)>();

// A local input supports reviewing a source PR before its public feed is deployed.
var observationsTask = arguments.TryGetValue("observations-file", out var observationFile)
    ? File.ReadAllTextAsync(observationFile)
    : GetStringWithRetryAsync(http, ColumnObservationNormalizer.SourceUrl);
var observations = ColumnObservationNormalizer.Normalize(await observationsTask);
EnforceDropGuard(Path.Combine(outputDirectory, "column-observations.json"), observations, "observations", 0.8);
pendingWrites.Add((Path.Combine(outputDirectory, "column-observations.json"), observations));

var manifestPath = Path.Combine(outputDirectory, "manifest.json");
if (arguments.ContainsKey("observations-only"))
{
    var manifest = await LoadManifestAsync(manifestPath);
    UpsertManifestSource(manifest, ColumnObservationNormalizer.SourceUrl, observations);
    pendingWrites.Add((manifestPath, manifest));
    await FlushWritesAsync(pendingWrites, indentedJsonOptions);
    return;
}

JsonObject? xdr = null;
JsonObject? actions = null;
JsonObject? relations = null;
JsonObject? officialXdrTables = null;
IReadOnlyList<OfficialXdrTableSource> officialXdrSources = [];

// Cross-platform enrichment refreshes even with --sentinel-only.
var structuresTask = GetStringWithRetryAsync(http, StructuredColumnNormalizer.SourceUrl);
Task<string>? rawXdrTask = null;
Task<string>? rawActionsTask = null;
Task<string>? rawRelationsTask = null;
Task<(JsonObject? Snapshot, IReadOnlyList<OfficialXdrTableSource> Sources, JsonObject? Catalog)>? officialXdrTask = null;
if (!arguments.ContainsKey("sentinel-only"))
{
    rawXdrTask = GetStringWithRetryAsync(http, xdrSchemaUrl);
    rawActionsTask = GetStringWithRetryAsync(http, actionTypesUrl);
    rawRelationsTask = GetStringWithRetryAsync(http, ColumnRelationNormalizer.SourceUrl);
    officialXdrTask = RefreshOfficialXdrTables(
        outputDirectory, http, arguments.ContainsKey("prune-official-xdr-tables"));
}

var structures = StructuredColumnNormalizer.Normalize(await structuresTask);
foreach (var property in new[] { "entries", "combinations", "knownActions" })
    EnforceDropGuard(Path.Combine(outputDirectory, "structured-columns.json"), structures, property, 0.8);
pendingWrites.Add((Path.Combine(outputDirectory, "structured-columns.json"), structures));

if (!arguments.ContainsKey("sentinel-only"))
{
    xdr = XdrSchemaNormalizer.Normalize(await rawXdrTask!);
    actions = NormalizeActions(await rawActionsTask!);
    relations = ColumnRelationNormalizer.Normalize(await rawRelationsTask!);

    EnforceDropGuard(Path.Combine(outputDirectory, "column-relations.json"), relations, "relations", 0.8);
    EnforceDropGuard(Path.Combine(outputDirectory, "xdr.json"), xdr, "tables", 0.8);
    EnforceDropGuard(Path.Combine(outputDirectory, "action-types.json"), actions, "tables", 0.8);
    pendingWrites.Add((Path.Combine(outputDirectory, "xdr.json"), xdr));
    pendingWrites.Add((Path.Combine(outputDirectory, "action-types.json"), actions));
    pendingWrites.Add((Path.Combine(outputDirectory, "column-relations.json"), relations));

    (officialXdrTables, officialXdrSources, var officialXdrCatalog) = await officialXdrTask!;
    if (officialXdrTables is not null)
    {
        EnforceDropGuard(Path.Combine(outputDirectory, "xdr-official-tables.json"), officialXdrTables, "tables", 0.8);
        pendingWrites.Add((Path.Combine(outputDirectory, "xdr-official-tables.json"), officialXdrTables));
    }
    if (officialXdrCatalog is not null)
        pendingWrites.Add((Path.Combine(outputDirectory, "xdr-official-table-sources.json"), officialXdrCatalog));
}

JsonObject? sentinel = null;
string? sentinelManifestSource = null;
if (arguments.TryGetValue("sentinel-dir", out var sentinelDirectory))
{
    sentinel = NormalizeSentinel(sentinelDirectory);
    sentinelManifestSource = "https://github.com/MicrosoftDocs/azure-reference-other";
}
else if (arguments.TryGetValue("sentinel-workspace-id", out var workspaceId))
{
    if (!Guid.TryParse(workspaceId, out _)) throw new ArgumentException("--sentinel-workspace-id must be a workspace GUID.");
    var accessToken = await GetAzureCliAccessToken();
    using var request = new HttpRequestMessage(HttpMethod.Post, $"{logAnalyticsEndpoint}/workspaces/{workspaceId}/metadata")
    {
        Content = new StringContent("{}", Encoding.UTF8, "application/json"),
    };
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
    using var response = await http.SendAsync(request);
    if (!response.IsSuccessStatusCode)
    {
        var requestId = response.Headers.TryGetValues("x-ms-request-id", out var values) ? values.FirstOrDefault() : null;
        throw new HttpRequestException($"Log Analytics metadata request failed with {(int)response.StatusCode} ({response.StatusCode})" +
            (requestId is null ? "." : $"; request ID: {requestId}."));
    }
    sentinel = SentinelMetadataNormalizer.Normalize(
        await response.Content.ReadAsStringAsync(),
        arguments.ContainsKey("include-custom-tables"));
}

if (sentinel is not null)
{
    EnforceDropGuard(Path.Combine(outputDirectory, "sentinel.json"), sentinel, "tables", 0.8);
    pendingWrites.Add((Path.Combine(outputDirectory, "sentinel.json"), sentinel));
}

if (arguments.TryGetValue("asim-dir", out var asimDirectory))
{
    var asim = AsimParserNormalizer.Normalize(asimDirectory);
    pendingWrites.Add((Path.Combine(outputDirectory, "sentinel-native-functions.json"), asim));
}

var finalManifest = await LoadManifestAsync(manifestPath);
UpsertManifestSource(finalManifest, StructuredColumnNormalizer.SourceUrl, structures);
UpsertManifestSource(finalManifest, ColumnObservationNormalizer.SourceUrl, observations);
if (xdr is not null && actions is not null)
{
    UpsertManifestSource(finalManifest, xdrSchemaUrl, xdr);
    UpsertManifestSource(finalManifest, actionTypesUrl, actions);
    UpsertManifestSource(finalManifest, ColumnRelationNormalizer.SourceUrl, relations!);
    if (officialXdrTables is not null)
        foreach (var source in officialXdrSources)
            if (officialXdrTables["tables"]!.AsArray().FirstOrDefault(table => table!["name"]!.GetValue<string>().Equals(source.TableName, StringComparison.OrdinalIgnoreCase)) is JsonObject table)
                UpsertManifestSource(finalManifest, source.DocumentationUrl, table);
}
if (sentinel is not null && sentinelManifestSource is not null)
    UpsertManifestSource(finalManifest, sentinelManifestSource, sentinel);

pendingWrites.Add((manifestPath, finalManifest));
await FlushWritesAsync(pendingWrites, indentedJsonOptions);

static Dictionary<string, string> ParseArguments(string[] values)
{
    HashSet<string> flags = new(StringComparer.OrdinalIgnoreCase)
    {
        "include-custom-tables",
        "observations-only",
        "sentinel-only",
        "prune-official-xdr-tables",
    };
    HashSet<string> valuedOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "out",
        "observations-file",
        "sentinel-dir",
        "sentinel-workspace-id",
        "asim-dir",
    };

    var parsed = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    for (var i = 0; i < values.Length; i++)
    {
        if (!values[i].StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException($"Unexpected argument '{values[i]}'.");
        var name = values[i][2..];
        if (flags.Contains(name))
        {
            parsed[name] = "true";
            continue;
        }
        if (!valuedOptions.Contains(name))
            throw new ArgumentException($"Unknown option '--{name}'.");
        if (i + 1 >= values.Length || values[i + 1].StartsWith("--", StringComparison.Ordinal))
            throw new ArgumentException($"Option '--{name}' requires a value.");
        parsed[name] = values[++i];
    }
    return parsed;
}

static async Task<JsonObject> LoadManifestAsync(string path) =>
    File.Exists(path) ? JsonNode.Parse(await File.ReadAllTextAsync(path))!.AsObject() : new JsonObject();

static void UpsertManifestSource(JsonObject manifest, string url, JsonObject content)
{
    var sources = manifest["sources"] as JsonArray ?? new JsonArray();
    var updated = Source(url, content);
    var replaced = false;
    for (var i = 0; i < sources.Count; i++)
    {
        if (sources[i]?["url"]?.GetValue<string>() != url) continue;
        if (!replaced)
        {
            sources[i] = updated;
            replaced = true;
        }
        else
        {
            sources.RemoveAt(i--);
        }
    }
    if (!replaced)
        sources.Add(updated);
    if (sources.Parent is null) manifest["sources"] = sources;
}

static async Task<string> GetStringWithRetryAsync(HttpClient http, string url, bool attachGitHubToken = false)
{
    const int maxAttempts = 3;
    for (var attempt = 1; ; attempt++)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (attachGitHubToken &&
            Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            uri.Host.Equals("api.github.com", StringComparison.OrdinalIgnoreCase) &&
            Environment.GetEnvironmentVariable("GITHUB_TOKEN") is { Length: > 0 } token)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        try
        {
            using var response = await http.SendAsync(request);
            if (attempt < maxAttempts && IsTransientStatus(response.StatusCode))
            {
                await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt));
                continue;
            }
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadAsStringAsync();
        }
        catch (HttpRequestException) when (attempt < maxAttempts)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt));
        }
        catch (TaskCanceledException) when (attempt < maxAttempts)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt));
        }
    }
}

static bool IsTransientStatus(HttpStatusCode statusCode) =>
    statusCode == HttpStatusCode.TooManyRequests || (int)statusCode >= 500;

static async Task<string> GetAzureCliAccessToken()
{
    var startInfo = new ProcessStartInfo("az")
    {
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
    };
    startInfo.ArgumentList.Add("account");
    startInfo.ArgumentList.Add("get-access-token");
    startInfo.ArgumentList.Add("--resource");
    startInfo.ArgumentList.Add(logAnalyticsResource);
    startInfo.ArgumentList.Add("--query");
    startInfo.ArgumentList.Add("accessToken");
    startInfo.ArgumentList.Add("--output");
    startInfo.ArgumentList.Add("tsv");

    using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Unable to start Azure CLI. Install Azure CLI and run 'az login'.");
    var outputTask = process.StandardOutput.ReadToEndAsync();
    var errorTask = process.StandardError.ReadToEndAsync();
    await Task.WhenAll(outputTask, errorTask, process.WaitForExitAsync());
    var output = outputTask.Result;
    var error = errorTask.Result;
    if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output))
        throw new InvalidOperationException("Azure CLI could not acquire a Log Analytics token. Run 'az login' and verify workspace access." +
            (string.IsNullOrWhiteSpace(error) ? string.Empty : " Azure CLI reported an error."));
    return output.Trim();
}

static JsonObject NormalizeActions(string json)
{
    using var document = JsonDocument.Parse(json);
    var tables = document.RootElement.EnumerateArray()
        .Select(table =>
        {
            var actions = table.GetProperty("ActionTypes");
            var values = actions.ValueKind == JsonValueKind.Array
                ? actions.EnumerateArray().Select(x => x.GetString()!).ToArray()
                : [actions.GetString()!];
            return new JsonObject
            {
                ["tableName"] = table.GetProperty("TableName").GetString(),
                ["actionTypes"] = new JsonArray(values.Distinct(StringComparer.OrdinalIgnoreCase)
                    .Order(StringComparer.OrdinalIgnoreCase).Select(value => (JsonNode?)JsonValue.Create(value)).ToArray()),
            };
        })
        .OrderBy(table => table["tableName"]!.GetValue<string>(), StringComparer.OrdinalIgnoreCase)
        .Cast<JsonNode>()
        .ToArray();
    return new JsonObject { ["source"] = actionTypesUrl, ["tables"] = new JsonArray(tables) };
}

static async Task<(JsonObject? Snapshot, IReadOnlyList<OfficialXdrTableSource> Sources, JsonObject? Catalog)> RefreshOfficialXdrTables(
    string outputDirectory,
    HttpClient http,
    bool prune)
{
    var sourcePath = Path.Combine(outputDirectory, "xdr-official-table-sources.json");
    var existingSources = File.Exists(sourcePath)
        ? OfficialXdrTableNormalizer.LoadSources(await File.ReadAllTextAsync(sourcePath))
        : [];
    var snapshotPath = Path.Combine(outputDirectory, "xdr-official-tables.json");
    var tables = File.Exists(snapshotPath)
        ? JsonNode.Parse(await File.ReadAllTextAsync(snapshotPath))?.AsObject()["tables"]?.AsArray()
            ?.OfType<JsonObject>()
            .ToDictionary(table => table["name"]!.GetValue<string>(), table => table.DeepClone().AsObject(), StringComparer.OrdinalIgnoreCase)
            ?? new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase)
        : new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);

    IReadOnlyList<OfficialXdrTableDocument> documents;
    try
    {
        var listing = await GetStringWithRetryAsync(http, defenderXdrContentsUrl, attachGitHubToken: true);
        documents = OfficialXdrTableNormalizer.DiscoverDocuments(listing);
    }
    catch (Exception exception)
    {
        Console.Error.WriteLine($"warning: retaining the official XDR catalog because Defender Docs discovery failed: {exception.Message}");
        return (Snapshot(tables), existingSources, null);
    }

    var sources = existingSources.ToDictionary(source => source.TableName, StringComparer.OrdinalIgnoreCase);
    var discoveredUrls = new HashSet<string>(documents.Select(document => document.MarkdownUrl), StringComparer.OrdinalIgnoreCase);
    using var gate = new SemaphoreSlim(maxConcurrentFetches);
    var fetched = await Task.WhenAll(documents.Select(async document =>
    {
        await gate.WaitAsync();
        try
        {
            var markdown = await GetStringWithRetryAsync(http, document.MarkdownUrl);
            var source = OfficialXdrTableNormalizer.SourceFromDocument(document, markdown);
            var normalized = OfficialXdrTableNormalizer.Normalize(source, markdown);
            return (Success: true, Document: document, Source: (OfficialXdrTableSource?)source, Table: (JsonObject?)normalized, Error: (string?)null);
        }
        catch (Exception exception)
        {
            return (Success: false, Document: document, Source: (OfficialXdrTableSource?)null, Table: (JsonObject?)null, Error: exception.Message);
        }
        finally
        {
            gate.Release();
        }
    }));

    foreach (var result in fetched)
    {
        if (result.Success)
        {
            tables[result.Source!.TableName] = result.Table!;
            sources[result.Source.TableName] = result.Source;
        }
        else
        {
            var retained = existingSources.FirstOrDefault(source => source.MarkdownUrl.Equals(result.Document.MarkdownUrl, StringComparison.OrdinalIgnoreCase));
            Console.Error.WriteLine($"warning: retaining the last known official XDR schema for '{retained?.TableName ?? result.Document.FileName}': {result.Error}");
        }
    }

    if (prune)
    {
        var removed = sources.Values.Where(source => !discoveredUrls.Contains(source.MarkdownUrl)).ToArray();
        foreach (var source in removed)
        {
            sources.Remove(source.TableName);
            tables.Remove(source.TableName);
        }
    }

    var orderedSources = sources.Values.OrderBy(source => source.TableName, StringComparer.OrdinalIgnoreCase).ToArray();
    return (Snapshot(tables), orderedSources, new JsonObject
    {
        ["sources"] = new JsonArray(orderedSources.Select(source => (JsonNode)new JsonObject
        {
            ["tableName"] = source.TableName,
            ["documentationUrl"] = source.DocumentationUrl,
            ["markdownUrl"] = source.MarkdownUrl,
        }).ToArray()),
    });
}

static JsonObject Snapshot(IReadOnlyDictionary<string, JsonObject> tables) => new()
{
    ["source"] = "Microsoft Defender XDR documentation",
    ["tables"] = new JsonArray(tables.Values.OrderBy(table => table["name"]!.GetValue<string>(), StringComparer.OrdinalIgnoreCase).Cast<JsonNode?>().ToArray()),
};

static JsonObject NormalizeSentinel(string directory)
{
    if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
    var tables = new List<JsonNode>();
    foreach (var file in Directory.EnumerateFiles(directory, "*.md", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
    {
        var lines = File.ReadAllLines(file);
        var name = Path.GetFileNameWithoutExtension(file);
        var columns = new List<JsonNode>();
        var inColumns = false;
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith("# ", StringComparison.Ordinal)) name = line[2..].Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].Trim('`');
            if (line.StartsWith("## ", StringComparison.Ordinal)) inColumns = line.Contains("column", StringComparison.OrdinalIgnoreCase);
            if (!inColumns || !line.StartsWith('|')) continue;
            var cells = line.Split('|').Select(x => x.Trim().Trim('`')).Where(x => x.Length > 0).ToArray();
            if (cells.Length < 2 || cells[0].Contains("---", StringComparison.Ordinal) || cells[0].Contains("Column", StringComparison.OrdinalIgnoreCase)) continue;
            columns.Add(new JsonObject { ["name"] = cells[0], ["type"] = NormalizeType(cells[1]) });
        }
        if (columns.Count > 0)
            tables.Add(new JsonObject { ["name"] = name, ["columns"] = new JsonArray(columns.OrderBy(x => x!["name"]!.GetValue<string>(), StringComparer.OrdinalIgnoreCase).ToArray()) });
    }
    var ordered = tables.OrderBy(x => x!["name"]!.GetValue<string>(), StringComparer.OrdinalIgnoreCase).ToArray();
    ValidateTables(ordered);
    return new JsonObject { ["source"] = "https://github.com/MicrosoftDocs/azure-reference-other", ["tables"] = new JsonArray(ordered) };
}

static string NormalizeType(string type) => type.Trim().ToLowerInvariant() switch
{
    "int" or "int16" or "int32" or "integer" => "int",
    "long" or "int64" or "bigint" => "long",
    "bool" or "boolean" => "bool",
    "object" or "array" => "dynamic",
    "real" or "float" or "double" or "decimal" => "real",
    "date" or "datetime" => "datetime",
    "guid" => "guid",
    "timespan" => "timespan",
    "dynamic" => "dynamic",
    _ => "string",
};

static void ValidateTables(IEnumerable<JsonNode> tables)
{
    var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    foreach (var table in tables)
    {
        var name = table!["name"]!.GetValue<string>();
        if (!names.Add(name)) throw new InvalidDataException($"Duplicate table '{name}'.");
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in table["columns"]!.AsArray())
            if (!columns.Add(column!["name"]!.GetValue<string>())) throw new InvalidDataException($"Duplicate column in '{name}'.");
    }
}

static void EnforceDropGuard(string existingPath, JsonObject updated, string property, double minimumRatio)
{
    if (!File.Exists(existingPath)) return;
    var existing = JsonNode.Parse(File.ReadAllText(existingPath))!.AsObject()[property]!.AsArray().Count;
    var next = updated[property]!.AsArray().Count;
    if (existing > 0 && next < existing * minimumRatio)
        throw new InvalidDataException($"Drop guard rejected {next} entries; existing snapshot has {existing}.");
}

static JsonObject Source(string url, JsonObject content) => new()
{
    ["url"] = url,
    ["sha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content.ToJsonString()))).ToLowerInvariant(),
};

static async Task FlushWritesAsync(IReadOnlyList<(string Path, JsonObject Value)> writes, JsonSerializerOptions options)
{
    foreach (var (path, value) in writes)
        await WriteIfChanged(path, value, options);
}

static async Task WriteIfChanged(string path, JsonObject value, JsonSerializerOptions options)
{
    var json = value.ToJsonString(options) + "\n";
    if (File.Exists(path) && await File.ReadAllTextAsync(path) == json) return;
    var tempPath = $"{path}.{Guid.NewGuid():N}.tmp";
    try
    {
        await File.WriteAllTextAsync(tempPath, json);
        File.Move(tempPath, path, overwrite: true);
    }
    finally
    {
        if (File.Exists(tempPath)) File.Delete(tempPath);
    }
    Console.WriteLine($"updated {path}");
}
