using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KqlValidator.Validation;

public sealed record StructuredCoverage(bool Exhaustive = false, bool AdditionalFieldsPossible = true,
    bool AdditionalVariantsPossible = true, bool FieldPresenceGuaranteed = false);
public sealed record StructuredVariant(IReadOnlyDictionary<string, string> Discriminators, string Status,
    IReadOnlyList<StructuredEntry> Shapes, IReadOnlyList<StructuredKnownAction> KnownActions);
public sealed record StructuredColumnSummary(string Table, string Column, string KqlType, int VariantCount,
    int ObservedShapeCount, int IllustrativeShapeCount, IReadOnlyList<string> DiscriminatorKeys);
public sealed record StructuredListResponse(int Version, string Source, string Sha256, StructuredCoverage Coverage,
    string Caveat, int TotalCount, IReadOnlyList<StructuredColumnSummary> Items,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? NextCursor);
public sealed record StructuredDetailResponse(int Version, string Source, string Sha256, StructuredCoverage Coverage,
    string Caveat, string Status,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? KqlType, string Guidance, int TotalCount,
    IReadOnlyList<StructuredVariant> Items,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? NextCursor);

public sealed class StructuredColumnCatalog
{
    public const string SourceUrl = "https://xdrinternals.com/data/structured-columns/index.json";
    public const string Caveat = "Captured shapes and illustrative examples are not an exhaustive vendor contract. Fields may be absent or have other types. Missing fields or variants are not evidence that they are invalid.";
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
    private readonly int version;
    private readonly string hash;
    private readonly ColumnGroup[] columnGroups;
    private readonly FrozenDictionary<(string Table, string Column), StructuredVariant[]> variantsByTarget;

    public StructuredColumnCatalog(string path, bool required = true)
    {
        StructuredSnapshot snapshot;
        if (!File.Exists(path))
        {
            if (required) throw new InvalidDataException("Bundled structured columns snapshot is missing.");
            snapshot = new(1, [], [], []);
            hash = "";
        }
        else
        {
            try
            {
                using var stream = File.OpenRead(path);
                using var document = JsonDocument.Parse(stream);
                snapshot = document.RootElement.Deserialize<StructuredSnapshot>(Options)
                    ?? throw new InvalidDataException("Empty structured columns snapshot.");
                StructuredSnapshotValidator.Validate(snapshot);
                hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(document.RootElement)))).ToLowerInvariant();
            }
            catch (Exception e) when (e is JsonException or ArgumentException or NullReferenceException)
            {
                throw new InvalidDataException("Malformed structured columns snapshot.", e);
            }
        }
        version = snapshot.Version;
        var entriesByTarget = snapshot.Entries.ToLookup(e => StructuredSnapshotValidator.TargetKey(e.Table, e.Column, e.Discriminators), StringComparer.Ordinal);
        var actionsByTarget = snapshot.KnownActions.ToLookup(a => StructuredSnapshotValidator.TargetKey(a.Table, a.Column, a.Discriminators), StringComparer.Ordinal);
        var variants = snapshot.Combinations.Select(c => (c.Table, c.Column, c.Discriminators))
            .Concat(snapshot.KnownActions.Select(c => (c.Table, c.Column, c.Discriminators)))
            .Concat(snapshot.Entries.Select(c => (c.Table, c.Column, c.Discriminators)))
            .Select(c => (c.Table, c.Column, c.Discriminators, Key: StructuredSnapshotValidator.TargetKey(c.Table, c.Column, c.Discriminators)))
            .DistinctBy(c => c.Key, StringComparer.Ordinal)
            .OrderBy(c => c.Key, StringComparer.Ordinal)
            .Select(c =>
            {
                var frozen = c.Discriminators.ToFrozenDictionary(StringComparer.Ordinal);
                var entries = entriesByTarget[c.Key]
                    .OrderBy(e => e.Id, StringComparer.Ordinal)
                    .Select(e => e with { Discriminators = frozen })
                    .ToArray();
                var actions = actionsByTarget[c.Key]
                    .Select(a => a with { Discriminators = frozen })
                    .ToArray();
                return (c.Table, c.Column, Variant: new StructuredVariant(frozen, Status(entries, true), entries, actions));
            }).ToArray();
        columnGroups = variants
            .GroupBy(x => (x.Table, x.Column))
            .Select(g => new ColumnGroup(
                g.Key.Table,
                g.Key.Column,
                g.Count(),
                g.Sum(x => x.Variant.Shapes.Count(e => e.Origin == "observed")),
                g.Sum(x => x.Variant.Shapes.Count(e => e.Origin == "illustrative")),
                g.SelectMany(x => x.Variant.Discriminators.Keys).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray()))
            .ToArray();
        variantsByTarget = variants
            .GroupBy(x => (x.Table, x.Column), ColumnObservationCatalog.TableColumnComparer.Instance)
            .ToFrozenDictionary(
                g => g.Key,
                g => g.Select(x => x.Variant).ToArray(),
                ColumnObservationCatalog.TableColumnComparer.Instance);
    }

    public StructuredListResponse List(EnvironmentSchema schema, string? table, string? column, int limit, string? cursor)
    {
        var hasTable = !string.IsNullOrWhiteSpace(table);
        var hasColumn = !string.IsNullOrWhiteSpace(column);
        var matched = new List<StructuredColumnSummary>();
        foreach (var group in columnGroups)
        {
            if (hasTable && !group.Table.Equals(table, StringComparison.OrdinalIgnoreCase)) continue;
            if (hasColumn && !group.Column.Equals(column, StringComparison.OrdinalIgnoreCase)) continue;
            if (Available(schema, group.Table, group.Column) is not { } kqlType) continue;
            matched.Add(new(group.Table, group.Column, kqlType, group.VariantCount,
                group.ObservedShapeCount, group.IllustrativeShapeCount, group.DiscriminatorKeys));
        }
        var items = matched.ToArray();
        var page = Page(items, limit, cursor);
        return new(version, SourceUrl, hash, new(), Caveat, items.Length, page.Items, page.Next);
    }

    public static Dictionary<string, string>? ParseDiscriminators(string json)
    {
        const int MaxLength = 4_096;
        const int MaxEntries = 16;
        if (json.Length > MaxLength)
            throw new RequestValidationException("discriminators", "discriminators must be 4,096 characters or fewer.");
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                throw new RequestValidationException("discriminators", "discriminators must be a JSON object of string values.");
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (result.Count >= MaxEntries)
                    throw new RequestValidationException("discriminators", "discriminators must contain at most 16 entries.");
                if (string.IsNullOrWhiteSpace(property.Name) || property.Value.ValueKind != JsonValueKind.String)
                    throw new RequestValidationException("discriminators", "discriminators must have nonempty keys and string values.");
                if (!result.TryAdd(property.Name, property.Value.GetString()!))
                    throw new RequestValidationException("discriminators", "discriminators must not contain duplicate keys.");
            }
            return result;
        }
        catch (JsonException)
        {
            throw new RequestValidationException("discriminators", "discriminators must be a JSON object of string values.");
        }
    }

    public StructuredDetailResponse Get(EnvironmentSchema schema, string table, string column,
        IReadOnlyDictionary<string, string>? discriminators, bool includeExamples, int limit, string? cursor)
    {
        if (discriminators is not null)
        {
            if (discriminators.Count > 16)
                throw new RequestValidationException("discriminators", "discriminators must contain at most 16 entries.");
            if (discriminators.Any(d => string.IsNullOrWhiteSpace(d.Key) || d.Value is null))
                throw new RequestValidationException("discriminators", "Discriminators must have nonempty keys and string values.");
        }
        var type = Available(schema, table, column);
        var items = type is null || !variantsByTarget.TryGetValue((table, column), out var targetVariants)
            ? []
            : discriminators is null
                ? targetVariants
                : targetVariants.Where(v => discriminators.All(d => v.Discriminators.TryGetValue(d.Key, out var value) && value == d.Value)).ToArray();
        var status = type is null ? "target-unavailable" : Status(items.SelectMany(v => v.Shapes), items.Length > 0);
        var page = Page(items, limit, cursor);
        var output = page.Items.Select(v => includeExamples ? v : v with
        {
            Shapes = v.Shapes.Select(e => e with { Example = null }).ToArray()
        }).ToArray();
        return new(version, SourceUrl, hash, new(), Caveat, status, type,
            "Paths are descriptive notation, not executable KQL. For json-string, use parse_json(value) on a string column, or parse_json(tostring(value)) when a dynamic value contains a JSON string; parse_json(dynamic) otherwise leaves it unchanged. Native-json may be accessed directly when the effective KQL type is dynamic. For xml-string, use format-aware XML parsing, not parse_json. Arrays need expansion; named-property selectors identify key/value entries; ::<json> marks another JSON decoding boundary: use parse_json(tostring(value)) to decode that extracted string, including strings held in dynamic values. Cast extracted values explicitly and handle missing values. Encoding describes the captured representation, not all live events.",
            items.Length, output, page.Next);
    }

    private sealed record ColumnGroup(string Table, string Column, int VariantCount,
        int ObservedShapeCount, int IllustrativeShapeCount, string[] DiscriminatorKeys);

    private static string Status(IEnumerable<StructuredEntry> entries, bool known) => entries.Any(e => e.Origin == "observed")
        ? "observed-shapes-available" : entries.Any() ? "illustrative-only" : known ? "known-combination-without-shape" : "no-catalog-match";
    private static string? Available(EnvironmentSchema schema, string table, string column) => schema.Tables.GetValueOrDefault(table)?.Columns.FirstOrDefault(c => c.Name.Equals(column, StringComparison.OrdinalIgnoreCase))?.Type;
    private static (T[] Items, string? Next) Page<T>(T[] items, int limit, string? cursor)
    {
        limit = Math.Clamp(limit, 1, 100);
        var offset = 0;
        if (!string.IsNullOrWhiteSpace(cursor) && cursor.Length <= 32)
        {
            try { _ = int.TryParse(Encoding.UTF8.GetString(Convert.FromBase64String(cursor)), NumberStyles.None, CultureInfo.InvariantCulture, out offset); }
            catch (FormatException) { }
        }
        var page = offset >= items.Length ? [] : items[offset..Math.Min(items.Length, offset + limit)];
        return (page, offset < items.Length - page.Length ? Convert.ToBase64String(Encoding.UTF8.GetBytes(((long)offset + page.Length).ToString(CultureInfo.InvariantCulture))) : null);
    }

}
