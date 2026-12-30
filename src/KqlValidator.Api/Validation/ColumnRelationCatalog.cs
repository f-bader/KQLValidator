using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KqlValidator.Contracts;

namespace KqlValidator.Validation;

public sealed record ColumnRelationEndpoint(string Table, string Column, string? Path = null, string? TimeColumn = null);
public sealed record ColumnRelationFamily(string Id, string Label, string Short);
public sealed record ColumnRelationNote(string Title, string Text, string? SourceLabel = null, string? SourceUrl = null,
    string? Query = null, string? QueryLanguage = null);
public sealed record ColumnRelation(string Id, string Title, string Description, ColumnRelationEndpoint From,
    ColumnRelationEndpoint To, IReadOnlyList<string> Tags, string Guidance, string Family,
    IReadOnlyList<ColumnRelationNote>? OtherNotes = null, string? Kql = null);
public sealed record ColumnRelationResponse(int Version, string Source, string Sha256,
    IReadOnlyList<ColumnRelationFamily> Families, IReadOnlyList<ColumnRelation> Items);

public sealed class ColumnRelationCatalog
{
    public const string SourceUrl = "https://xdrinternals.com/data/column-relations.json";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly Snapshot snapshot;
    private readonly string hash;
    private readonly FrozenDictionary<string, string[]> familiesByEndpoint;
    private readonly FrozenDictionary<string, string> familyLabels;
    private readonly FrozenDictionary<string, ColumnRelation[]> relationsByTable;
    private readonly FrozenSet<(string Left, string Right)> relationPairs;

    public ColumnRelationCatalog(string path, bool required = true)
    {
        if (!File.Exists(path))
        {
            if (required) throw new InvalidDataException("Bundled column relations snapshot is missing.");
            snapshot = new(1, [], []);
            hash = "";
        }
        else
        {
            try
            {
                using var stream = File.OpenRead(path);
                using var document = JsonDocument.Parse(stream);
                snapshot = document.RootElement.Deserialize<Snapshot>(JsonOptions)
                    ?? throw new InvalidDataException("Empty column relations snapshot.");
                Validate(snapshot);
                hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                    JsonSerializer.Serialize(document.RootElement)))).ToLowerInvariant();
            }
            catch (Exception exception) when (exception is JsonException or ArgumentException or NullReferenceException)
            {
                throw new InvalidDataException("Bundled column relations snapshot is malformed.", exception);
            }
        }
        familiesByEndpoint = snapshot.Relations.SelectMany(r => new[] { (r.From, r.Family), (r.To, r.Family) })
            .GroupBy(x => Key(x.Item1)).ToFrozenDictionary(g => g.Key, g => g.Select(x => x.Family).Distinct().ToArray(), StringComparer.Ordinal);
        familyLabels = snapshot.Families.ToFrozenDictionary(f => f.Id, f => f.Label, StringComparer.Ordinal);
        relationsByTable = snapshot.Relations
            .SelectMany(r => r.From.Table.Equals(r.To.Table, StringComparison.OrdinalIgnoreCase)
                ? new[] { (r.From.Table, Relation: r) }
                : new[] { (r.From.Table, Relation: r), (r.To.Table, Relation: r) })
            .GroupBy(x => x.Table, StringComparer.OrdinalIgnoreCase)
            .ToFrozenDictionary(
                g => g.Key,
                g => g.Select(x => x.Relation).OrderBy(r => r.Id, StringComparer.Ordinal).ToArray(),
                StringComparer.OrdinalIgnoreCase);
        var pairs = new HashSet<(string Left, string Right)>();
        foreach (var relation in snapshot.Relations)
        {
            var fromKey = Key(relation.From);
            var toKey = Key(relation.To);
            pairs.Add((fromKey, toKey));
            pairs.Add((toKey, fromKey));
        }
        relationPairs = pairs.ToFrozenSet();
    }

    public IReadOnlyList<ColumnRelation> Relations => snapshot.Relations;
    public IReadOnlyList<string> Families(ColumnRelationEndpoint endpoint) => familiesByEndpoint.GetValueOrDefault(Key(endpoint)) ?? [];
    public string FamilyLabel(string family) => familyLabels.GetValueOrDefault(family) ?? family;
    public bool HasRelation(ColumnRelationEndpoint left, ColumnRelationEndpoint right) => relationPairs.Contains((Key(left), Key(right)));

    public ColumnRelationResponse Get(EnvironmentSchema schema, string table, string? column = null)
    {
        var candidates = relationsByTable.GetValueOrDefault(table) ?? [];
        var items = candidates
            .Where(r => Matches(r.From, table, column) || Matches(r.To, table, column))
            .Where(r => Available(schema, r.From) && Available(schema, r.To))
            .ToArray();
        var used = items.Select(r => r.Family).ToHashSet(StringComparer.Ordinal);
        return new(snapshot.Version, SourceUrl, hash, snapshot.Families.Where(f => used.Contains(f.Id)).ToArray(), items);
    }

    public static bool Same(ColumnRelationEndpoint left, ColumnRelationEndpoint right) => Key(left) == Key(right);
    private static string Key(ColumnRelationEndpoint endpoint) =>
        $"{endpoint.Table.ToLowerInvariant()}\0{endpoint.Column.ToLowerInvariant()}\0{endpoint.Path ?? ""}";

    private static bool Matches(ColumnRelationEndpoint endpoint, string table, string? column) =>
        endpoint.Table.Equals(table, StringComparison.OrdinalIgnoreCase) &&
        (string.IsNullOrWhiteSpace(column) || endpoint.Column.Equals(column, StringComparison.OrdinalIgnoreCase));

    private static bool Available(EnvironmentSchema schema, ColumnRelationEndpoint endpoint) =>
        schema.Tables.TryGetValue(endpoint.Table, out var table) &&
        table.Columns.Any(c => c.Name.Equals(endpoint.Column, StringComparison.OrdinalIgnoreCase)) &&
        (endpoint.TimeColumn is null || table.Columns.Any(c => c.Name.Equals(endpoint.TimeColumn, StringComparison.OrdinalIgnoreCase)));

    private static void Validate(Snapshot value)
    {
        if (value.Version != 1 || value.Relations is null || value.Families is null || value.Relations.Count == 0 || value.Families.Count == 0)
            throw new InvalidDataException("Unsupported or empty column relations snapshot.");
        var families = value.Families.Select(f => f.Id).ToHashSet(StringComparer.Ordinal);
        if (families.Count != value.Families.Count || value.Families.Any(f => string.IsNullOrWhiteSpace(f.Id) || string.IsNullOrWhiteSpace(f.Label) || string.IsNullOrWhiteSpace(f.Short)) ||
            value.Relations.Select(r => r.Id).Distinct(StringComparer.Ordinal).Count() != value.Relations.Count)
            throw new InvalidDataException("Duplicate or invalid column relation identifiers.");
        foreach (var relation in value.Relations)
        {
            if (string.IsNullOrWhiteSpace(relation.Id) || string.IsNullOrWhiteSpace(relation.Title) || string.IsNullOrWhiteSpace(relation.Description) ||
                string.IsNullOrWhiteSpace(relation.Guidance) || !families.Contains(relation.Family) || relation.Tags is null || relation.Tags.Any(string.IsNullOrWhiteSpace))
                throw new InvalidDataException("Invalid column relation metadata.");
            if (relation.OtherNotes is not null && relation.OtherNotes.Any(note =>
                note is null || string.IsNullOrWhiteSpace(note.Title) || string.IsNullOrWhiteSpace(note.Text)))
                throw new InvalidDataException("Invalid column relation note.");
            foreach (var endpoint in new[] { relation.From, relation.To })
                if (endpoint is null || string.IsNullOrWhiteSpace(endpoint.Table) || string.IsNullOrWhiteSpace(endpoint.Column) ||
                    endpoint.Path is not null && string.IsNullOrWhiteSpace(endpoint.Path) ||
                    endpoint.TimeColumn is not null && string.IsNullOrWhiteSpace(endpoint.TimeColumn))
                    throw new InvalidDataException("Invalid column relation endpoint.");
        }
    }

    private sealed record Snapshot(int Version, IReadOnlyList<ColumnRelation> Relations, IReadOnlyList<ColumnRelationFamily> Families);
}
