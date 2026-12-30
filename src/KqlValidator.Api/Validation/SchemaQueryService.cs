using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using KqlValidator.Contracts;

namespace KqlValidator.Validation;

public sealed class SchemaQueryService
{
    private readonly SchemaCatalog catalog;
    private readonly FrozenDictionary<KqlEnvironment, SearchIndex> indexes;

    public SchemaQueryService(SchemaCatalog catalog)
    {
        this.catalog = catalog;
        indexes = Enum.GetValues<KqlEnvironment>()
            .ToFrozenDictionary(environment => environment, environment => BuildIndex(catalog.Get(environment)));
    }

    public ColumnRelationResponse GetRelations(KqlEnvironment environment, string table, string? column = null) =>
        catalog.Relations.Get(GetSchema(environment), RequireValue(table, "table"), column);

    public StructuredListResponse ListStructures(KqlEnvironment environment, string? table, string? column, int limit, string? cursor) =>
        catalog.Structures.List(GetSchema(environment), table, column, limit, cursor);

    public StructuredDetailResponse GetStructure(KqlEnvironment environment, string table, string column,
        IReadOnlyDictionary<string, string>? discriminators, bool includeExamples, int limit, string? cursor) =>
        catalog.Structures.Get(GetSchema(environment), RequireValue(table, "table"), RequireValue(column, "column"), discriminators, includeExamples, limit, cursor);

    public IReadOnlyList<EnvironmentSummary> ListEnvironments() => catalog.List();

    public ColumnObservationResponse GetObservations(KqlEnvironment environment, string? table = null, string? column = null, string? path = null) =>
        catalog.Observations.Get(GetSchema(environment), table, column, path);

    public SchemaTable? GetTable(KqlEnvironment environment, string table)
    {
        var schema = GetSchema(environment);
        var known = schema.Tables.GetValueOrDefault(RequireValue(table, "table"));
        if (known is null) return null;
        var items = GetObservations(environment, known.Name).Items;
        if (items.Count == 0) return known;
        var observations = items.ToLookup(e => e.Column, StringComparer.OrdinalIgnoreCase);
        return known with
        {
            Columns = known.Columns.Select(c => observations.Contains(c.Name)
            ? c with { Observations = observations[c.Name].ToArray() } : c).ToArray()
        };
    }

    public SchemaFunction? GetFunction(KqlEnvironment environment, string function) =>
        GetSchema(environment).Functions.GetValueOrDefault(RequireValue(function, "function"));

    public SchemaSearchResponse Search(KqlEnvironment environment, string? query, string? kind, int limit, string? cursor)
    {
        limit = Math.Clamp(limit, 1, 100);
        var offset = DecodeCursor(cursor);
        _ = GetSchema(environment);
        var index = indexes[environment];

        var normalizedKind = string.IsNullOrWhiteSpace(kind) ? null : kind.Trim().ToLowerInvariant();
        if (normalizedKind is not (null or "column" or "function" or "table"))
            throw new RequestValidationException("kind", "kind must be table, column, or function.");

        // Kinds concatenate in ordinal kind order (column, function, table) so the
        // stream is already fully sorted and pagination never materializes the catalog.
        IEnumerable<SchemaSearchResult> results = [];
        if (normalizedKind is null or "column")
            results = results.Concat(index.Columns);
        if (normalizedKind is null or "function")
            results = results.Concat(index.Functions);
        if (normalizedKind is null or "table")
            results = results.Concat(index.Tables);

        var hasQuery = !string.IsNullOrWhiteSpace(query);
        var filtered = hasQuery
            ? results.Where(x => x.Name.Contains(query!, StringComparison.OrdinalIgnoreCase)
                || (x.Parent?.Contains(query!, StringComparison.OrdinalIgnoreCase) ?? false))
            : results;

        var page = filtered.Skip(offset).Take(limit + 1).ToArray();
        var next = page.Length > limit ? EncodeCursor(offset + limit) : null;
        return new SchemaSearchResponse(page.Length > limit ? page[..limit] : page, next);
    }

    private static SearchIndex BuildIndex(EnvironmentSchema schema)
    {
        return new SearchIndex(
            Sorted(schema.Tables.Values.SelectMany(t => t.Columns.Select(c =>
                new SchemaSearchResult("column", c.Name, t.Name, c.Type, schema.Name)))),
            Sorted(schema.Functions.Values.Select(x =>
                new SchemaSearchResult("function", x.Name, null, x.ScalarReturnType ?? "tabular", schema.Name))),
            Sorted(schema.Tables.Values.Select(x =>
                new SchemaSearchResult("table", x.Name, null, null, schema.Name))));

        static SchemaSearchResult[] Sorted(IEnumerable<SchemaSearchResult> results) => results
            .OrderBy(x => x.Parent, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private sealed record SearchIndex(
        SchemaSearchResult[] Columns,
        SchemaSearchResult[] Functions,
        SchemaSearchResult[] Tables);

    private static int DecodeCursor(string? cursor)
    {
        if (string.IsNullOrWhiteSpace(cursor) || cursor.Length > 32) return 0;
        try
        {
            var value = Encoding.UTF8.GetString(Convert.FromBase64String(cursor));
            return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var offset) ? offset : 0;
        }
        catch (FormatException) { return 0; }
    }

    private EnvironmentSchema GetSchema(KqlEnvironment environment) =>
        Enum.IsDefined(environment)
            ? catalog.Get(environment)
            : throw new RequestValidationException("environment", "environment must be xdr, sentinel, or unified.");

    private static string RequireValue(string? value, string field) =>
        value is null
            ? throw new RequestValidationException(field, $"{field} is required.")
            : value;

    private static string EncodeCursor(int value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value.ToString()));
}
