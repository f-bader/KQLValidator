using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace KqlValidator.Validation;

public sealed record ObservationSource(string Name, string Url, string? Dataset = null);
public sealed record ColumnObservation(string Id, string Table, string Column, string Kind, string Title, string Text,
    IReadOnlyList<ObservationSource> Sources, string? Path = null, string? Guidance = null,
    string? Query = null, string? QueryLanguage = null, string? DiagnosticEligibility = null);
public sealed record ColumnObservationResponse(int Version, string Source, string Sha256, IReadOnlyList<ColumnObservation> Items);

public sealed class ColumnObservationCatalog
{
    public const string SourceUrl = "https://xdrinternals.com/data/column-observations.json";
    private readonly ColumnObservation[] entries;
    private readonly FrozenDictionary<string, ColumnObservation[]> entriesByTable;
    private readonly FrozenSet<(string Table, string Column)> windowsCaseReview;
    private readonly string hash;

    public ColumnObservationCatalog(string path, bool required = true)
    {
        if (!File.Exists(path))
        {
            if (required) throw new InvalidDataException("Bundled column observations snapshot is missing.");
            entries = [];
            entriesByTable = FrozenDictionary<string, ColumnObservation[]>.Empty;
            windowsCaseReview = FrozenSet<(string Table, string Column)>.Empty;
            hash = "";
            return;
        }
        using var stream = File.OpenRead(path);
        using var document = JsonDocument.Parse(stream);
        var snapshot = ColumnObservationSnapshotValidator.Parse(document.RootElement);
        hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(document.RootElement)))).ToLowerInvariant();
        var sources = snapshot.Sources.ToDictionary(s => s.Id, s => new ObservationSource(s.Name, s.Url, s.Dataset), StringComparer.Ordinal);
        entries = snapshot.Observations.OrderBy(e => e.Id, StringComparer.Ordinal).Select(e => new ColumnObservation(
            e.Id, e.Table, e.Column, e.Kind, e.Title, e.Text, e.SourceIds.Select(id => sources[id]).ToArray(),
            e.Path, e.Guidance, e.Query, e.QueryLanguage, e.DiagnosticEligibility)).ToArray();
        entriesByTable = entries.GroupBy(e => e.Table, StringComparer.OrdinalIgnoreCase)
            .ToFrozenDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);
        windowsCaseReview = entries
            .Where(e => string.IsNullOrEmpty(e.Path) && e.DiagnosticEligibility == "windows-path-case-review")
            .Select(e => (e.Table, e.Column))
            .ToFrozenSet(TableColumnComparer.Instance);
    }

    public ColumnObservationResponse Get(EnvironmentSchema schema, string? table = null, string? column = null, string? path = null)
    {
        var candidates = string.IsNullOrWhiteSpace(table)
            ? entries
            : entriesByTable.GetValueOrDefault(table) ?? [];
        var hasColumn = !string.IsNullOrWhiteSpace(column);
        return new(1, SourceUrl, hash, candidates.Where(e =>
            (!hasColumn || e.Column.Equals(column, StringComparison.OrdinalIgnoreCase)) &&
            (path is null || (e.Path ?? "") == path) &&
            schema.Tables.TryGetValue(e.Table, out var known) && known.Columns.Any(c => c.Name.Equals(e.Column, StringComparison.OrdinalIgnoreCase)))
            .ToArray());
    }

    public bool WindowsCaseReview(string table, string column) => windowsCaseReview.Contains((table, column));

    internal sealed class TableColumnComparer : IEqualityComparer<(string Table, string Column)>
    {
        public static readonly TableColumnComparer Instance = new();

        public bool Equals((string Table, string Column) x, (string Table, string Column) y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.Table, y.Table) &&
            StringComparer.OrdinalIgnoreCase.Equals(x.Column, y.Column);

        public int GetHashCode((string Table, string Column) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Table),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Column));
    }
}
