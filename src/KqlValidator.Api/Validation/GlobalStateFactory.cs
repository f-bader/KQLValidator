using System.Collections.Concurrent;
using KqlValidator.Contracts;
using Kusto.Language;
using Kusto.Language.Symbols;

namespace KqlValidator.Validation;

public sealed class GlobalStateFactory
{
    private sealed record CachedSchema(
        GlobalState State,
        Symbol[] Symbols,
        int WatchlistIndex,
        SchemaFunction? WatchlistFunction);

    private readonly ConcurrentDictionary<EnvironmentSchema, CachedSchema> cache = new();

    public GlobalState CreateTransformation(IReadOnlyList<ColumnDeclaration> sourceColumns)
    {
        var members = new Symbol[]
        {
            new TableSymbol("source", sourceColumns.Select(x => new ColumnSymbol(x.Name, ResolveType(x.Type)))),
            new FunctionSymbol("parse_cef_dictionary", ScalarTypes.Dynamic, new Parameter("value", ScalarTypes.String)),
            new FunctionSymbol("geo_location", ScalarTypes.Dynamic, new Parameter("ip", ScalarTypes.String)),
        };
        return GlobalState.Default.WithDatabase(new DatabaseSymbol("AzureMonitorTransformation", members));
    }

    public GlobalState Create(EnvironmentSchema schema, ValidationExtensions? extensions)
    {
        var cached = cache.GetOrAdd(schema, BuildBase);
        var hasWatchlists = extensions?.Watchlists is { Count: > 0 } && cached.WatchlistFunction is not null && cached.WatchlistIndex >= 0;
        var extraTables = extensions?.Tables;
        var extraFunctions = extensions?.Functions;
        var hasExtraTables = extraTables is { Count: > 0 };
        var hasExtraFunctions = extraFunctions is { Count: > 0 };

        if (!hasWatchlists && !hasExtraTables && !hasExtraFunctions)
            return cached.State;

        var extraCount = (extraTables?.Count ?? 0) + (extraFunctions?.Count ?? 0);
        var members = new Symbol[cached.Symbols.Length + extraCount];
        Array.Copy(cached.Symbols, members, cached.Symbols.Length);

        if (hasWatchlists)
        {
            var function = cached.WatchlistFunction!;
            var baseColumns = function.OutputColumns ?? [];
            var watchlists = extensions!.Watchlists!.ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);
            members[cached.WatchlistIndex] = new FunctionSymbol(function.Name, context =>
            {
                var columns = baseColumns.ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);
                if (context.Arguments.Count > 0 && context.Arguments[0].ConstantValue is string alias &&
                    watchlists.TryGetValue(alias, out var watchlist))
                    foreach (var column in watchlist.Columns)
                        columns[column.Name] = new SchemaColumn(column.Name, column.Type);
                return new TableSymbol(columns.Values.Select(x => new ColumnSymbol(x.Name, ResolveType(x.Type))));
            }, Tabularity.Tabular, function.Parameters.Select(ToParameter).ToArray());
        }

        var cursor = cached.Symbols.Length;
        if (hasExtraTables)
            foreach (var table in extraTables!)
                members[cursor++] = ToTable(new SchemaTable(table.Name, table.Columns.Select(c => new SchemaColumn(c.Name, c.Type)).ToArray()));
        if (hasExtraFunctions)
            foreach (var function in extraFunctions!)
                members[cursor++] = ToFunction(function);

        return GlobalState.Default.WithDatabase(new DatabaseSymbol("KqlValidator", members));
    }

    private static CachedSchema BuildBase(EnvironmentSchema schema)
    {
        var members = new List<Symbol>(schema.Tables.Count + schema.Functions.Count);
        foreach (var table in schema.Tables.Values)
            members.Add(ToTable(table));

        var watchlistIndex = -1;
        SchemaFunction? watchlistFunction = null;
        foreach (var function in schema.Functions.Values)
        {
            if (function.Name.Equals("_GetWatchlist", StringComparison.OrdinalIgnoreCase))
            {
                watchlistIndex = members.Count;
                watchlistFunction = function;
            }
            members.Add(ToFunction(function));
        }

        var symbols = members.ToArray();
        var state = GlobalState.Default.WithDatabase(new DatabaseSymbol("KqlValidator", symbols));
        return new CachedSchema(state, symbols, watchlistIndex, watchlistFunction);
    }

    private static TableSymbol ToTable(SchemaTable table) =>
        new(table.Name, table.Columns.Select(x => new ColumnSymbol(x.Name, ResolveType(x.Type))));

    private static FunctionSymbol ToFunction(SchemaFunction function)
    {
        var parameters = function.Parameters.Select(ToParameter).ToArray();
        var outputColumns = function.OutputColumns?.Select(x => new ColumnSymbol(x.Name, ResolveType(x.Type))).ToArray() ?? [];

        if (function.RequiredInputColumn is not null || function.RequiresTabularInput)
        {
            var rowType = function.RequiredInputColumn is null
                ? new TableSymbol(Array.Empty<ColumnSymbol>())
                : new TableSymbol(new ColumnSymbol(function.RequiredInputColumn, ResolveType(function.RequiredInputType
                    ?? throw new ArgumentException($"Function '{function.Name}' specifies RequiredInputColumn '{function.RequiredInputColumn}' without RequiredInputType."))));
            var invokeParameters = new[] { new Parameter("T", rowType) }.Concat(parameters).ToArray();
            return new FunctionSymbol(
                function.Name,
                context =>
                {
                    var input = context.ArgumentTypes.OfType<TableSymbol>().FirstOrDefault() ?? context.RowScope;
                    if (!function.PreserveInput || input is null) return new TableSymbol(outputColumns);
                    return new TableSymbol(input.Members.OfType<ColumnSymbol>().Concat(outputColumns))
                        .WithInheritableProperties(input);
                },
                Tabularity.Tabular,
                invokeParameters);
        }

        if (function.ScalarReturnType is not null)
            return new FunctionSymbol(function.Name, ResolveType(function.ScalarReturnType), parameters);

        var output = new TableSymbol(outputColumns);
        return new FunctionSymbol(
            function.Name,
            context =>
            {
                if (!function.PreserveInput || context.RowScope is null)
                    return output;
                return new TableSymbol(context.RowScope.Members.OfType<ColumnSymbol>().Concat(outputColumns))
                    .WithInheritableProperties(context.RowScope);
            },
            Tabularity.Tabular,
            parameters);
    }

    private static FunctionSymbol ToFunction(FunctionDeclaration function)
    {
        var parameters = function.Parameters?.Select(x => new FunctionParameter(x.Name, x.Type, x.Optional)).ToArray() ?? [];
        var declaration = new SchemaFunction(
            function.Name,
            parameters,
            function.Returns.Columns?.Select(x => new SchemaColumn(x.Name, x.Type)).ToArray(),
            function.Returns.Kind.Equals("scalar", StringComparison.OrdinalIgnoreCase) ? function.Returns.Type : null,
            function.Returns.PreserveInput,
            RequiresTabularInput: function.Returns.PreserveInput);
        return ToFunction(declaration);
    }

    private static Parameter ToParameter(FunctionParameter parameter) =>
        new(parameter.Name, ResolveType(parameter.Type), minOccurring: parameter.Optional ? 0 : 1);

    public static ScalarSymbol ResolveType(string type) => ScalarTypes.GetSymbol(type.ToLowerInvariant())
        ?? throw new ArgumentException($"Unsupported KQL scalar type '{type}'.");
}
