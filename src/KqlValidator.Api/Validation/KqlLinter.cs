using System.Text.Json;
using System.Text.RegularExpressions;
using KqlValidator.Contracts;
using Kusto.Language;

namespace KqlValidator.Validation;

public sealed partial class KqlLinter
{
    private const int RegexTimeoutMilliseconds = 250;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(RegexTimeoutMilliseconds);
    private static readonly HashSet<string> FallbackActionTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "AntivirusDetection", "AppControlCodeIntegrityPolicyBlocked", "AppControlExecutableAudited",
        "ConnectionFound", "CreateRemoteThreadApiCall", "FileCreated", "FileDeleted", "FileModified",
        "InboundConnectionAccepted", "LogonFailed", "LogonSuccess", "NetworkSignatureInspected",
        "OutboundConnectionAttempt", "ProcessCreated", "RegistryKeyCreated", "RegistryValueSet",
        "ScriptContent", "UsbDriveMount", "UserAccountAddedToLocalGroup"
    };

    private readonly IReadOnlySet<string> knownActionTypes;
    private readonly LintRuleCatalog rules;
    private readonly ColumnRelationCatalog relations;
    private readonly ColumnObservationCatalog observations;

    public KqlLinter(SchemaCatalog catalog, LintRuleCatalog rules)
    {
        knownActionTypes = catalog.ActionTypes.Count > 0 ? catalog.ActionTypes : FallbackActionTypes;
        this.rules = rules;
        relations = catalog.Relations;
        observations = catalog.Observations;
    }

    public IReadOnlyList<ValidationDiagnostic> Analyze(
        ValidateRequest request,
        LintPolicy policy,
        KustoCode code,
        CancellationToken cancellationToken = default)
    {
        var diagnostics = new List<ValidationDiagnostic>();
        var query = request.Query;
        var searchable = MaskComments(query);
        var structural = MaskStringLiterals(searchable);

        cancellationToken.ThrowIfCancellationRequested();
        Match(diagnostics, policy, searchable, UnscopedSearch(), "KQLH001",
            "Scope search to explicit tables with 'search in (...)'.", cancellationToken);
        Match(diagnostics, policy, searchable, WildcardSearch(), "KQLH002",
            "Search specific columns to reduce query work.", cancellationToken);
        Match(diagnostics, policy, searchable, UnscopedUnion(), "KQLH003",
            "Avoid broad union queries; enumerate only the required tables and time-bound each branch.", cancellationToken);
        Match(diagnostics, policy, searchable, RegexUsage(), "KQLH005",
            "Prefer parse or parse_json for structured values; reserve regular expressions for cases that require them.", cancellationToken);
        Match(diagnostics, policy, searchable, CalculatedFilter(), "KQLH007",
            "Filter source columns before calculating derived values when the query can preserve the same semantics.", cancellationToken);
        Match(diagnostics, policy, searchable, ExactCommandLine(), "KQLH008",
            "Exact command-line comparisons are brittle; scope by process filename and match or parse independent command-line components.", cancellationToken);
        Match(diagnostics, policy, searchable, DefaultJoin(), "KQLH009",
            "The default join flavor is innerunique and deduplicates the left side; specify kind=inner when every left-side row must be retained.", cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();
        AddTimeFilterDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddLateFilterDiagnostics(diagnostics, policy, structural);
        AddUnboundedResultDiagnostic(diagnostics, policy, structural);
        AddProcessIdDiagnostic(diagnostics, policy, searchable);
        AddActionTypeDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddAnomalousBehaviorLiteralDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddDetectionTextDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddWatchlistColumnDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddMicrosoftKustoDiagnostics(diagnostics, policy, searchable, cancellationToken);
        AddLargeParseDiagnostics(diagnostics, policy, request.Query, code, cancellationToken);
        diagnostics.AddRange(new SemanticLintInspector(rules, request, policy, code, cancellationToken, observations).Analyze());
        if (IsEnabled(policy, "KQLR001") || IsEnabled(policy, "KQLR002") || IsEnabled(policy, "KQLR003"))
            diagnostics.AddRange(new ColumnRelationInspector(relations, rules, code, cancellationToken).Analyze(query, code, policy));
        cancellationToken.ThrowIfCancellationRequested();
        AddTargetDiagnostics(diagnostics, policy, query);
        AddCommunityDiagnostics(diagnostics, policy, query, searchable, cancellationToken);
        return diagnostics;
    }

    private void AddLargeParseDiagnostics(
        List<ValidationDiagnostic> diagnostics,
        LintPolicy policy,
        string query,
        KustoCode code,
        CancellationToken cancellationToken)
    {
        if (!IsEnabled(policy, "KQLP007")) return;
        foreach (var parse in ParseStatementInspector.Find(code.Syntax, cancellationToken).Where(x => x.ExtractionCount > 5))
            diagnostics.Add(rules.CreateDiagnostic(query, "KQLP007",
                $"This parse statement extracts {parse.ExtractionCount} columns. Split it into statements of no more than five extractions to reduce processing time.",
                parse.Start, parse.Length));
    }

    private void AddTimeFilterDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        if (IsEnabled(policy, "KQLH010"))
        {
            var hasXdrTable = XdrTableStart().IsMatch(query);
            var hasTimeFilter = TimeFilter().IsMatch(query);
            if (hasXdrTable && !hasTimeFilter)
                diagnostics.Add(rules.CreateDiagnostic(query, "KQLH010",
                    "Add an early Timestamp or TimeGenerated filter to bound scanned data.", 0));
        }

        if (!IsEnabled(policy, "KQLH011")) return;
        foreach (Match join in JoinBranch().Matches(query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TimeFilter().IsMatch(join.Value))
                diagnostics.Add(rules.CreateDiagnostic(query, "KQLH011",
                    "Apply a time filter inside this join branch as well as on the left input.", join.Index, join.Length));
        }
    }

    private void AddLateFilterDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query)
    {
        if (!IsEnabled(policy, "KQLH012")) return;
        var expensive = ExpensiveOperation().Match(query);
        if (!expensive.Success)
            return;
        var filter = WherePipe().Match(query);
        if (!filter.Success || filter.Index > expensive.Index)
            diagnostics.Add(rules.CreateDiagnostic(query, "KQLH012",
                "Apply selective filters before parsing, extraction, regex, or row-wise string transformations.", expensive.Index, expensive.Length));
    }

    private void AddUnboundedResultDiagnostic(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query)
    {
        if (IsEnabled(policy, "KQLH013") && !RowBound().IsMatch(query))
            diagnostics.Add(rules.CreateDiagnostic(query, "KQLH013",
                "For exploratory hunting, use take, limit, top, count, or an aggregation to avoid unexpectedly large results.", Math.Max(0, query.Length - 1)));
    }

    private void AddProcessIdDiagnostic(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query)
    {
        if (!IsEnabled(policy, "KQLH014")) return;
        var pid = ProcessIdColumn().Match(query);
        if (pid.Success && !ProcessUniqueColumn().IsMatch(query))
            diagnostics.Add(rules.CreateDiagnostic(query, "KQLH014",
                "Process IDs are reused; identify a process with its unique ID or creation time.", pid.Index, pid.Length));
    }

    private void AddActionTypeDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        if (!IsEnabled(policy, "KQLX001")) return;
        foreach (Match match in ActionTypeLiteral().Matches(query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var value = match.Groups[1].Value;
            if (!knownActionTypes.Contains(value))
                diagnostics.Add(rules.CreateDiagnostic(query, "KQLX001",
                    $"'{value}' is not in the bundled XDR ActionType catalog; verify it against the current schema.",
                    match.Groups[1].Index, match.Groups[1].Length));
        }
    }

    private void AddAnomalousBehaviorLiteralDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        if (!IsEnabled(policy, "KQLX002")) return;
        foreach (Match invocation in AboutLiteral().Matches(query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var document = JsonDocument.Parse(invocation.Groups[1].Value);
                if (document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength() is < 1 or > 3)
                    throw new JsonException("filters must be an array containing one to three objects");

                foreach (var filter in document.RootElement.EnumerateArray())
                {
                    if (filter.ValueKind != JsonValueKind.Object || !filter.TryGetProperty("Kind", out var kind) || kind.ValueKind != JsonValueKind.String)
                        throw new JsonException("each filter requires a string Kind property");
                    if (filter.TryGetProperty("Value", out var value) && value.ValueKind != JsonValueKind.String)
                        throw new JsonException("Value must be a string when supplied");
                }
            }
            catch (JsonException exception)
            {
                diagnostics.Add(rules.CreateDiagnostic(query, "KQLX002",
                    $"Invalid GetAnomalousBehaviorsAbout literal: {exception.Message}. Use dynamic([{{\"Kind\":\"Account\",\"Value\":\"example\"}}]) with one to three objects; Kind is required and Value is an optional string.", invocation.Index, invocation.Length));
            }
        }
    }

    private void AddDetectionTextDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        Match(diagnostics, policy, query, ExactCommandLine(), "KQLD005",
            "Detection command-line logic should tolerate benign quoting, spacing, and argument ordering differences.", cancellationToken);
        Match(diagnostics, policy, query, DetectionRowLimit(), "KQLD006",
            "Avoid take or limit in alert queries; use a deterministic filter or aggregation instead.", cancellationToken);
    }

    private void AddWatchlistColumnDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        if (!IsEnabled(policy, "KQLS002") || !query.Contains("_GetWatchlist", StringComparison.OrdinalIgnoreCase))
            return;

        foreach (Match watchlist in GetWatchlistPipeline().Matches(query))
        {
            var pipeline = watchlist.Groups["pipeline"];
            var maskedPipeline = MaskStringLiterals(pipeline.Value);
            foreach (var column in OptionalWatchlistColumns)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var patterns = WatchlistColumnPatterns[column];
                if (patterns.ColumnIfExists.IsMatch(pipeline.Value)) continue;
                var usage = patterns.Usage.Match(maskedPipeline);
                if (!usage.Success) continue;

                var preferred = IsSimpleIdentifier(column)
                    ? $"| extend {column} = column_ifexists('{column}', '')"
                    : $"| extend ['{column}'] = column_ifexists('{column}', '')";
                diagnostics.Add(rules.CreateDiagnostic(query, "KQLS002",
                    $"'{column}' is not native to the Watchlist table and can be absent at deployment. Add {preferred} before referencing it.",
                    pipeline.Index + usage.Index, usage.Length));
            }
        }
    }

    private static bool IsSimpleIdentifier(string value) => SimpleIdentifier().IsMatch(value);

    private static readonly string[] OptionalWatchlistColumns =
    [
        "Asset Type", "Asset Id", "Asset Name", "Asset FQDN", "IP Address", "User Identifier", "User AAD Object Id",
        "User On-Prem Sid", "User Principal Name", "IP Subnet", "Range Name", "UserState", "Notification date",
        "Termination date", "Employee Id", "Email", "Associated Privileged Account ID", "Associated Privileged Account",
        "Service Identifier", "Service AAD Object Id", "Service On-Prem Sid", "Service Principal Name", "Owner User Identifier",
        "Owner User AAD Object Id", "Owner User On-Prem Sid", "Owner User Principal Name", "Tags",
    ];

    private sealed record ColumnPatterns(Regex ColumnIfExists, Regex Usage);

    private static readonly IReadOnlyDictionary<string, ColumnPatterns> WatchlistColumnPatterns =
        OptionalWatchlistColumns.ToDictionary(
            column => column,
            column => new ColumnPatterns(
                new Regex($"(?i)\\bcolumn_ifexists\\s*\\(\\s*['\"]{Regex.Escape(column)}['\"]\\s*,", RegexOptions.CultureInvariant, RegexTimeout),
                new Regex(
                    IsSimpleIdentifier(column)
                        ? $"(?i)(?<!['\"])\\b{Regex.Escape(column)}\\b"
                        : $"(?i)\\[\\s*['\"]{Regex.Escape(column)}['\"]\\s*\\]",
                    RegexOptions.CultureInvariant, RegexTimeout)),
            StringComparer.Ordinal);

    private bool IsEnabled(LintPolicy policy, string id) => policy.IsEnabled(id, rules.Get(id).DefaultSeverity);

    private void Match(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, Regex regex, string id, string message, CancellationToken cancellationToken)
    {
        if (!IsEnabled(policy, id)) return;
        foreach (Match match in regex.Matches(query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            diagnostics.Add(rules.CreateDiagnostic(query, id, message, match.Index, match.Length));
        }
    }

    private void AddMicrosoftKustoDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, CancellationToken cancellationToken)
    {
        Match(diagnostics, policy, query, ContainsTerm(), "KQLP001",
            "Use has when full-term matching is intended so Kusto can use the term index.", cancellationToken);
        Match(diagnostics, policy, query, RepeatedEquality(), "KQLP002",
            "Replace repeated equality comparisons on this column with in() or in~().", cancellationToken);
        Match(diagnostics, policy, query, BagUnpackWithoutSchema(), "KQLP003",
            "Declare an OutputSchema after bag_unpack() to avoid schema inference during query execution.", cancellationToken);
        Match(diagnostics, policy, query, FormatDateTimePredicate(), "KQLP004",
            "Compare datetime values or ranges directly in the where predicate.", cancellationToken);
        // Defender NRT compatibility probes reject the IPv4 helper function forms
        // suggested by this general query-performance hint.
        if (policy.Target != KqlTarget.DefenderNrt)
            Match(diagnostics, policy, query, HasIpv4Literal(), "KQLP006",
                "Use has_ipv4() or has_any_ipv4() for an IPv4 literal.", cancellationToken);
    }

    private void AddTargetDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string originalQuery)
    {
        if (originalQuery.Length > 10_000 && IsEnabled(policy, "KQLS001"))
            diagnostics.Add(rules.CreateDiagnostic(originalQuery, "KQLS001",
                $"Sentinel analytics rule queries cannot exceed 10,000 characters; this query is {originalQuery.Length} characters. Shorten it or move large literal lists and pattern data into a watchlist or other managed external source.", 10_000,
                originalQuery.Length - 10_000));
    }

    private void AddCommunityDiagnostics(
        List<ValidationDiagnostic> diagnostics, LintPolicy policy, string originalQuery, string searchableQuery, CancellationToken cancellationToken)
    {
        Match(diagnostics, policy, searchableQuery, DisplayNameIdentity(), "KQLQ001",
            "Prefer a stable identifier over this display-name comparison when the source exposes one.", cancellationToken);

        if (IsEnabled(policy, "KQLQ002") &&
            DeviceProcessEventsTable().IsMatch(searchableQuery) &&
            FileNamePredicate().IsMatch(searchableQuery) &&
            !OriginalFileNameColumn().IsMatch(searchableQuery))
        {
            var fileName = FileNameColumn().Match(searchableQuery);
            diagnostics.Add(rules.CreateDiagnostic(originalQuery, "KQLQ002",
                "Consider matching ProcessVersionInfoOriginalFileName as well as FileName to tolerate renamed binaries.",
                fileName.Index, fileName.Length));
        }

        if (IsEnabled(policy, "KQLQ003"))
        {
            foreach (Match exclusion in InlineExclusion().Matches(searchableQuery))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var lineStart = originalQuery.LastIndexOf('\n', Math.Max(0, exclusion.Index - 1)) + 1;
                var lineEnd = originalQuery.IndexOf('\n', exclusion.Index);
                if (lineEnd < 0) lineEnd = originalQuery.Length;
                var lineWithoutStrings = MaskStringLiterals(originalQuery[lineStart..lineEnd]);
                if (!lineWithoutStrings.Contains("//", StringComparison.Ordinal))
                    diagnostics.Add(rules.CreateDiagnostic(originalQuery, "KQLQ003",
                        "Document the reason and ownership for this inline exclusion or allowlist.", exclusion.Index, exclusion.Length));
            }
        }

        Match(diagnostics, policy, searchableQuery, SentinelNrtCorrelation(), "KQLQ004",
            "Sentinel NRT joins and unions can miss events that arrive in different ingestion windows; prefer a single-event NRT rule when possible.", cancellationToken);
    }

    internal static SourceSpan Span(string query, int start, int length)
    {
        start = Math.Clamp(start, 0, query.Length);
        var prefix = query.AsSpan(0, start);
        var lastLine = prefix.LastIndexOf('\n');
        var line = lastLine < 0 ? 1 : prefix.Count('\n') + 1;
        return new SourceSpan(start, Math.Max(0, Math.Min(length, query.Length - start)), line, start - lastLine);
    }

    // String literals are matched first and kept verbatim so a "//" inside a literal
    // (for example a URL) is never mistaken for a line comment.
    private static string MaskComments(string query) => StringOrComment().Replace(
        query,
        static m => m.Groups["literal"].Success ? m.Value : BlankPreservingNewlines(m.Value));

    private static string BlankPreservingNewlines(string text)
    {
        if (!text.Contains('\n') && !text.Contains('\r'))
            return new string(' ', text.Length);
        var buffer = new char[text.Length];
        for (var i = 0; i < text.Length; i++)
            buffer[i] = text[i] is '\r' or '\n' ? text[i] : ' ';
        return new string(buffer);
    }

    private static string MaskStringLiterals(string query) => StringLiteral().Replace(
        query,
        static match => new string(' ', match.Length));

    [GeneratedRegex("""(?<literal>@"(?:""|[^"])*"|@'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\r\n]*|/\*[\s\S]*?\*/""", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    internal static partial Regex StringOrComment();
    [GeneratedRegex("(?<!\\[)'(?:''|[^'])*'|(?<!\\[)\"(?:\"\"|[^\"])*\"", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex StringLiteral();
    [GeneratedRegex(@"^[A-Za-z_]\w*$", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex SimpleIdentifier();
    [GeneratedRegex(@"(?im)^\s*(Device|Email|Identity|CloudApp|Alert|Behavior)[A-Za-z]+\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex XdrTableStart();
    [GeneratedRegex(@"(?i)\b(?:Timestamp|TimeGenerated)\s*(?:>=?|\b(?:between|in)\b)", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex TimeFilter();
    [GeneratedRegex(@"(?i)\|\s*where\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex WherePipe();
    [GeneratedRegex(@"(?i)\b(?:take|limit|top|summarize|count)\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex RowBound();
    [GeneratedRegex(@"(?i)\b(?:ProcessId|InitiatingProcessId)\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex ProcessIdColumn();
    [GeneratedRegex(@"(?i)\b(?:ProcessUniqueId|InitiatingProcessUniqueId|ProcessCreationTime|InitiatingProcessCreationTime)\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex ProcessUniqueColumn();
    [GeneratedRegex(@"(?i)\bDeviceProcessEvents\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex DeviceProcessEventsTable();
    [GeneratedRegex(@"(?i)\b(?:InitiatingProcess)?FileName\s*(?:==|=~|in~?)", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex FileNamePredicate();
    [GeneratedRegex(@"(?i)\b(?:Initiating)?ProcessVersionInfoOriginalFileName\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex OriginalFileNameColumn();
    [GeneratedRegex(@"(?i)\b(?:InitiatingProcess)?FileName\b", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex FileNameColumn();
    [GeneratedRegex(@"(?im)(?:^|;)\s*search\s+(?!in\s*\()", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex UnscopedSearch();
    [GeneratedRegex(@"(?i)\b(?:search|where)\b[^\r\n|;]*\*\s*(?:has|contains|matches|==|=~)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex WildcardSearch();
    [GeneratedRegex(@"(?im)(?:^|\|)\s*union\s+(?:\*|withsource\s*=)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex UnscopedUnion();
    [GeneratedRegex(@"(?i)\b(?:matches\s+regex|extract(?:_all)?\s*\()", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex RegexUsage();
    [GeneratedRegex(@"(?is)\|\s*extend\s+(?<name>[A-Za-z_]\w*)\s*=[^;]*?\|\s*where\s+\k<name>\b", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex CalculatedFilter();
    [GeneratedRegex("""(?i)\b(?:ProcessCommandLine|InitiatingProcessCommandLine)\s*==\s*["']""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex ExactCommandLine();
    [GeneratedRegex(@"(?i)\|\s*join\b(?!(?:\s+hint\.\w+\s*=\s*\S+)*\s+kind\s*=)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex DefaultJoin();
    [GeneratedRegex(@"(?is)\|\s*join(?:\s+kind\s*=\s*\w+)?\s*\((.*?)\)\s*on\b", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex JoinBranch();
    [GeneratedRegex(@"(?i)(?:\|\s*parse\b|\b(?:parse_json|parse_xml|extractjson|extract|extract_all|replace|trim|substring|tolower|toupper)\s*\(|matches\s+regex)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex ExpensiveOperation();
    [GeneratedRegex("""(?i)\bActionType\s*(?:==|=~)\s*["']([^"']+)["']""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex ActionTypeLiteral();
    [GeneratedRegex(@"(?is)GetAnomalousBehaviorsAbout\s*\(\s*dynamic\s*\(\s*(\[.*?\])\s*\)\s*\)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex AboutLiteral();
    [GeneratedRegex(@"(?i)\b(?:take|limit)\s+(?:\d+|[A-Za-z_]\w*)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex DetectionRowLimit();
    [GeneratedRegex("""(?i)\bcontains(?:_cs)?\s*["'][A-Za-z0-9_]{4,}["']""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex ContainsTerm();
    [GeneratedRegex("""(?i)\b(?<column>[A-Za-z_]\w*)\s*(?<operator>==|=~)\s*["'][^"']+["'](?:\s+or\s+\k<column>\s*\k<operator>\s*["'][^"']+["'])+""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex RepeatedEquality();
    [GeneratedRegex(@"(?i)\bevaluate\s+bag_unpack\s*\([^\r\n|;]*\)(?!\s*:)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex BagUnpackWithoutSchema();
    [GeneratedRegex(@"(?i)\|\s*where\b[^\r\n|;]*\bformat_datetime\s*\(", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex FormatDateTimePredicate();
    [GeneratedRegex("""(?i)\bhas(?:_cs)?\s*["'](?:\d{1,3}\.){3}\d{1,3}["']""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex HasIpv4Literal();
    [GeneratedRegex("""(?i)\b(?:AccountName|AccountDisplayName|DeviceName|ApplicationName|AppDisplayName)\s*(?:==|=~|in~?)\s*["']""", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex DisplayNameIdentity();
    [GeneratedRegex(@"(?i)\|\s*where\b[^\r\n|;]*(?:!=|!~|!in\b|!contains\b|!has\b)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex InlineExclusion();
    [GeneratedRegex(@"(?is)_GetWatchlist\s*\([^)]*\)(?<pipeline>.*?)(?=;|$)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex GetWatchlistPipeline();
    [GeneratedRegex(@"(?im)(?:^|\|)\s*(?:join\b|union\b)", RegexOptions.None, RegexTimeoutMilliseconds)]
    private static partial Regex SentinelNrtCorrelation();
}
