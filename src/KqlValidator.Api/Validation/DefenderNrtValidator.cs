using System.Collections.Frozen;
using System.Text.RegularExpressions;
using KqlValidator.Contracts;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace KqlValidator.Validation;

/// <summary>Applies the Defender continuous-NRT constraints after semantic table/column binding.</summary>
public sealed partial class DefenderNrtValidator
{
    private const int RegexTimeoutMilliseconds = 250;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(RegexTimeoutMilliseconds);

    private static readonly FrozenSet<string> XdrTables = new[]
    {
        "AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
        "DeviceImageLoadEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceInfo",
        "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents",
        "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] UnifiedOnlyTables =
    [
        // The Microsoft NRT table list prints "ABAPAuditLog_C", a truncation of the SAP
        // connector table ABAPAuditLog_CL (docs feedback has been submitted).
        "ABAPAuditLog_CL", "ABAPChangeDocsLog_CL", "AuditLogs", "AWSCloudTrail", "AWSGuardDuty", "AzureActivity",
        "CommonSecurityLog", "GCPAuditLogs", "MicrosoftGraphActivityLogs", "OfficeActivity", "Okta_CL", "OktaV2_CL",
        "ProofpointPOD", "ProofPointTAPClicksPermitted_CL", "ProofPointTAPMessagesDelivered_CL", "SecurityAlert",
        "SecurityEvent", "SigninLogs",
    ];

    private static readonly FrozenSet<string> UnifiedTables = XdrTables.Concat(UnifiedOnlyTables)
        .ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly IReadOnlySet<string> AllowedTabularOperators = AzureMonitorTransformationFeatures.AllowedPipeOperators;

    private static readonly IReadOnlySet<string> ScalarTypes = AzureMonitorTransformationFeatures.ScalarTypes;

    [GeneratedRegex("""(?<literal>@"(?:""|[^"])*"|@'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\r\n]*|/\*[\s\S]*?\*/""", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex StringOrComment();
    [GeneratedRegex(@"(?im)(?:^|[;|])\s*(?:join\b|union\b)|\bexternaldata\s*\(", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex MultiInput();
    [GeneratedRegex(@"(?im)(?:^|;)\s*let\s+(?<name>[A-Za-z_]\w*)\s*=\s*\((?<parameters>[^)]*)\)\s*\{", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex LocalFunction();
    [GeneratedRegex("""(?is)\bmatches\s+regex\s+(?<value>@"(?:""|[^"])*"|@'(?:''|[^'])*'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_]\w*|[^\s|;]+)""", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex RegexRhs();
    [GeneratedRegex(@"(?im)\|\s*where\b(?<predicate>[^|;]*)", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex WhereClause();
    [GeneratedRegex(@"(?i)(?:(?:==|=~|!=|!~|<=|>=|=|<|>)\s*\b(?<field>TimeGenerated|ingestion_time|Timestamp)\b\s*(?:\(\s*\))?|\b(?<field>TimeGenerated|ingestion_time|Timestamp)\b\s*(?:\(\s*\))?\s*(?:(?:==|=~|!=|!~|<=|>=|=|<|>)\s*|!?between\b|!?in~?\b))", RegexOptions.CultureInvariant, RegexTimeoutMilliseconds)]
    private static partial Regex DefaultTemporal();

    private readonly LintRuleCatalog rules;
    private readonly DefenderNrtFeatures features;

    public DefenderNrtValidator(LintRuleCatalog rules, DefenderNrtFeatures? features = null)
    {
        this.rules = rules;
        this.features = features ?? new DefenderNrtFeatures();
    }

    public IReadOnlyList<ValidationDiagnostic> Analyze(
        ValidateRequest request,
        LintPolicy policy,
        IReadOnlyList<string> referencedTables,
        IReadOnlyList<string> referencedColumns,
        KustoCode code,
        CancellationToken cancellationToken = default)
    {
        var target = LintRuleCatalog.ResolveTarget(request);
        if (target is not (KqlTarget.DefenderNrt or KqlTarget.SentinelNrt))
            return [];

        var diagnostics = new List<ValidationDiagnostic>();
        var query = request.Query;
        var searchable = MaskCommentsAndStrings(query);

        // Sentinel NRT has separate constraints. The shared time-filter warning is
        // still useful because ingestion-time and event-time predicates can skip events.
        if (target == KqlTarget.SentinelNrt)
        {
            AddTimeFilterDiagnostics(diagnostics, policy, query, searchable, code, cancellationToken);
            return diagnostics;
        }

        AddTableDiagnostics(diagnostics, policy, query, referencedTables, referencedColumns, request.Environment);
        AddStructuralDiagnostics(diagnostics, policy, query, searchable, cancellationToken);
        AddFeatureDiagnostics(diagnostics, policy, query, code, cancellationToken);
        AddRegexDiagnostics(diagnostics, policy, query, code, cancellationToken);
        AddTimeFilterDiagnostics(diagnostics, policy, query, searchable, code, cancellationToken);
        return diagnostics;
    }

    private void AddTableDiagnostics(
        List<ValidationDiagnostic> diagnostics,
        LintPolicy policy,
        string query,
        IReadOnlyList<string> referencedTables,
        IReadOnlyList<string> referencedColumns,
        KqlEnvironment environment)
    {
        if (referencedTables.Count != 1)
        {
            var names = referencedTables.Count == 0 ? "no database table" : string.Join(", ", referencedTables);
            Add(diagnostics, policy, query, "KQLN001",
                $"Defender continuous NRT rules must reference exactly one table; this query references {names}.", 0);
        }

        var allowed = environment == KqlEnvironment.Unified ? UnifiedTables : XdrTables;

        foreach (var table in referencedTables.Where(table => !allowed.Contains(table)))
        {
            var span = FindIdentifier(query, table);
            Add(diagnostics, policy, query, "KQLN003",
                $"'{table}' is not supported by Defender continuous NRT rules in the {environment.ToString().ToLowerInvariant()} environment.", span.Start, span.Length);
        }

        if (referencedTables.Contains("EmailEvents", StringComparer.OrdinalIgnoreCase))
        {
            foreach (var column in referencedColumns.Where(column => column is "LatestDeliveryLocation" or "LatestDeliveryAction"))
            {
                var span = FindIdentifier(query, column);
                Add(diagnostics, policy, query, "KQLN006",
                    $"EmailEvents column '{column}' is not supported by Defender continuous NRT rules.", span.Start, span.Length);
            }
        }
    }

    private void AddStructuralDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, string searchable, CancellationToken cancellationToken)
    {
        foreach (Match match in MultiInput().Matches(searchable))
        {
            cancellationToken.ThrowIfCancellationRequested();
            Add(diagnostics, policy, query, "KQLN001",
                "Defender continuous NRT rules do not support join, union, or externaldata. Rewrite this as a single-input query or use a scheduled detection.", match.Index, match.Length);
        }

        foreach (Match match in StringOrComment().Matches(query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (match.Groups["literal"].Success) continue;
            Add(diagnostics, policy, query, "KQLN002",
                "Defender continuous NRT rules do not support comments in deployed KQL. Remove the comment or use a scheduled target if comments must remain.", match.Index, match.Length);
        }
    }

    private void AddFeatureDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, KustoCode code, CancellationToken cancellationToken)
    {
        var localFunctions = CollectLocalScalarFunctions(diagnostics, policy, query, code, cancellationToken);
        SyntaxElement.WalkNodes(code.Syntax, node =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (node is QueryOperator operation && operation.GetChild(0) is SyntaxToken token && !AllowedTabularOperators.Contains(token.Text))
                Add(diagnostics, policy, query, "KQLN004",
                    $"'{token.Text}' is outside the Defender NRT tabular operator catalog. Use a supported operator or a scheduled detection.", token.TextStart, token.Width);
            var feature = DefenderNrtFeatures.GetUse(node);
            if (feature is null || feature.Kind == "function" && localFunctions.Contains(feature.Name) || features.Supports(feature))
                return;
            var display = feature.Kind == "function" ? $"{feature.Name}()" : feature.Name;
            Add(diagnostics, policy, query, "KQLN004",
                $"'{display}' with {feature.Shape} operands ({string.Join(", ", feature.ArgumentTypes)}) is outside the Defender NRT support catalog. Check this query with the compatibility endpoint or use a scheduled detection.",
                feature.Start, feature.Length);
        });
    }

    private HashSet<string> CollectLocalScalarFunctions(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, KustoCode code, CancellationToken cancellationToken)
    {
        var functions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var foundAst = false;
        SyntaxElement.WalkNodes(code.Syntax, node =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (node is not LetStatement { Expression: Kusto.Language.Syntax.FunctionDeclaration declaration } let)
                return;
            foundAst = true;
            var scalar = declaration.Parameters.Parameters.All(parameter =>
                parameter.Element.NameAndType.Type is PrimitiveTypeExpression primitive &&
                ScalarTypes.Contains(primitive.Type.Text));
            if (scalar)
                functions.Add(let.Name.SimpleName);
            else
                Add(diagnostics, policy, query, "KQLN004",
                    "Defender continuous NRT rules support user-defined functions only when every argument is scalar.", let.TextStart, let.Width);
        });
        if (!foundAst)
        {
            foreach (Match match in LocalFunction().Matches(MaskCommentsAndStrings(query)))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var parameters = match.Groups["parameters"].Value;
                var scalar = parameters.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                    .All(parameter => parameter.Split(':', 2) is [_, var type] && ScalarTypes.Contains(type.Split('=', 2)[0].Trim()));
                if (scalar)
                    functions.Add(match.Groups["name"].Value);
                else
                    Add(diagnostics, policy, query, "KQLN004",
                        "Defender continuous NRT rules support user-defined functions only when every argument is scalar.", match.Index, match.Length);
            }
        }
        return functions;
    }

    private void AddRegexDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, KustoCode code, CancellationToken cancellationToken)
    {
        var verifiedOperands = new HashSet<int>();
        SyntaxElement.WalkNodes(code.Syntax, node =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (node is BinaryExpression { Right: NameReference } binary &&
                DefenderNrtFeatures.GetUse(binary) is { Name: "matches regex" } feature && features.ObservedSupport(feature) == true)
                verifiedOperands.Add(binary.Right.TextStart);
        });
        foreach (Match match in RegexRhs().Matches(MaskComments(query)))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var value = match.Groups["value"];
            if (verifiedOperands.Contains(value.Index) || IsNrtRegexLiteral(value.Value))
                continue;
            Add(diagnostics, policy, query, "KQLN005",
                "The right side of matches regex must be a correctly escaped KQL string literal for Defender continuous NRT rules.", value.Index, value.Length);
        }
    }

    private void AddTimeFilterDiagnostics(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, string searchable, KustoCode code, CancellationToken cancellationToken)
    {
        HashSet<string>? aliases = null;
        SyntaxElement.WalkNodes(code.Syntax, node =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var expressions = node switch
            {
                ExtendOperator extend => extend.Expressions,
                ProjectOperator project => project.Expressions,
                _ => null,
            };
            if (expressions is null) return;
            foreach (var item in expressions)
            {
                if (item.Element is not SimpleNamedExpression named) continue;
                var target = UnwrapSimpleName(named.Expression);
                if (target is null) continue;
                var isTemporal = target.Equals("Timestamp", StringComparison.OrdinalIgnoreCase) ||
                    target.Equals("TimeGenerated", StringComparison.OrdinalIgnoreCase) ||
                    (aliases is not null && aliases.Contains(target));
                if (!isTemporal) continue;
                aliases ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Timestamp", "TimeGenerated", "ingestion_time" };
                aliases.Add(named.Name.SimpleName);
            }
        });

        Regex temporal;
        if (aliases is null)
            temporal = DefaultTemporal();
        else
        {
            var alternatives = string.Join("|", aliases.Select(Regex.Escape).OrderByDescending(name => name.Length));
            temporal = new Regex(
                $@"(?i)(?:(?:==|=~|!=|!~|<=|>=|=|<|>)\s*\b(?<field>{alternatives})\b\s*(?:\(\s*\))?|\b(?<field>{alternatives})\b\s*(?:\(\s*\))?\s*(?:(?:==|=~|!=|!~|<=|>=|=|<|>)\s*|!?between\b|!?in~?\b))",
                RegexOptions.CultureInvariant, RegexTimeout);
        }

        foreach (Match clause in WhereClause().Matches(searchable))
        {
            cancellationToken.ThrowIfCancellationRequested();
            foreach (Match predicate in temporal.Matches(clause.Groups["predicate"].Value))
            {
                var start = clause.Groups["predicate"].Index + predicate.Index;
                Add(diagnostics, policy, query, "KQLN007",
                    "Time filters can skip qualifying events in continuous NRT rules; remove this temporal predicate or use a scheduled detection.", start, predicate.Length);
            }
        }
    }

    private static string? UnwrapSimpleName(Expression expression)
    {
        while (expression is ParenthesizedExpression parenthesized)
            expression = parenthesized.Expression;
        return expression is NameReference name ? name.SimpleName : null;
    }

    private void Add(List<ValidationDiagnostic> diagnostics, LintPolicy policy, string query, string ruleId, string message, int start, int length = 1)
    {
        var diagnostic = rules.CreateDiagnostic(query, ruleId, message, start, Math.Max(1, length));
        if (policy.IsEnabled(ruleId, diagnostic.Severity))
            diagnostics.Add(diagnostic);
    }

    private static bool IsNrtRegexLiteral(string value)
    {
        if (value.Length < 2) return false;
        var verbatim = value[0] == '@';
        var offset = verbatim ? 1 : 0;
        if (value.Length < offset + 2 || (value[offset] is not '\'' and not '\"') || value[^1] != value[offset]) return false;
        if (verbatim) return true;

        var body = value[(offset + 1)..^1];
        for (var index = 0; index < body.Length; index++)
        {
            if (body[index] != '\\') continue;
            if (++index >= body.Length || body[index] is not ('\\' or '\'' or '"' or 'n' or 'r' or 't')) return false;
        }
        return true;
    }

    private static (int Start, int Length) FindIdentifier(string query, string identifier)
    {
        // An instance regex keeps per-request patterns out of the process-wide static regex cache.
        var match = new Regex($@"(?i)\b{Regex.Escape(identifier)}\b", RegexOptions.CultureInvariant, RegexTimeout).Match(query);
        return match.Success ? (match.Index, match.Length) : (0, 1);
    }

    private static string MaskCommentsAndStrings(string query) =>
        StringOrComment().Replace(query, static match => BlankPreservingNewlines(match.Value));

    private static string MaskComments(string query) =>
        StringOrComment().Replace(query, static match => match.Groups["literal"].Success ? match.Value : BlankPreservingNewlines(match.Value));

    private static string BlankPreservingNewlines(string text)
    {
        if (!text.Contains('\n') && !text.Contains('\r'))
            return new string(' ', text.Length);
        var buffer = new char[text.Length];
        for (var i = 0; i < text.Length; i++)
            buffer[i] = text[i] is '\r' or '\n' ? text[i] : ' ';
        return new string(buffer);
    }
}
