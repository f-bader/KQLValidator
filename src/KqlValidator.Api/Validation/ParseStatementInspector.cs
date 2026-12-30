using Kusto.Language.Syntax;

namespace KqlValidator.Validation;

internal static class ParseStatementInspector
{
    public static IReadOnlyList<ParseStatementInfo> Find(SyntaxNode syntax, CancellationToken cancellationToken)
    {
        var statements = new List<ParseStatementInfo>();
        SyntaxElement.WalkNodes(syntax, node =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (node is not ParseOperator parse)
                return;

            var count = 0;
            SyntaxElement.WalkNodes(parse, child =>
            {
                if (child.Kind == SyntaxKind.NameDeclaration)
                    count++;
            }, fnDescend: child => !ReferenceEquals(child, parse.Expression) && !ReferenceEquals(child, parse.Parameters));
            var isRegex = parse.Parameters.Any(parameter =>
                parameter.Name.SimpleName.Equals("kind", StringComparison.OrdinalIgnoreCase) &&
                (parameter.Expression is NameReference kindName
                    ? kindName.SimpleName.Equals("regex", StringComparison.OrdinalIgnoreCase)
                    : parameter.Expression.ConstantValue is string kindValue && kindValue.Equals("regex", StringComparison.OrdinalIgnoreCase)));
            statements.Add(new(parse.TextStart, parse.Width, count, isRegex));
        });
        return statements;
    }
}

internal sealed record ParseStatementInfo(int Start, int Length, int ExtractionCount, bool IsRegex);
