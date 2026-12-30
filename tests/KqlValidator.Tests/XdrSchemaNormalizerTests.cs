using KqlValidator.SchemaSync;

namespace KqlValidator.Tests;

public sealed class XdrSchemaNormalizerTests
{
    [Fact]
    public void Normalize_only_imports_explicit_Defender_tables()
    {
        var result = XdrSchemaNormalizer.Normalize("""
            [
              {"Name":"DeviceEvents","UsxResourceType":"Defender","Schema":[
                {"Name":"Timestamp","Type":"DateTime"},
                {"Name":"ReportId","Type":"Int64"}
              ]},
              {"Name":"SigninLogs","Schema":[]},
              {"Name":"SecurityEvent","UsxResourceType":"Sentinel","Schema":[]},
              {"Name":"Unknown","UsxResourceType":null,"Schema":[]},
              {"Name":"Future","UsxResourceType":"Other","Schema":[]}
            ]
            """);

        var table = Assert.Single(result["tables"]!.AsArray())!;
        Assert.Equal("DeviceEvents", table["name"]!.GetValue<string>());
        var columns = table["columns"]!.AsArray();
        Assert.Equal("ReportId", columns[0]!["name"]!.GetValue<string>());
        Assert.Equal("long", columns[0]!["type"]!.GetValue<string>());
        Assert.Equal("datetime", columns[1]!["type"]!.GetValue<string>());
    }

    [Fact]
    public void Normalize_filters_before_reading_non_Defender_schema()
    {
        var result = XdrSchemaNormalizer.Normalize("""
            [{"Name":"SentinelOnly"}, {"UsxResourceType":"Sentinel"}]
            """);

        Assert.Empty(result["tables"]!.AsArray());
    }

    [Fact]
    public void Normalize_rejects_duplicate_Defender_tables()
    {
        Assert.Throws<InvalidDataException>(() => XdrSchemaNormalizer.Normalize("""
            [
              {"Name":"DeviceEvents","UsxResourceType":"Defender","Schema":[]},
              {"Name":"deviceevents","UsxResourceType":"Defender","Schema":[]}
            ]
            """));
    }

    [Fact]
    public void Normalize_preserves_kql_primitive_types_int_long_bool_and_real()
    {
        var xdr = XdrSchemaNormalizer.Normalize("""
            [
              {"Name":"DeviceProcessEvents","UsxResourceType":"Defender","Schema":[
                {"Name":"ProcessId","Type":"int"},
                {"Name":"ReportId","Type":"long"},
                {"Name":"IsRemote","Type":"bool"},
                {"Name":"Score","Type":"real"}
              ]}
            ]
            """);

        var xdrColumns = xdr["tables"]!.AsArray()[0]!["columns"]!.AsArray()
            .ToDictionary(c => c!["name"]!.GetValue<string>(), c => c!["type"]!.GetValue<string>());
        Assert.Equal("int", xdrColumns["ProcessId"]);
        Assert.Equal("long", xdrColumns["ReportId"]);
        Assert.Equal("bool", xdrColumns["IsRemote"]);
        Assert.Equal("real", xdrColumns["Score"]);

        var source = new OfficialXdrTableSource(
            "DeviceProcessEvents",
            "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table",
            "https://raw.githubusercontent.com/MicrosoftDocs/defender-docs/public/defender-xdr/advanced-hunting-deviceprocessevents-table.md");
        var markdown = """
            # DeviceProcessEvents table in the advanced hunting schema

            | Column name | Data type | Description |
            | --- | --- | --- |
            | ProcessId | int | Process ID |
            | ReportId | long | Event identifier |
            | IsRemote | bool | Remote flag |
            | Score | real | Risk score |
            """;

        var official = OfficialXdrTableNormalizer.Normalize(source, markdown);
        var officialColumns = official["columns"]!.AsArray()
            .ToDictionary(c => c!["name"]!.GetValue<string>(), c => c!["type"]!.GetValue<string>());
        Assert.Equal("int", officialColumns["ProcessId"]);
        Assert.Equal("long", officialColumns["ReportId"]);
        Assert.Equal("bool", officialColumns["IsRemote"]);
        Assert.Equal("real", officialColumns["Score"]);
    }
}
