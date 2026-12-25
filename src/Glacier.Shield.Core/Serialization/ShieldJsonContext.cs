namespace Glacier.Shield.Core.Serialization;

using System.Collections.Generic;
using System.Text.Json.Serialization;
using Glacier.Shield.Core.Entropy;
using Glacier.Shield.Core.Models;

public sealed record CycloneDxProperty(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("value")] string Value);

public sealed record CycloneDxToolComponent(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("properties")] IReadOnlyList<CycloneDxProperty> Properties);

public sealed record CycloneDxTools(
    [property: JsonPropertyName("components")] IReadOnlyList<CycloneDxToolComponent> Components);

public sealed record CycloneDxMetadata(
    [property: JsonPropertyName("timestamp")] string Timestamp,
    [property: JsonPropertyName("tools")] CycloneDxTools Tools,
    [property: JsonPropertyName("properties")] IReadOnlyList<CycloneDxProperty> Properties);

public sealed record CycloneDxCryptoProperties(
    [property: JsonPropertyName("assetType")] string AssetType,
    [property: JsonPropertyName("oid")] string? Oid = null,
    [property: JsonPropertyName("classicalSecurityLevel")] int? ClassicalSecurityLevel = null);

public sealed record CycloneDxOccurrence(
    [property: JsonPropertyName("location")] string Location,
    [property: JsonPropertyName("line")] int? Line = null);

public sealed record CycloneDxEvidence(
    [property: JsonPropertyName("occurrences")] IReadOnlyList<CycloneDxOccurrence> Occurrences);

public sealed record CycloneDxAssetComponent(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("bom-ref")] string BomRef,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("description")] string Description,
    [property: JsonPropertyName("cryptoProperties")] CycloneDxCryptoProperties CryptoProperties,
    [property: JsonPropertyName("evidence")] CycloneDxEvidence? Evidence,
    [property: JsonPropertyName("properties")] IReadOnlyList<CycloneDxProperty> Properties);

public sealed record CycloneDxBom(
    [property: JsonPropertyName("bomFormat")] string BomFormat,
    [property: JsonPropertyName("specVersion")] string SpecVersion,
    [property: JsonPropertyName("serialNumber")] string SerialNumber,
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("metadata")] CycloneDxMetadata Metadata,
    [property: JsonPropertyName("components")] IReadOnlyList<CycloneDxAssetComponent> Components);

public sealed record SarifMessage(
    [property: JsonPropertyName("text")] string Text);

public sealed record SarifRule(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("shortDescription")] SarifMessage ShortDescription,
    [property: JsonPropertyName("helpUri")] string? HelpUri = null);

public sealed record SarifDriver(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("semanticVersion")] string SemanticVersion,
    [property: JsonPropertyName("rules")] IReadOnlyList<SarifRule> Rules,
    [property: JsonPropertyName("properties")] Dictionary<string, string> Properties);

public sealed record SarifTool(
    [property: JsonPropertyName("driver")] SarifDriver Driver);

public sealed record SarifInvocation(
    [property: JsonPropertyName("executionSuccessful")] bool ExecutionSuccessful,
    [property: JsonPropertyName("properties")] Dictionary<string, string> Properties);

public sealed record SarifArtifactLocation(
    [property: JsonPropertyName("uri")] string Uri);

public sealed record SarifRegion(
    [property: JsonPropertyName("startLine")] int StartLine);

public sealed record SarifPhysicalLocation(
    [property: JsonPropertyName("artifactLocation")] SarifArtifactLocation ArtifactLocation,
    [property: JsonPropertyName("region")] SarifRegion? Region = null);

public sealed record SarifLogicalLocation(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("kind")] string Kind);

public sealed record SarifLocation(
    [property: JsonPropertyName("physicalLocation")] SarifPhysicalLocation? PhysicalLocation = null,
    [property: JsonPropertyName("logicalLocations")] IReadOnlyList<SarifLogicalLocation>? LogicalLocations = null);

public sealed record SarifResult(
    [property: JsonPropertyName("ruleId")] string RuleId,
    [property: JsonPropertyName("level")] string Level,
    [property: JsonPropertyName("message")] SarifMessage Message,
    [property: JsonPropertyName("locations")] IReadOnlyList<SarifLocation> Locations,
    [property: JsonPropertyName("properties")] Dictionary<string, string> Properties);

public sealed record SarifRun(
    [property: JsonPropertyName("tool")] SarifTool Tool,
    [property: JsonPropertyName("invocations")] IReadOnlyList<SarifInvocation> Invocations,
    [property: JsonPropertyName("results")] IReadOnlyList<SarifResult> Results,
    [property: JsonPropertyName("properties")] Dictionary<string, string> Properties);

public sealed record SarifLog(
    [property: JsonPropertyName("$schema")] string Schema,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("runs")] IReadOnlyList<SarifRun> Runs);

[JsonSourceGenerationOptions(
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(CycloneDxBom))]
[JsonSerializable(typeof(SarifLog))]
[JsonSerializable(typeof(ScanReport))]
[JsonSerializable(typeof(ProbeReport))]
[JsonSerializable(typeof(RecommendReport))]
[JsonSerializable(typeof(ConsolidatedReport))]
[JsonSerializable(typeof(DiagnosticCategory))]
[JsonSerializable(typeof(ProbeErrorKind))]
[JsonSerializable(typeof(ReportFormat))]
[JsonSerializable(typeof(ScanDiagnostic))]
[JsonSerializable(typeof(CryptoFinding))]
[JsonSerializable(typeof(RecommendationItem))]
[JsonSerializable(typeof(ReferenceLink))]
[JsonSerializable(typeof(TopActionSummary))]
[JsonSerializable(typeof(IReadOnlyList<TopActionSummary>))]
[JsonSerializable(typeof(IReadOnlyList<ReferenceLink>))]
[JsonSerializable(typeof(IReadOnlyList<ScanDiagnostic>))]
[JsonSerializable(typeof(IReadOnlyList<CryptoFinding>))]
[JsonSerializable(typeof(IReadOnlyList<RecommendationItem>))]
[JsonSerializable(typeof(TlsProbeDetails))]
[JsonSerializable(typeof(SshProbeDetails))]
[JsonSerializable(typeof(ScanSummary))]
[JsonSerializable(typeof(EntropyVerdict))]
[JsonSerializable(typeof(Sp80090BHealthResult))]
[JsonSerializable(typeof(EntropyAssessmentReport))]
[JsonSerializable(typeof(EntropyStartupSelfTestResult))]
[JsonSerializable(typeof(HybridEntropyAttestation))]
[JsonSerializable(typeof(IReadOnlyList<double>))]
public partial class ShieldJsonContext : JsonSerializerContext
{
}
