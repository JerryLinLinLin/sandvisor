using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Translates structured <see cref="TelemetryFilterGroup"/> predicates into allowlisted,
/// fully parameterized SQLite <c>WHERE</c> fragments. Column expressions come exclusively
/// from compile-time tables and user values are bound strictly as <see cref="SqliteParameter"/>s.
/// </summary>
internal static class TelemetryFilterSqlBuilder
{
    private enum FieldKind
    {
        Text = 0,
        Integer = 1,
        ByteSize = 2,
        BooleanEnum = 3,
        NetworkDestination = 4,
        TelemetrySource = 5,
        ApiCategory = 6,
        ApiFlagged = 7,
        ArtifactSource = 8,
        SignalSeverity = 9,
        TrustLevel = 10,
        UnifiedSourceMask = 11,
        UnifiedSubcategory = 12,
        UnifiedNetworkDestination = 13,
        ProcessDetections = 14,
        UnifiedApiFlagged = 15,
    }

    private enum BoolDomain
    {
        None = 0,
        ProcessStatus = 1,
        BooleanFlag = 3,
        PersistenceFlag = 4,
        NetworkStatus = 5,
    }

    private readonly record struct FieldSpec(
        string ColumnExpression,
        FieldKind Kind,
        BoolDomain BoolDomain = BoolDomain.None);

    private static readonly Dictionary<string, FieldSpec> s_processFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["pid"] = new("process_id", FieldKind.Integer),
        ["ppid"] = new("parent_process_id", FieldKind.Integer),
        ["name"] = new("image_name", FieldKind.Text),
        ["imagename"] = new("image_name", FieldKind.Text),
        ["path"] = new("image_path", FieldKind.Text),
        ["imagepath"] = new("image_path", FieldKind.Text),
        ["commandline"] = new("command_line", FieldKind.Text),
        ["status"] = new("is_alive", FieldKind.BooleanEnum, BoolDomain.ProcessStatus),
        ["method"] = new("creation_method", FieldKind.Text),
        ["creationmethod"] = new("creation_method", FieldKind.Text),
        ["detections"] = new("instance_key", FieldKind.ProcessDetections),
    };

    private static readonly Dictionary<string, FieldSpec> s_artifactFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["name"] = new("file_name", FieldKind.Text),
        ["filename"] = new("file_name", FieldKind.Text),
        ["path"] = new("normalized_path", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["size"] = new("size_bytes", FieldKind.ByteSize),
        ["action"] = new("initial_action", FieldKind.Text),
        ["source"] = new("source", FieldKind.ArtifactSource),
        ["extractable"] = new("can_extract", FieldKind.BooleanEnum, BoolDomain.BooleanFlag),
    };

    private static readonly Dictionary<string, FieldSpec> s_fileFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("sequence", FieldKind.Integer),
        ["sequence"] = new("sequence", FieldKind.Integer),
        ["action"] = new("action", FieldKind.Text),
        ["path"] = new("path", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["size"] = new("size_bytes", FieldKind.ByteSize),
        ["extractable"] = new("can_extract", FieldKind.BooleanEnum, BoolDomain.BooleanFlag),
    };

    private static readonly Dictionary<string, FieldSpec> s_registryFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("sequence", FieldKind.Integer),
        ["sequence"] = new("sequence", FieldKind.Integer),
        ["action"] = new("action", FieldKind.Text),
        ["key"] = new("key_path", FieldKind.Text),
        ["keypath"] = new("key_path", FieldKind.Text),
        ["valuename"] = new("value_name", FieldKind.Text),
        ["valuedata"] = new("value_data", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["persistence"] = new("is_persistence", FieldKind.BooleanEnum, BoolDomain.PersistenceFlag),
    };

    private static readonly Dictionary<string, FieldSpec> s_networkFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("sequence", FieldKind.Integer),
        ["sequence"] = new("sequence", FieldKind.Integer),
        ["protocol"] = new("protocol", FieldKind.Text),
        ["destination"] = new("TRIM(COALESCE(domain_name, '') || ' ' || COALESCE(remote_endpoint, ''))", FieldKind.NetworkDestination),
        ["endpoint"] = new("TRIM(COALESCE(domain_name, '') || ' ' || COALESCE(remote_endpoint, ''))", FieldKind.NetworkDestination),
        ["port"] = new("remote_port", FieldKind.Integer),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["status"] = new("is_blocked", FieldKind.BooleanEnum, BoolDomain.NetworkStatus),
    };

    private static readonly Dictionary<string, FieldSpec> s_apiFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("sequence", FieldKind.Integer),
        ["sequence"] = new("sequence", FieldKind.Integer),
        ["time"] = new("timestamp_utc", FieldKind.Text),
        ["timestamp"] = new("timestamp_utc", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["tid"] = new("thread_id", FieldKind.Integer),
        ["category"] = new("category", FieldKind.ApiCategory),
        ["api"] = new("api_name", FieldKind.Text),
        ["apiname"] = new("api_name", FieldKind.Text),
        ["module"] = new("module_name", FieldKind.Text),
        ["arguments"] = new("arguments_summary", FieldKind.Text),
        ["result"] = new("return_status", FieldKind.Text),
        ["returnstatus"] = new("return_status", FieldKind.Text),
        ["caller"] = new("caller_module", FieldKind.Text),
        ["callermodule"] = new("caller_module", FieldKind.Text),
        ["trust_tier"] = new("caller_trust_tier", FieldKind.Integer),
        ["trusttier"] = new("caller_trust_tier", FieldKind.Integer),
        ["callertier"] = new("caller_trust_tier", FieldKind.Integer),
        ["callertrusttier"] = new("caller_trust_tier", FieldKind.Integer),
        ["flagged"] = new("caller_trust_tier", FieldKind.ApiFlagged),
        ["source"] = new("source", FieldKind.TelemetrySource),
    };

    private static readonly Dictionary<string, FieldSpec> s_securitySignalFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("sequence", FieldKind.Integer),
        ["sequence"] = new("sequence", FieldKind.Integer),
        ["time"] = new("timestamp_utc", FieldKind.Text),
        ["timestamp"] = new("timestamp_utc", FieldKind.Text),
        ["code"] = new("signal_code", FieldKind.Text),
        ["signalcode"] = new("signal_code", FieldKind.Text),
        ["category"] = new("category", FieldKind.Text),
        ["severity"] = new("severity", FieldKind.SignalSeverity),
        ["trust"] = new("trust_level", FieldKind.TrustLevel),
        ["trustlevel"] = new("trust_level", FieldKind.TrustLevel),
        ["score"] = new("score", FieldKind.Integer),
        ["summary"] = new("summary", FieldKind.Text),
        ["detail"] = new("detail", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["processname"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["processid"] = new("process_id", FieldKind.Integer),
        ["source"] = new("source", FieldKind.TelemetrySource),
    };

    private static readonly Dictionary<string, FieldSpec> s_unifiedFileFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("anchor_seq", FieldKind.Integer),
        ["sequence"] = new("anchor_seq", FieldKind.Integer),
        ["action"] = new("action", FieldKind.Text),
        ["path"] = new("target", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["size"] = new("size_or_bytes", FieldKind.ByteSize),
        ["extractable"] = new("can_extract", FieldKind.BooleanEnum, BoolDomain.BooleanFlag),
        ["source"] = new("sources_mask", FieldKind.UnifiedSourceMask),
    };

    private static readonly Dictionary<string, FieldSpec> s_unifiedRegistryFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("anchor_seq", FieldKind.Integer),
        ["sequence"] = new("anchor_seq", FieldKind.Integer),
        ["action"] = new("action", FieldKind.Text),
        ["key"] = new("target", FieldKind.Text),
        ["keypath"] = new("target", FieldKind.Text),
        ["valuename"] = new("value_name", FieldKind.Text),
        ["valuedata"] = new("value_data", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["persistence"] = new("is_persistence", FieldKind.BooleanEnum, BoolDomain.PersistenceFlag),
        ["source"] = new("sources_mask", FieldKind.UnifiedSourceMask),
    };

    private static readonly Dictionary<string, FieldSpec> s_unifiedNetworkFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("anchor_seq", FieldKind.Integer),
        ["sequence"] = new("anchor_seq", FieldKind.Integer),
        ["protocol"] = new("COALESCE(protocol, action)", FieldKind.Text),
        ["destination"] = new("TRIM(COALESCE(domain_name, '') || ' ' || COALESCE(target, '') || ' ' || COALESCE(detail, ''))", FieldKind.UnifiedNetworkDestination),
        ["endpoint"] = new("TRIM(COALESCE(domain_name, '') || ' ' || COALESCE(target, '') || ' ' || COALESCE(detail, ''))", FieldKind.UnifiedNetworkDestination),
        ["port"] = new("remote_port", FieldKind.Integer),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["status"] = new("is_blocked", FieldKind.BooleanEnum, BoolDomain.NetworkStatus),
        ["source"] = new("sources_mask", FieldKind.UnifiedSourceMask),
    };

    private static readonly Dictionary<string, FieldSpec> s_unifiedApiFields = new(StringComparer.OrdinalIgnoreCase)
    {
        ["seq"] = new("anchor_seq", FieldKind.Integer),
        ["sequence"] = new("anchor_seq", FieldKind.Integer),
        ["time"] = new("timestamp_utc", FieldKind.Text),
        ["timestamp"] = new("timestamp_utc", FieldKind.Text),
        ["process"] = new("process_name", FieldKind.Text),
        ["pid"] = new("process_id", FieldKind.Integer),
        ["tid"] = new("thread_id", FieldKind.Integer),
        ["category"] = new("subcategory", FieldKind.UnifiedSubcategory),
        ["api"] = new("COALESCE(api_name, action)", FieldKind.Text),
        ["apiname"] = new("COALESCE(api_name, action)", FieldKind.Text),
        ["module"] = new("module_name", FieldKind.Text),
        ["arguments"] = new("target", FieldKind.Text),
        ["result"] = new("return_status", FieldKind.Text),
        ["returnstatus"] = new("return_status", FieldKind.Text),
        ["caller"] = new("caller_module", FieldKind.Text),
        ["callermodule"] = new("caller_module", FieldKind.Text),
        ["trust_tier"] = new("caller_trust_tier", FieldKind.Integer),
        ["trusttier"] = new("caller_trust_tier", FieldKind.Integer),
        ["callertier"] = new("caller_trust_tier", FieldKind.Integer),
        ["callertrusttier"] = new("caller_trust_tier", FieldKind.Integer),
        ["flagged"] = new("is_highlighted", FieldKind.UnifiedApiFlagged),
        ["source"] = new("sources_mask", FieldKind.UnifiedSourceMask),
    };

    /// <summary>
    /// Builds a parameterized SQL predicate against the v7 <c>unified_events</c> table for the given domain.
    /// </summary>
    public static bool TryBuildUnifiedWhereFragment(
        UnifiedBehaviorDomain domain,
        TelemetryFilterGroup? filterGroup,
        List<SqliteParameter> parameters,
        out string sqlFragment,
        bool hasDiskBacking = true)
    {
        sqlFragment = string.Empty;
        if (filterGroup?.Conditions is null || filterGroup.Conditions.Count == 0)
        {
            return false;
        }

        Dictionary<string, FieldSpec>? allowlist = domain switch
        {
            UnifiedBehaviorDomain.Files => s_unifiedFileFields,
            UnifiedBehaviorDomain.Registry => s_unifiedRegistryFields,
            UnifiedBehaviorDomain.Network => s_unifiedNetworkFields,
            UnifiedBehaviorDomain.Api => s_unifiedApiFields,
            _ => null,
        };
        if (allowlist is null)
        {
            return false;
        }

        var clauses = new List<string>(filterGroup.Conditions.Count);
        int parameterIndex = 0;

        for (int i = 0; i < filterGroup.Conditions.Count; i++)
        {
            TelemetryFilterCondition? condition = filterGroup.Conditions[i];
            if (condition is null)
            {
                continue;
            }

            string field = condition.Field?.Trim() ?? string.Empty;
            string value = condition.Value?.Trim() ?? string.Empty;
            if (field.Length == 0 || value.Length == 0)
            {
                continue;
            }

            if (!allowlist.TryGetValue(field, out FieldSpec spec))
            {
                clauses.Add("1 = 0");
                continue;
            }

            if (!hasDiskBacking
                && domain == UnifiedBehaviorDomain.Files
                && string.Equals(field, "extractable", StringComparison.OrdinalIgnoreCase))
            {
                spec = spec with
                {
                    ColumnExpression = "(CASE WHEN can_extract = 1 AND UPPER(action) = 'MEMORYCAPTURE' AND EXISTS (SELECT 1 FROM artifacts a WHERE a.normalized_path = unified_events.target AND a.is_host_verified = 1 AND a.can_extract = 1) THEN 1 ELSE 0 END)",
                };
            }

            string paramName = string.Create(CultureInfo.InvariantCulture, $"@ufg{parameterIndex++}");
            string clause = BuildConditionClause(spec, condition.Operator, value, paramName, parameters);
            clauses.Add(clause);
        }

        if (clauses.Count == 0)
        {
            return false;
        }

        string joiner = filterGroup.Logic == TelemetryFilterLogic.Or ? " OR " : " AND ";
        sqlFragment = "(" + string.Join(joiner, clauses) + ")";
        return true;
    }

    /// <summary>
    /// Attempts to build a parameterized parenthesized SQL predicate for <paramref name="filterGroup"/>.
    /// Returns <see langword="false"/> when <paramref name="filterGroup"/> has no active conditions.
    /// </summary>
    public static bool TryBuildWhereFragment(
        TelemetryPageTab tab,
        TelemetryFilterGroup? filterGroup,
        List<SqliteParameter> parameters,
        out string sqlFragment,
        bool hasDiskBacking = true,
        bool hasStaticProfilesTable = true)
    {
        sqlFragment = string.Empty;
        if (filterGroup?.Conditions is null || filterGroup.Conditions.Count == 0)
        {
            return false;
        }

        Dictionary<string, FieldSpec>? allowlist = GetFieldAllowlist(tab);
        if (allowlist is null)
        {
            return false;
        }

        var clauses = new List<string>(filterGroup.Conditions.Count);
        int parameterIndex = 0;

        for (int i = 0; i < filterGroup.Conditions.Count; i++)
        {
            TelemetryFilterCondition? condition = filterGroup.Conditions[i];
            if (condition is null)
            {
                continue;
            }

            string field = condition.Field?.Trim() ?? string.Empty;
            string value = condition.Value?.Trim() ?? string.Empty;
            if (field.Length == 0 || value.Length == 0)
            {
                continue;
            }

            if (!allowlist.TryGetValue(field, out FieldSpec spec))
            {
                // Fail-closed for unknown or injected field names without touching SQL text.
                clauses.Add("1 = 0");
                continue;
            }

            if (!hasDiskBacking
                && string.Equals(field, "extractable", StringComparison.OrdinalIgnoreCase))
            {
                string effectiveExpr = tab == TelemetryPageTab.Artifacts
                    ? "(CASE WHEN can_extract = 1 AND source = 4 AND UPPER(initial_action) = 'MEMORYCAPTURE' AND is_host_verified = 1 THEN 1 ELSE 0 END)"
                    : "(CASE WHEN can_extract = 1 AND source = 4 AND UPPER(action) = 'MEMORYCAPTURE' AND EXISTS (SELECT 1 FROM artifacts a WHERE a.normalized_path = file_events.path AND a.is_host_verified = 1 AND a.can_extract = 1) THEN 1 ELSE 0 END)";
                spec = spec with { ColumnExpression = effectiveExpr };
            }

            string paramName = string.Create(CultureInfo.InvariantCulture, $"@fg{parameterIndex++}");
            string clause = BuildConditionClause(spec, condition.Operator, value, paramName, parameters, hasStaticProfilesTable);
            clauses.Add(clause);
        }

        if (clauses.Count == 0)
        {
            return false;
        }

        string joiner = filterGroup.Logic == TelemetryFilterLogic.Or ? " OR " : " AND ";
        sqlFragment = "(" + string.Join(joiner, clauses) + ")";
        return true;
    }

    internal static string EscapeLikeValue(string rawValue)
    {
        var sb = new StringBuilder(rawValue.Length + 4);
        for (int i = 0; i < rawValue.Length; i++)
        {
            char c = rawValue[i];
            if (c is '\\' or '%' or '_')
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    internal static bool TryParseByteSize(string rawValue, out long bytes)
    {
        bytes = 0;
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return false;
        }

        string trimmed = rawValue.Trim();
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long exactBytes))
        {
            bytes = exactBytes;
            return true;
        }

        double multiplier = 1.0;
        ReadOnlySpan<char> numericSpan = trimmed.AsSpan();

        if (trimmed.EndsWith("GB", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0 * 1024.0 * 1024.0;
            numericSpan = numericSpan[..^2].Trim();
        }
        else if (trimmed.EndsWith("MB", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0 * 1024.0;
            numericSpan = numericSpan[..^2].Trim();
        }
        else if (trimmed.EndsWith("KB", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0;
            numericSpan = numericSpan[..^2].Trim();
        }
        else if (trimmed.EndsWith("B", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1.0;
            numericSpan = numericSpan[..^1].Trim();
        }
        else if (trimmed.EndsWith("G", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0 * 1024.0 * 1024.0;
            numericSpan = numericSpan[..^1].Trim();
        }
        else if (trimmed.EndsWith("M", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0 * 1024.0;
            numericSpan = numericSpan[..^1].Trim();
        }
        else if (trimmed.EndsWith("K", StringComparison.OrdinalIgnoreCase))
        {
            multiplier = 1024.0;
            numericSpan = numericSpan[..^1].Trim();
        }

        if (numericSpan.IsEmpty
            || !double.TryParse(numericSpan, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsed)
            || !double.IsFinite(parsed))
        {
            return false;
        }

        double scaled = Math.Round(parsed * multiplier, MidpointRounding.AwayFromZero);
        if (scaled < long.MinValue || scaled > long.MaxValue)
        {
            return false;
        }

        bytes = (long)scaled;
        return true;
    }

    private static Dictionary<string, FieldSpec>? GetFieldAllowlist(TelemetryPageTab tab)
    {
        return tab switch
        {
            TelemetryPageTab.ProcessTree => s_processFields,
            TelemetryPageTab.Artifacts => s_artifactFields,
            TelemetryPageTab.Files => s_fileFields,
            TelemetryPageTab.Registry => s_registryFields,
            TelemetryPageTab.Network => s_networkFields,
            TelemetryPageTab.Api => s_apiFields,
            TelemetryPageTab.SecuritySignals => s_securitySignalFields,
            _ => null,
        };
    }

    private static string BuildConditionClause(
        FieldSpec spec,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters,
        bool hasStaticProfilesTable = true)
    {
        return spec.Kind switch
        {
            FieldKind.Text => BuildTextClause(spec.ColumnExpression, op, value, paramName, parameters),
            FieldKind.Integer => BuildNumericClause(spec.ColumnExpression, op, value, isByteSize: false, paramName, parameters),
            FieldKind.ByteSize => BuildNumericClause(spec.ColumnExpression, op, value, isByteSize: true, paramName, parameters),
            FieldKind.BooleanEnum => BuildBooleanEnumClause(spec.ColumnExpression, spec.BoolDomain, op, value, paramName, parameters),
            FieldKind.NetworkDestination => BuildNetworkDestinationClause(spec.ColumnExpression, "remote_endpoint", stripPortFromEndpoint: false, includeDetailFallback: false, op, value, paramName, parameters),
            FieldKind.UnifiedNetworkDestination => BuildNetworkDestinationClause(spec.ColumnExpression, "target", stripPortFromEndpoint: true, includeDetailFallback: true, op, value, paramName, parameters),
            FieldKind.TelemetrySource => BuildTelemetrySourceClause(spec.ColumnExpression, op, value, paramName, parameters),
            FieldKind.ApiCategory => BuildApiCategoryClause(op, value, paramName, parameters),
            FieldKind.ApiFlagged => BuildApiFlaggedClause(op, value),
            FieldKind.ArtifactSource => BuildArtifactSourceClause(op, value),
            FieldKind.SignalSeverity => BuildSignalSeverityClause(spec.ColumnExpression, op, value, paramName, parameters),
            FieldKind.TrustLevel => BuildTrustLevelClause(spec.ColumnExpression, op, value, paramName, parameters),
            FieldKind.UnifiedSourceMask => BuildUnifiedSourceMaskClause(spec.ColumnExpression, op, value),
            FieldKind.UnifiedSubcategory => BuildUnifiedSubcategoryClause(spec.ColumnExpression, op, value, paramName, parameters),
            FieldKind.ProcessDetections => BuildProcessDetectionsClause(op, value, hasStaticProfilesTable),
            FieldKind.UnifiedApiFlagged => BuildUnifiedApiFlaggedClause(op, value),
            _ => "1 = 0",
        };
    }

    internal static string BuildProcessWithDetectionsSqlPredicate(bool hasStaticProfilesTable) =>
        hasStaticProfilesTable
            ? """
              (EXISTS (
                  SELECT 1 FROM process_signal_rollups r
                  WHERE r.max_severity > 0
                    AND (r.instance_key = processes.instance_key
                         OR (processes.process_start_key <> 0
                             AND r.instance_key = ('b:' || processes.boot_seq || ':k:' || processes.process_start_key)))
              )
              OR EXISTS (
                  SELECT 1 FROM static_profiles sp
                  WHERE (sp.signature_anomalies & 3135) <> 0
                    AND (sp.profile_key = ('proc:' || processes.instance_key)
                         OR (processes.process_start_key <> 0
                             AND sp.profile_key = ('proc:b:' || processes.boot_seq || ':k:' || processes.process_start_key)))
              ))
              """
            : """
              EXISTS (
                  SELECT 1 FROM process_signal_rollups r
                  WHERE r.max_severity > 0
                    AND (r.instance_key = processes.instance_key
                         OR (processes.process_start_key <> 0
                             AND r.instance_key = ('b:' || processes.boot_seq || ':k:' || processes.process_start_key)))
              )
              """;

    private static string BuildProcessDetectionsClause(
        TelemetryFilterOperator op,
        string value,
        bool hasStaticProfilesTable)
    {
        string norm = value.Trim().ToLowerInvariant();
        bool? parsed = norm switch
        {
            "withdetections" or "withsignals" or "true" or "1" or "yes" => true,
            "none" or "false" or "0" or "no" => false,
            _ => null,
        };
        if (!parsed.HasValue)
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        bool wantWithDetections = parsed.Value;
        if (op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains)
        {
            wantWithDetections = !wantWithDetections;
        }

        string predicate = BuildProcessWithDetectionsSqlPredicate(hasStaticProfilesTable);
        return wantWithDetections ? predicate : $"NOT ({predicate})";
    }

    private static string BuildUnifiedSourceMaskClause(string column, TelemetryFilterOperator op, string value)
    {
        string norm = value.Trim().ToLowerInvariant();
        string predicate = norm switch
        {
            "etw" or "etw_only" or "kernel" => $"({column} & 1) <> 0",
            "api" or "api_only" or "hook" => $"({column} & 2) <> 0",
            "both" or "etw+api" or "etw + api" => $"({column} & 3) = 3",
            _ => "1 = 0",
        };

        return op == TelemetryFilterOperator.NotEquals ? $"NOT ({predicate})" : predicate;
    }

    private static string BuildUnifiedSubcategoryClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        string norm = value.Trim().ToLowerInvariant();
        string canonical = norm switch
        {
            "memory" or "memoryloader" or "memoryinjection" or "injection" => "memory",
            "crypto" or "cryptotls" => "crypto",
            "script" or "scriptdecompression" => "script",
            "system" or "antievasion" or "integrity" or "syscallmonitor" => "system",
            _ => norm,
        };
        parameters.Add(new SqliteParameter(paramName, canonical));
        return op == TelemetryFilterOperator.NotEquals
            ? $"COALESCE({column}, '') <> {paramName} COLLATE NOCASE"
            : $"COALESCE({column}, '') = {paramName} COLLATE NOCASE";
    }

    private static string BuildTextClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        string expr = $"COALESCE({column}, '')";
        switch (op)
        {
            case TelemetryFilterOperator.Equals:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{expr} = {paramName} COLLATE NOCASE";

            case TelemetryFilterOperator.NotEquals:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{expr} <> {paramName} COLLATE NOCASE";

            case TelemetryFilterOperator.Contains:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"{expr} LIKE '%' || {paramName} || '%' ESCAPE '\\' COLLATE NOCASE";

            case TelemetryFilterOperator.NotContains:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"{expr} NOT LIKE '%' || {paramName} || '%' ESCAPE '\\' COLLATE NOCASE";

            case TelemetryFilterOperator.StartsWith:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"{expr} LIKE {paramName} || '%' ESCAPE '\\' COLLATE NOCASE";

            case TelemetryFilterOperator.GreaterThan:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{expr} > {paramName} COLLATE NOCASE";

            case TelemetryFilterOperator.LessThan:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{expr} < {paramName} COLLATE NOCASE";

            default:
                return "1 = 0";
        }
    }

    private static string BuildNetworkDestinationClause(
        string combinedExpr,
        string endpointColumn,
        bool stripPortFromEndpoint,
        bool includeDetailFallback,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        string bareHostExpr = stripPortFromEndpoint
            ? $"(CASE WHEN substr(COALESCE({endpointColumn}, ''), 1, 1) = '[' AND instr(COALESCE({endpointColumn}, ''), ']') > 2 THEN substr({endpointColumn}, 2, instr({endpointColumn}, ']') - 2) WHEN instr(COALESCE({endpointColumn}, ''), ':') > 1 AND instr(substr(COALESCE({endpointColumn}, ''), instr(COALESCE({endpointColumn}, ''), ':') + 1), ':') = 0 THEN substr({endpointColumn}, 1, instr({endpointColumn}, ':') - 1) ELSE COALESCE({endpointColumn}, '') END)"
            : $"COALESCE({endpointColumn}, '')";
        string detailEquals = includeDetailFallback ? $" OR COALESCE(detail, '') = {paramName} COLLATE NOCASE" : string.Empty;
        string detailNotEquals = includeDetailFallback ? $" AND COALESCE(detail, '') <> {paramName} COLLATE NOCASE" : string.Empty;
        string detailStartsWith = includeDetailFallback ? $" OR COALESCE(detail, '') LIKE {paramName} || '%' ESCAPE '\\' COLLATE NOCASE" : string.Empty;

        switch (op)
        {
            case TelemetryFilterOperator.Equals:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"(COALESCE(domain_name, '') = {paramName} COLLATE NOCASE OR COALESCE({endpointColumn}, '') = {paramName} COLLATE NOCASE OR {bareHostExpr} = {paramName} COLLATE NOCASE OR {combinedExpr} = {paramName} COLLATE NOCASE{detailEquals})";

            case TelemetryFilterOperator.NotEquals:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"(COALESCE(domain_name, '') <> {paramName} COLLATE NOCASE AND COALESCE({endpointColumn}, '') <> {paramName} COLLATE NOCASE AND {bareHostExpr} <> {paramName} COLLATE NOCASE AND {combinedExpr} <> {paramName} COLLATE NOCASE{detailNotEquals})";

            case TelemetryFilterOperator.Contains:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"{combinedExpr} LIKE '%' || {paramName} || '%' ESCAPE '\\' COLLATE NOCASE";

            case TelemetryFilterOperator.NotContains:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"{combinedExpr} NOT LIKE '%' || {paramName} || '%' ESCAPE '\\' COLLATE NOCASE";

            case TelemetryFilterOperator.StartsWith:
                parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
                return $"(COALESCE(domain_name, '') LIKE {paramName} || '%' ESCAPE '\\' COLLATE NOCASE OR COALESCE({endpointColumn}, '') LIKE {paramName} || '%' ESCAPE '\\' COLLATE NOCASE OR {bareHostExpr} LIKE {paramName} || '%' ESCAPE '\\' COLLATE NOCASE{detailStartsWith})";

            case TelemetryFilterOperator.GreaterThan:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{combinedExpr} > {paramName} COLLATE NOCASE";

            case TelemetryFilterOperator.LessThan:
                parameters.Add(new SqliteParameter(paramName, value));
                return $"{combinedExpr} < {paramName} COLLATE NOCASE";

            default:
                return "1 = 0";
        }
    }

    private static string BuildNumericClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        bool isByteSize,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if (op is TelemetryFilterOperator.Contains or TelemetryFilterOperator.NotContains or TelemetryFilterOperator.StartsWith)
        {
            parameters.Add(new SqliteParameter(paramName, EscapeLikeValue(value)));
            return op switch
            {
                TelemetryFilterOperator.Contains => $"CAST({column} AS TEXT) LIKE '%' || {paramName} || '%' ESCAPE '\\'",
                TelemetryFilterOperator.NotContains => $"CAST({column} AS TEXT) NOT LIKE '%' || {paramName} || '%' ESCAPE '\\'",
                TelemetryFilterOperator.StartsWith => $"CAST({column} AS TEXT) LIKE {paramName} || '%' ESCAPE '\\'",
                _ => "1 = 0",
            };
        }

        bool parsed = isByteSize
            ? TryParseByteSize(value, out long numericValue)
            : long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out numericValue);

        if (!parsed)
        {
            return op == TelemetryFilterOperator.NotEquals ? "1 = 1" : "1 = 0";
        }

        parameters.Add(new SqliteParameter(paramName, numericValue));
        return op switch
        {
            TelemetryFilterOperator.Equals => $"{column} = {paramName}",
            TelemetryFilterOperator.NotEquals => $"{column} <> {paramName}",
            TelemetryFilterOperator.GreaterThan => $"{column} > {paramName}",
            TelemetryFilterOperator.LessThan => $"{column} < {paramName}",
            _ => "1 = 0",
        };
    }

    private static string BuildBooleanEnumClause(
        string column,
        BoolDomain domain,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if (!TryParseBoolDomainValue(domain, value, out int intValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        parameters.Add(new SqliteParameter(paramName, intValue));
        return op switch
        {
            TelemetryFilterOperator.Equals
                or TelemetryFilterOperator.Contains
                or TelemetryFilterOperator.StartsWith => $"{column} = {paramName}",
            TelemetryFilterOperator.NotEquals
                or TelemetryFilterOperator.NotContains => $"{column} <> {paramName}",
            TelemetryFilterOperator.GreaterThan => $"{column} > {paramName}",
            TelemetryFilterOperator.LessThan => $"{column} < {paramName}",
            _ => "1 = 0",
        };
    }

    private static bool TryParseBoolDomainValue(BoolDomain domain, string rawValue, out int intValue)
    {
        intValue = 0;
        string normalized = rawValue.Trim().ToLowerInvariant();
        if (normalized.Length == 0)
        {
            return false;
        }

        switch (domain)
        {
            case BoolDomain.ProcessStatus:
                if (normalized is "alive" or "running" or "active" or "true" or "1")
                {
                    intValue = 1;
                    return true;
                }

                if (normalized is "exited" or "stopped" or "terminated" or "dead" or "false" or "0")
                {
                    intValue = 0;
                    return true;
                }

                return false;

            case BoolDomain.BooleanFlag:
                if (normalized is "true" or "1" or "yes" or "extractable")
                {
                    intValue = 1;
                    return true;
                }

                if (normalized is "false" or "0" or "no")
                {
                    intValue = 0;
                    return true;
                }

                return false;

            case BoolDomain.PersistenceFlag:
                if (normalized is "true" or "1" or "yes" or "persistence" or "autorun")
                {
                    intValue = 1;
                    return true;
                }

                if (normalized is "false" or "0" or "no")
                {
                    intValue = 0;
                    return true;
                }

                return false;

            case BoolDomain.NetworkStatus:
                if (normalized is "blocked" or "denied" or "drop" or "dropped" or "true" or "1")
                {
                    intValue = 1;
                    return true;
                }

                if (normalized is "allowed" or "permitted" or "pass" or "false" or "0")
                {
                    intValue = 0;
                    return true;
                }

                return false;

            default:
                return false;
        }
    }

    private static string BuildTelemetrySourceClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if (!TryParseTelemetrySourceValue(value, out int sourceValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        parameters.Add(new SqliteParameter(paramName, sourceValue));
        return op switch
        {
            TelemetryFilterOperator.Equals
                or TelemetryFilterOperator.Contains
                or TelemetryFilterOperator.StartsWith => $"{column} = {paramName}",
            TelemetryFilterOperator.NotEquals
                or TelemetryFilterOperator.NotContains => $"{column} <> {paramName}",
            TelemetryFilterOperator.GreaterThan => $"{column} > {paramName}",
            TelemetryFilterOperator.LessThan => $"{column} < {paramName}",
            _ => "1 = 0",
        };
    }

    internal const int ApiCategoryCodeLegacy = 0;
    internal const int ApiCategoryCodeProcess = 1;
    internal const int ApiCategoryCodeMemory = 2;
    internal const int ApiCategoryCodeFile = 3;
    internal const int ApiCategoryCodeRegistry = 4;
    internal const int ApiCategoryCodeNetwork = 5;
    internal const int ApiCategoryCodeCrypto = 6;
    internal const int ApiCategoryCodeScript = 7;
    internal const int ApiCategoryCodeSystem = 8;

    private const string NormalizedCategoryExpr =
        "REPLACE(REPLACE(REPLACE(REPLACE(LOWER(COALESCE(category, '')), '-', ''), '_', ''), '/', ''), ' ', '')";

    private const string NormalizedModuleExpr =
        "TRIM(LOWER(COALESCE(module_name, '')))";

    private const string ProcessCanonicalPredicate =
        $"({NormalizedCategoryExpr} IN ('process', 'processthread', 'lifecycle') OR ({NormalizedCategoryExpr} = 'goruntime' AND {NormalizedModuleExpr} = 'go:os/exec'))";

    private const string MemoryCanonicalPredicate =
        $"({NormalizedCategoryExpr} IN ('memory', 'memoryloader'))";

    private const string FileCanonicalPredicate =
        $"({NormalizedCategoryExpr} IN ('file', 'filesystem'))";

    private const string RegistryCanonicalPredicate =
        $"({NormalizedCategoryExpr} = 'registry')";

    private const string NetworkCanonicalPredicate =
        $"({NormalizedCategoryExpr} = 'network' OR ({NormalizedCategoryExpr} = 'goruntime' AND {NormalizedModuleExpr} IN ('go:net', 'go:net/http')))";

    private const string CryptoCanonicalPredicate =
        $"({NormalizedCategoryExpr} IN ('crypto', 'cryptotls') OR ({NormalizedCategoryExpr} = 'goruntime' AND {NormalizedModuleExpr} = 'go:crypto/tls'))";

    private const string ScriptCanonicalPredicate =
        $"({NormalizedCategoryExpr} IN ('script', 'scriptdecompression'))";

    private const string SystemCanonicalPredicate =
        $"(NOT ({ProcessCanonicalPredicate} OR {MemoryCanonicalPredicate} OR {FileCanonicalPredicate} OR {RegistryCanonicalPredicate} OR {NetworkCanonicalPredicate} OR {CryptoCanonicalPredicate} OR {ScriptCanonicalPredicate}))";

    internal const string ApiFlaggedSqlPredicate =
        $"(caller_trust_tier >= 2 OR {NormalizedCategoryExpr} IN ('antievasion', 'evasion', 'integrity', 'unhook', 'tamper', 'syscallmonitor') OR UPPER(COALESCE(return_status, '')) LIKE '%TAMPER%')";

    internal static int ComputeApiCategoryCode(string? category, string? moduleName)
    {
        string normalizedCat = NormalizeApiCategoryToken(category);
        string normalizedMod = string.IsNullOrWhiteSpace(moduleName)
            ? string.Empty
            : moduleName.Trim().ToLowerInvariant();

        if (normalizedCat is "process" or "processthread" or "lifecycle"
            || (normalizedCat == "goruntime" && normalizedMod == "go:os/exec"))
        {
            return ApiCategoryCodeProcess;
        }

        if (normalizedCat is "memory" or "memoryloader")
        {
            return ApiCategoryCodeMemory;
        }

        if (normalizedCat is "file" or "filesystem")
        {
            return ApiCategoryCodeFile;
        }

        if (normalizedCat == "registry")
        {
            return ApiCategoryCodeRegistry;
        }

        if (normalizedCat == "network"
            || (normalizedCat == "goruntime" && normalizedMod is "go:net" or "go:net/http"))
        {
            return ApiCategoryCodeNetwork;
        }

        if (normalizedCat is "crypto" or "cryptotls"
            || (normalizedCat == "goruntime" && normalizedMod == "go:crypto/tls"))
        {
            return ApiCategoryCodeCrypto;
        }

        if (normalizedCat is "script" or "scriptdecompression")
        {
            return ApiCategoryCodeScript;
        }

        return ApiCategoryCodeSystem;
    }

    internal static bool TryBuildCanonicalApiCategoryPredicate(string rawValue, out string predicate)
    {
        // Uses indexed category_code = <code> for all v6 rows while preserving O(1)-migrated
        // legacy v5 rows (category_code = 0) via exact fallback predicate evaluation.
        switch (rawValue.Trim().ToLowerInvariant())
        {
            case "process":
                predicate = $"(category_code = {ApiCategoryCodeProcess} OR (category_code = {ApiCategoryCodeLegacy} AND {ProcessCanonicalPredicate}))";
                return true;
            case "memory":
                predicate = $"(category_code = {ApiCategoryCodeMemory} OR (category_code = {ApiCategoryCodeLegacy} AND {MemoryCanonicalPredicate}))";
                return true;
            case "file":
                predicate = $"(category_code = {ApiCategoryCodeFile} OR (category_code = {ApiCategoryCodeLegacy} AND {FileCanonicalPredicate}))";
                return true;
            case "registry":
                predicate = $"(category_code = {ApiCategoryCodeRegistry} OR (category_code = {ApiCategoryCodeLegacy} AND {RegistryCanonicalPredicate}))";
                return true;
            case "network":
                predicate = $"(category_code = {ApiCategoryCodeNetwork} OR (category_code = {ApiCategoryCodeLegacy} AND {NetworkCanonicalPredicate}))";
                return true;
            case "crypto":
                predicate = $"(category_code = {ApiCategoryCodeCrypto} OR (category_code = {ApiCategoryCodeLegacy} AND {CryptoCanonicalPredicate}))";
                return true;
            case "script":
                predicate = $"(category_code = {ApiCategoryCodeScript} OR (category_code = {ApiCategoryCodeLegacy} AND {ScriptCanonicalPredicate}))";
                return true;
            case "system":
                predicate = $"(category_code = {ApiCategoryCodeSystem} OR (category_code = {ApiCategoryCodeLegacy} AND {SystemCanonicalPredicate}))";
                return true;
            default:
                predicate = string.Empty;
                return false;
        }
    }

    private static string NormalizeApiCategoryToken(string? category)
    {
        if (string.IsNullOrWhiteSpace(category))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(category.Length);
        for (int i = 0; i < category.Length; i++)
        {
            char c = category[i];
            if (c is '-' or '_' or '/' or ' ')
            {
                continue;
            }

            sb.Append(char.ToLowerInvariant(c));
        }

        return sb.ToString();
    }

    private static string BuildApiCategoryClause(
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if ((op is TelemetryFilterOperator.Equals or TelemetryFilterOperator.NotEquals)
            && TryBuildCanonicalApiCategoryPredicate(value, out string canonicalPredicate))
        {
            return op == TelemetryFilterOperator.NotEquals
                ? $"NOT {canonicalPredicate}"
                : canonicalPredicate;
        }

        return BuildTextClause("category", op, value, paramName, parameters);
    }

    private static string BuildUnifiedApiFlaggedClause(TelemetryFilterOperator op, string value)
    {
        if (!TryParseBoolDomainValue(BoolDomain.BooleanFlag, value, out int intValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        bool wantFlagged = intValue == 1;
        if (op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains)
        {
            wantFlagged = !wantFlagged;
        }

        const string predicate = "(is_highlighted <> 0 OR caller_trust_tier >= 2 OR severity >= 2)";
        return wantFlagged ? predicate : $"NOT {predicate}";
    }

    private static string BuildApiFlaggedClause(TelemetryFilterOperator op, string value)
    {
        if (!TryParseBoolDomainValue(BoolDomain.BooleanFlag, value, out int intValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        bool wantFlagged = intValue == 1;
        if (op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains)
        {
            wantFlagged = !wantFlagged;
        }

        return wantFlagged ? ApiFlaggedSqlPredicate : $"NOT {ApiFlaggedSqlPredicate}";
    }

    private static string BuildArtifactSourceClause(TelemetryFilterOperator op, string value)
    {
        string normalized = value.Trim().ToLowerInvariant();
        string? predicate = normalized switch
        {
            "diskdiff" or "diskscan" or "disk scan" or "offline" or "true" or "1" => "is_from_disk_scan = 1",
            "userapihook" or "memorycapture" or "memory" or "apihook" => $"source = {(int)TelemetrySource.UserApiHook}",
            "live" or "livekernel" or "realtime" or "false" or "0" => $"(is_from_disk_scan = 0 AND source <> {(int)TelemetrySource.UserApiHook})",
            _ => null,
        };

        if (predicate is null)
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
            ? $"NOT ({predicate})"
            : predicate;
    }

    private static string BuildSignalSeverityClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if (!TryParseSignalSeverityValue(value, out int severityValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        parameters.Add(new SqliteParameter(paramName, severityValue));
        return op switch
        {
            TelemetryFilterOperator.Equals
                or TelemetryFilterOperator.Contains
                or TelemetryFilterOperator.StartsWith => $"{column} = {paramName}",
            TelemetryFilterOperator.NotEquals
                or TelemetryFilterOperator.NotContains => $"{column} <> {paramName}",
            TelemetryFilterOperator.GreaterThan => $"{column} > {paramName}",
            TelemetryFilterOperator.LessThan => $"{column} < {paramName}",
            _ => "1 = 0",
        };
    }

    private static string BuildTrustLevelClause(
        string column,
        TelemetryFilterOperator op,
        string value,
        string paramName,
        List<SqliteParameter> parameters)
    {
        if (!TryParseTrustLevelValue(value, out int trustValue))
        {
            return op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains
                ? "1 = 1"
                : "1 = 0";
        }

        parameters.Add(new SqliteParameter(paramName, trustValue));
        return op switch
        {
            TelemetryFilterOperator.Equals
                or TelemetryFilterOperator.Contains
                or TelemetryFilterOperator.StartsWith => $"{column} = {paramName}",
            TelemetryFilterOperator.NotEquals
                or TelemetryFilterOperator.NotContains => $"{column} <> {paramName}",
            TelemetryFilterOperator.GreaterThan => $"{column} > {paramName}",
            TelemetryFilterOperator.LessThan => $"{column} < {paramName}",
            _ => "1 = 0",
        };
    }

    private static bool TryParseSignalSeverityValue(string rawValue, out int severityValue)
    {
        severityValue = 0;
        string trimmed = rawValue.Trim();
        if (trimmed.Length == 0)
        {
            return false;
        }

        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int numeric)
            && numeric is >= 0 and <= 4)
        {
            severityValue = numeric;
            return true;
        }

        switch (trimmed.ToLowerInvariant())
        {
            case "info" or "informational":
                severityValue = (int)TelemetrySignalSeverity.Info;
                return true;
            case "low":
                severityValue = (int)TelemetrySignalSeverity.Low;
                return true;
            case "medium" or "med":
                severityValue = (int)TelemetrySignalSeverity.Medium;
                return true;
            case "high":
                severityValue = (int)TelemetrySignalSeverity.High;
                return true;
            case "critical" or "crit":
                severityValue = (int)TelemetrySignalSeverity.Critical;
                return true;
            default:
                return false;
        }
    }

    private static bool TryParseTrustLevelValue(string rawValue, out int trustValue)
    {
        trustValue = 0;
        string trimmed = rawValue.Trim();
        if (trimmed.Length == 0)
        {
            return false;
        }

        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int numeric)
            && numeric is 0 or 1)
        {
            trustValue = numeric;
            return true;
        }

        switch (trimmed.ToLowerInvariant())
        {
            case "host" or "hostverified" or "host_verified" or "verified":
                trustValue = (int)TelemetryTrustLevel.HostVerified;
                return true;
            case "guest" or "guestreported" or "guest_reported" or "reported":
                trustValue = (int)TelemetryTrustLevel.GuestReported;
                return true;
            default:
                return false;
        }
    }

    private static bool TryParseTelemetrySourceValue(string rawValue, out int sourceValue)
    {
        sourceValue = 0;
        string trimmed = rawValue.Trim();
        if (trimmed.Length == 0)
        {
            return false;
        }

        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int numeric))
        {
            sourceValue = numeric;
            return true;
        }

        switch (trimmed.ToLowerInvariant())
        {
            case "livekernel" or "live" or "etw":
                sourceValue = (int)TelemetrySource.LiveKernel;
                return true;
            case "hostnetwork" or "network":
                sourceValue = (int)TelemetrySource.HostNetwork;
                return true;
            case "diskdiff" or "offline":
                sourceValue = (int)TelemetrySource.DiskDiff;
                return true;
            case "hostaudit" or "audit":
                sourceValue = (int)TelemetrySource.HostAudit;
                return true;
            case "userapihook" or "apihook" or "hook":
                sourceValue = (int)TelemetrySource.UserApiHook;
                return true;
            default:
                return false;
        }
    }
}
