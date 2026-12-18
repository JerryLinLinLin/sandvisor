using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryDatabase
{
    private const string ProcessSelectColumns = """
        process_id, parent_process_id, image_name, image_path, command_line,
        started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source,
        process_start_key, parent_process_start_key, creator_process_id, creation_method
        """;

    private readonly record struct ProcessLocateKey(
        ulong? ProcessStartKey,
        int? ProcessId,
        long? StartedAtTicks);

    public TelemetrySummaryResponse GetSummary(
        string? sandboxNameOverride,
        bool isRunning,
        bool isMonitoringEnabled,
        bool canOfflineScan,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string effectiveName = !string.IsNullOrWhiteSpace(sandboxNameOverride)
                ? sandboxNameOverride.Trim()
                : _sandboxName;

            int processCount = (int)ExecuteScalarLongLocked("SELECT COUNT(*) FROM processes;");
            int artifactCount = (int)ExecuteScalarLongLocked("SELECT COUNT(*) FROM artifacts;");
            int fileCount = (int)ExecuteScalarLongLocked("SELECT COUNT(*) FROM file_events;");
            int registryCount = (int)ExecuteScalarLongLocked("SELECT COUNT(*) FROM registry_events;");
            int networkCount = (int)ExecuteScalarLongLocked("SELECT COUNT(*) FROM network_events;");
            bool hasExtractable = ExecuteScalarLongLocked("SELECT EXISTS(SELECT 1 FROM artifacts WHERE can_extract = 1 LIMIT 1);") != 0;

            List<TelemetryProcessRecord> graphProcesses = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                ORDER BY is_tracked_root DESC, started_at_ticks ASC, process_id ASC
                LIMIT {GraphMaxProcesses};
                """);

            List<TelemetryFileEvent> graphFiles = ReadFileEventsLocked(
                $"""
                SELECT sequence, timestamp_utc, action, path, process_name, process_id,
                       size_bytes, sha256, can_extract, source
                FROM file_events
                ORDER BY can_extract DESC,
                         CASE WHEN UPPER(action) = 'DELETED' THEN 1 ELSE 0 END DESC,
                         sequence ASC
                LIMIT {GraphMaxFiles};
                """);

            List<TelemetryRegistryEvent> graphRegistry = ReadRegistryEventsLocked(
                $"""
                SELECT sequence, timestamp_utc, action, key_path, value_name, value_data,
                       process_name, process_id, is_persistence, source
                FROM registry_events
                ORDER BY is_persistence DESC, sequence ASC
                LIMIT {GraphMaxRegistry};
                """);

            List<TelemetryNetworkEvent> graphNetwork = ReadNetworkEventsLocked(
                $"""
                SELECT sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                       process_name, process_id, is_blocked, bytes_sent, source
                FROM network_events
                ORDER BY is_blocked DESC, sequence ASC
                LIMIT {GraphMaxNetwork};
                """);

            var referencedPids = new HashSet<int>();
            var graphProcessPaths = new List<string?>(graphProcesses.Count);
            for (int i = 0; i < graphProcesses.Count; i++)
            {
                if (graphProcesses[i].ProcessId > 0)
                {
                    referencedPids.Add(graphProcesses[i].ProcessId);
                }

                if (!string.IsNullOrWhiteSpace(graphProcesses[i].ImagePath))
                {
                    graphProcessPaths.Add(graphProcesses[i].ImagePath);
                }
            }

            for (int i = 0; i < graphFiles.Count; i++)
            {
                if (graphFiles[i].ProcessId > 0)
                {
                    referencedPids.Add(graphFiles[i].ProcessId);
                }
            }

            for (int i = 0; i < graphRegistry.Count; i++)
            {
                if (graphRegistry[i].ProcessId > 0)
                {
                    referencedPids.Add(graphRegistry[i].ProcessId);
                }
            }

            for (int i = 0; i < graphNetwork.Count; i++)
            {
                if (graphNetwork[i].ProcessId > 0)
                {
                    referencedPids.Add(graphNetwork[i].ProcessId);
                }
            }

            Dictionary<int, string> pathsByPid = QueryProcessImagePathsByPidLocked(referencedPids);
            Dictionary<string, string> iconsByPath = QueryIconsForPathsLocked(graphProcessPaths);
            long dbSizeBytes = GetDatabaseSizeBytesLocked();

            return new TelemetrySummaryResponse(
                SandboxId: SandboxId,
                SandboxName: effectiveName,
                IsRunning: isRunning,
                IsMonitoringEnabled: isMonitoringEnabled,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: _hasOfflineScan,
                LastOfflineScanUtc: _lastOfflineScanUtc,
                LastSequence: _globalSequence,
                DatabaseSizeBytes: dbSizeBytes,
                ProcessCount: processCount,
                ArtifactCount: artifactCount,
                FileCount: fileCount,
                RegistryCount: registryCount,
                NetworkCount: networkCount,
                HasExtractableArtifacts: hasExtractable,
                GraphProcesses: graphProcesses,
                GraphFiles: graphFiles,
                GraphRegistry: graphRegistry,
                GraphNetwork: graphNetwork,
                GraphProcessImagePathsByPid: pathsByPid,
                ProcessIconsBase64: iconsByPath,
                AgentHealth: agentHealth);
        }
    }

    public TelemetryPageResponse QueryPage(TelemetryPageQueryRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        int maxPageSize = request.Tab == TelemetryPageTab.ProcessTree
            ? MaxProcessTreePageSize
            : MaxPageSize;
        int pageSize = Math.Clamp(request.PageSize <= 0 ? DefaultPageSize : request.PageSize, 1, maxPageSize);
        int requestedPage = Math.Max(1, request.Page);
        string searchText = request.SearchText?.Trim() ?? string.Empty;
        string filterKey = string.IsNullOrWhiteSpace(request.FilterKey) ? "All" : request.FilterKey.Trim();
        string? sortColumn = string.IsNullOrWhiteSpace(request.SortColumn) ? null : request.SortColumn.Trim();
        string? locateItemKey = string.IsNullOrWhiteSpace(request.LocateItemKey) ? null : request.LocateItemKey.Trim();

        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            return request.Tab switch
            {
                TelemetryPageTab.ProcessTree => QueryProcessPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                TelemetryPageTab.Artifacts => QueryArtifactsPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                TelemetryPageTab.Files => QueryFilesPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                TelemetryPageTab.Registry => QueryRegistryPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                TelemetryPageTab.Network => QueryNetworkPageLocked(
                    requestedPage,
                    pageSize,
                    searchText,
                    filterKey,
                    sortColumn,
                    request.SortDescending,
                    locateItemKey,
                    request.IncludeIcons,
                    request.FilterGroup),
                _ => new TelemetryPageResponse(
                    SandboxId: SandboxId,
                    Tab: request.Tab,
                    Page: 1,
                    PageSize: pageSize,
                    TotalCount: 0,
                    TotalPages: 1,
                    LastSequence: _globalSequence),
            };
        }
    }

    public SandboxTelemetrySnapshot BuildSnapshot(
        string? sandboxNameOverride,
        bool isRunning,
        bool isMonitoringEnabled,
        bool canOfflineScan,
        long? afterSequence,
        GuestAgentHealth agentHealth = GuestAgentHealth.Healthy)
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            string effectiveName = !string.IsNullOrWhiteSpace(sandboxNameOverride)
                ? sandboxNameOverride.Trim()
                : _sandboxName;
            long cursor = afterSequence is > 0 ? afterSequence.Value : 0;

            List<TelemetryProcessRecord> processes = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes
                ORDER BY started_at_ticks ASC, process_id ASC;
                """);

            List<TelemetryFileEvent> files = ReadFileEventsLocked(
                """
                SELECT sequence, timestamp_utc, action, path, process_name, process_id,
                       size_bytes, sha256, can_extract, source
                FROM file_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC;
                """,
                cursor);

            List<TelemetryRegistryEvent> registry = ReadRegistryEventsLocked(
                """
                SELECT sequence, timestamp_utc, action, key_path, value_name, value_data,
                       process_name, process_id, is_persistence, source
                FROM registry_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC;
                """,
                cursor);

            List<TelemetryNetworkEvent> network = ReadNetworkEventsLocked(
                """
                SELECT sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                       process_name, process_id, is_blocked, bytes_sent, source
                FROM network_events
                WHERE sequence > @cursor
                ORDER BY sequence ASC;
                """,
                cursor);

            List<TelemetryArtifactRecord> offlineArtifacts = ReadArtifactsLocked(
                """
                SELECT normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                       last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                       source, is_from_disk_scan
                FROM artifacts
                WHERE is_from_disk_scan = 1 AND latest_sequence > @cursor
                ORDER BY latest_sequence DESC;
                """,
                cursor);

            var allProcessPaths = new List<string?>(processes.Count);
            for (int i = 0; i < processes.Count; i++)
            {
                if (!string.IsNullOrWhiteSpace(processes[i].ImagePath))
                {
                    allProcessPaths.Add(processes[i].ImagePath);
                }
            }

            Dictionary<string, string> icons = ReadAllProcessIconsLocked(allProcessPaths);
            long dbSizeBytes = GetDatabaseSizeBytesLocked();

            return new SandboxTelemetrySnapshot(
                SandboxId: SandboxId,
                SandboxName: effectiveName,
                IsRunning: isRunning,
                CanOfflineScan: canOfflineScan,
                HasOfflineScan: _hasOfflineScan,
                LastOfflineScanUtc: _lastOfflineScanUtc,
                Processes: processes,
                Files: files,
                Registry: registry,
                Network: network,
                LastSequence: _globalSequence,
                OfflineArtifacts: offlineArtifacts,
                ProcessIconsBase64: icons,
                DatabaseSizeBytes: dbSizeBytes,
                IsMonitoringEnabled: isMonitoringEnabled,
                AgentHealth: agentHealth);
        }
    }

    public List<string> GetExtractableArtifactPaths()
    {
        lock (_syncLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var paths = new List<string>();
            using SqliteCommand cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT normalized_path
                FROM artifacts
                WHERE can_extract = 1
                ORDER BY latest_sequence DESC;
                """;

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string path = reader.GetString(0);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    paths.Add(path);
                }
            }

            return paths;
        }
    }

    internal static List<(TelemetryProcessRecord Process, int Depth)> BuildIndentedProcessRows(
        List<TelemetryProcessRecord> processes)
    {
        if (processes.Count == 0)
        {
            return [];
        }

        int count = processes.Count;
        var byStartKey = new Dictionary<ulong, List<int>>(count);
        var byPid = new Dictionary<int, List<int>>(count);

        for (int i = 0; i < count; i++)
        {
            TelemetryProcessRecord p = processes[i];
            if (p.ProcessStartKey > 0)
            {
                if (!byStartKey.TryGetValue(p.ProcessStartKey, out List<int>? startKeyList))
                {
                    startKeyList = [];
                    byStartKey[p.ProcessStartKey] = startKeyList;
                }

                startKeyList.Add(i);
            }

            if (p.ProcessId > 0)
            {
                if (!byPid.TryGetValue(p.ProcessId, out List<int>? pidList))
                {
                    pidList = [];
                    byPid[p.ProcessId] = pidList;
                }

                pidList.Add(i);
            }
        }

        foreach (List<int> startKeyList in byStartKey.Values)
        {
            if (startKeyList.Count > 1)
            {
                startKeyList.Sort((leftIdx, rightIdx) =>
                {
                    int cmp = processes[leftIdx].StartedAtUtc.CompareTo(processes[rightIdx].StartedAtUtc);
                    return cmp != 0 ? cmp : leftIdx.CompareTo(rightIdx);
                });
            }
        }

        foreach (List<int> pidList in byPid.Values)
        {
            if (pidList.Count > 1)
            {
                pidList.Sort((leftIdx, rightIdx) =>
                {
                    int cmp = processes[leftIdx].StartedAtUtc.CompareTo(processes[rightIdx].StartedAtUtc);
                    return cmp != 0 ? cmp : leftIdx.CompareTo(rightIdx);
                });
            }
        }

        var childrenByParent = new Dictionary<int, List<int>>();
        var roots = new List<int>();

        for (int i = 0; i < count; i++)
        {
            TelemetryProcessRecord child = processes[i];
            int parentIndex = ResolveParentIndex(processes, byStartKey, byPid, i, child);

            if (parentIndex >= 0 && parentIndex != i)
            {
                if (!childrenByParent.TryGetValue(parentIndex, out List<int>? kids))
                {
                    kids = [];
                    childrenByParent[parentIndex] = kids;
                }

                kids.Add(i);
            }
            else
            {
                roots.Add(i);
            }
        }

        int CompareTreeIndexOrder(int leftIdx, int rightIdx)
        {
            TelemetryProcessRecord a = processes[leftIdx];
            TelemetryProcessRecord b = processes[rightIdx];

            int rootCmp = b.IsTrackedRoot.CompareTo(a.IsTrackedRoot);
            if (rootCmp != 0)
            {
                return rootCmp;
            }

            int timeCmp = a.StartedAtUtc.CompareTo(b.StartedAtUtc);
            if (timeCmp != 0)
            {
                return timeCmp;
            }

            int pidCmp = a.ProcessId.CompareTo(b.ProcessId);
            return pidCmp != 0 ? pidCmp : a.ProcessStartKey.CompareTo(b.ProcessStartKey);
        }

        roots.Sort(CompareTreeIndexOrder);
        foreach (List<int> kids in childrenByParent.Values)
        {
            kids.Sort(CompareTreeIndexOrder);
        }

        var rows = new List<(TelemetryProcessRecord Process, int Depth)>(count);
        var visited = new HashSet<int>(count);

        void Visit(int nodeIndex, int depth)
        {
            if (!visited.Add(nodeIndex))
            {
                return;
            }

            rows.Add((processes[nodeIndex], depth));
            if (childrenByParent.TryGetValue(nodeIndex, out List<int>? kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    Visit(kids[i], depth + 1);
                }
            }
        }

        for (int i = 0; i < roots.Count; i++)
        {
            Visit(roots[i], 0);
        }

        if (visited.Count < count)
        {
            var remaining = new List<int>(count - visited.Count);
            for (int i = 0; i < count; i++)
            {
                if (!visited.Contains(i))
                {
                    remaining.Add(i);
                }
            }

            remaining.Sort(CompareTreeIndexOrder);
            for (int i = 0; i < remaining.Count; i++)
            {
                Visit(remaining[i], 0);
            }
        }

        return rows;
    }

    private TelemetryPageResponse QueryProcessPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        ProcessLocateKey? locateKey = TryParseLocateProcessKey(locateItemKey);

        var filterGroupParameters = new List<SqliteParameter>();
        bool hasFilterGroup = TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.ProcessTree,
            filterGroup,
            filterGroupParameters,
            out string filterGroupFragment);

        bool isTreeMode = string.IsNullOrEmpty(sortColumn)
            && string.IsNullOrEmpty(searchText)
            && string.Equals(filterKey, "All", StringComparison.OrdinalIgnoreCase)
            && !hasFilterGroup;

        if (isTreeMode)
        {
            List<TelemetryProcessRecord> allProcesses = ReadProcessesLocked(
                $"""
                SELECT {ProcessSelectColumns}
                FROM processes;
                """);

            List<(TelemetryProcessRecord Process, int Depth)> treeRows = BuildIndentedProcessRows(allProcesses);
            int totalCount = treeRows.Count;
            int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
            int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
            int? locatedRowIndex = null;

            if (locateKey.HasValue)
            {
                for (int i = 0; i < treeRows.Count; i++)
                {
                    if (MatchesProcessLocateKey(treeRows[i].Process, locateKey.Value))
                    {
                        effectivePage = (i / pageSize) + 1;
                        locatedRowIndex = i % pageSize;
                        break;
                    }
                }
            }

            int skip = (effectivePage - 1) * pageSize;
            int take = Math.Min(pageSize, Math.Max(0, totalCount - skip));
            var pagedProcesses = new List<TelemetryProcessRecord>(take);
            var pagedDepths = new List<int>(take);
            var imagePathsByPid = new Dictionary<int, string>();
            var processPaths = new List<string?>(take);

            for (int i = 0; i < take; i++)
            {
                (TelemetryProcessRecord proc, int depth) = treeRows[skip + i];
                pagedProcesses.Add(proc);
                pagedDepths.Add(depth);

                if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
                {
                    imagePathsByPid[proc.ProcessId] = proc.ImagePath.Trim();
                    processPaths.Add(proc.ImagePath);
                }
            }

            Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(processPaths) : null;

            return new TelemetryPageResponse(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                Page: effectivePage,
                PageSize: pageSize,
                TotalCount: totalCount,
                TotalPages: totalPages,
                LastSequence: _globalSequence,
                LocatedRowIndexOnPage: locatedRowIndex,
                Processes: pagedProcesses,
                ProcessDepths: pagedDepths,
                ProcessImagePathsByPid: imagePathsByPid,
                ProcessIconsBase64: icons);
        }

        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(2 + filterGroupParameters.Count);

        if (string.Equals(filterKey, "Alive", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_alive = 1");
        }
        else if (string.Equals(filterKey, "Exited", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_alive = 0");
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (image_name LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR CAST(process_id AS TEXT) LIKE @search ESCAPE '\'
                 OR CAST(parent_process_id AS TEXT) LIKE @search ESCAPE '\'
                 OR (command_line IS NOT NULL AND command_line LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (image_path IS NOT NULL AND image_path LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (creation_method IS NOT NULL AND creation_method LIKE @search ESCAPE '\' COLLATE NOCASE))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (hasFilterGroup)
        {
            conditions.Add(filterGroupFragment);
            parameters.AddRange(filterGroupParameters);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildProcessOrderByClause(sortColumn, sortDescending);

        int sqlTotalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM processes {whereClause};", parameters);
        int sqlTotalPages = Math.Max(1, (sqlTotalCount + pageSize - 1) / pageSize);
        int sqlEffectivePage = Math.Clamp(requestedPage, 1, sqlTotalPages);
        int? sqlLocatedRowIndex = null;

        if (sqlTotalCount > 0 && locateKey.HasValue)
        {
            long? index = LocateProcessRowIndexLocked(whereClause, orderByClause, parameters, locateKey.Value);
            if (index.HasValue)
            {
                sqlEffectivePage = (int)(index.Value / pageSize) + 1;
                sqlLocatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (sqlEffectivePage - 1) * pageSize;
        List<TelemetryProcessRecord> rows = ReadProcessesLocked(
            $"""
            SELECT {ProcessSelectColumns}
            FROM processes
            {whereClause}
            ORDER BY {orderByClause}
            LIMIT @limit OFFSET @offset;
            """,
            parameters,
            pageSize,
            offset);

        var depths = new List<int>(rows.Count);
        var pidPaths = new Dictionary<int, string>();
        var iconPaths = new List<string?>(rows.Count);

        for (int i = 0; i < rows.Count; i++)
        {
            depths.Add(0);
            TelemetryProcessRecord proc = rows[i];
            if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
            {
                pidPaths[proc.ProcessId] = proc.ImagePath.Trim();
                iconPaths.Add(proc.ImagePath);
            }
        }

        Dictionary<string, string>? pageIcons = includeIcons ? QueryIconsForPathsLocked(iconPaths) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.ProcessTree,
            Page: sqlEffectivePage,
            PageSize: pageSize,
            TotalCount: sqlTotalCount,
            TotalPages: sqlTotalPages,
            LastSequence: _globalSequence,
            LocatedRowIndexOnPage: sqlLocatedRowIndex,
            Processes: rows,
            ProcessDepths: depths,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: pageIcons);
    }

    private TelemetryPageResponse QueryArtifactsPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(4);

        if (string.Equals(filterKey, "Extractable", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("can_extract = 1");
        }
        else if (string.Equals(filterKey, "DiskDiff", StringComparison.OrdinalIgnoreCase))
        {
            conditions.Add("is_from_disk_scan = 1");
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchesDiskScanLabel = MatchesDiskScanSearchTerm(searchText);
            conditions.Add("""
                (file_name LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR normalized_path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (sha256 IS NOT NULL AND sha256 LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchesDiskScanLabel ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Artifacts,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildArtifactOrderByClause(sortColumn, sortDescending);

        int totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM artifacts {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        string? locatePath = TryParseLocateArtifactPath(locateItemKey);
        if (totalCount > 0 && !string.IsNullOrWhiteSpace(locatePath))
        {
            long? index = LocateRowIndexLocked(
                $"SELECT normalized_path, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM artifacts {whereClause}",
                "normalized_path = @locateKey COLLATE NOCASE",
                parameters,
                "@locateKey",
                locatePath);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (effectivePage - 1) * pageSize;
        List<TelemetryArtifactRecord> rows = ReadArtifactsLocked(
            $"""
            SELECT normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                   last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                   source, is_from_disk_scan
            FROM artifacts
            {whereClause}
            ORDER BY {orderByClause}
            LIMIT @limit OFFSET @offset;
            """,
            parameters,
            pageSize,
            offset);

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Artifacts,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: _globalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Artifacts: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryFilesPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(8);

        switch (filterKey.ToUpperInvariant())
        {
            case "CREATED":
                conditions.Add("UPPER(action) = 'CREATED'");
                break;
            case "MODIFIED":
                conditions.Add("UPPER(action) = 'MODIFIED'");
                break;
            case "DELETED":
                conditions.Add("UPPER(action) = 'DELETED'");
                break;
            case "EXTRACTABLE":
                conditions.Add("can_extract = 1");
                break;
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchCreated = ContainsOrdinalIgnoreCase("Created", searchText) || ContainsOrdinalIgnoreCase("已创建", searchText);
            bool matchModified = ContainsOrdinalIgnoreCase("Modified", searchText) || ContainsOrdinalIgnoreCase("已修改", searchText);
            bool matchDeleted = ContainsOrdinalIgnoreCase("Deleted", searchText) || ContainsOrdinalIgnoreCase("已删除", searchText);
            bool matchRenamed = ContainsOrdinalIgnoreCase("Renamed", searchText) || ContainsOrdinalIgnoreCase("已重命名", searchText);
            bool matchDiskScan = MatchesDiskScanSearchTerm(searchText);

            conditions.Add("""
                (path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR action LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (sha256 IS NOT NULL AND sha256 LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchCreated = 1 AND UPPER(action) IN ('CREATED', 'CREATE'))
                 OR (@matchModified = 1 AND UPPER(action) IN ('MODIFIED', 'MODIFY', 'WRITE'))
                 OR (@matchDeleted = 1 AND UPPER(action) IN ('DELETED', 'DELETE'))
                 OR (@matchRenamed = 1 AND UPPER(action) IN ('RENAMED', 'RENAME'))
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchCreated", matchCreated ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchModified", matchModified ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchDeleted", matchDeleted ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchRenamed", matchRenamed ? 1 : 0));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchDiskScan ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Files,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildFileOrderByClause(sortColumn, sortDescending);

        int totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM file_events {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "file:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateRowIndexLocked(
                $"SELECT sequence, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM file_events {whereClause}",
                "sequence = @locateKey",
                parameters,
                "@locateKey",
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (effectivePage - 1) * pageSize;
        List<TelemetryFileEvent> rows = ReadFileEventsLocked(
            $"""
            SELECT sequence, timestamp_utc, action, path, process_name, process_id,
                   size_bytes, sha256, can_extract, source
            FROM file_events
            {whereClause}
            ORDER BY {orderByClause}
            LIMIT @limit OFFSET @offset;
            """,
            parameters,
            pageSize,
            offset);

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Files,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: _globalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Files: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryRegistryPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(4);

        switch (filterKey.ToUpperInvariant())
        {
            case "PERSISTENCE":
                conditions.Add("is_persistence = 1");
                break;
            case "SETVALUE":
                conditions.Add("(UPPER(action) IN ('SETVALUE', 'MODIFIED') OR (UPPER(action) = 'CREATED' AND value_name IS NOT NULL AND length(trim(value_name)) > 0))");
                break;
            case "CREATEKEY":
                conditions.Add("UPPER(action) IN ('CREATEKEY', 'CREATED')");
                break;
            case "DELETE":
                conditions.Add("action LIKE '%Delete%' COLLATE NOCASE");
                break;
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            bool matchDiskScan = MatchesDiskScanSearchTerm(searchText);
            conditions.Add("""
                (key_path LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR action LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (value_name IS NOT NULL AND value_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (value_data IS NOT NULL AND value_data LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (@matchDiskScan = 1 AND source = 2 AND process_id <= 0 AND (process_name IS NULL OR length(trim(process_name)) = 0)))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
            parameters.Add(new SqliteParameter("@matchDiskScan", matchDiskScan ? 1 : 0));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Registry,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildRegistryOrderByClause(sortColumn, sortDescending);

        int totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM registry_events {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "reg:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateRowIndexLocked(
                $"SELECT sequence, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM registry_events {whereClause}",
                "sequence = @locateKey",
                parameters,
                "@locateKey",
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (effectivePage - 1) * pageSize;
        List<TelemetryRegistryEvent> rows = ReadRegistryEventsLocked(
            $"""
            SELECT sequence, timestamp_utc, action, key_path, value_name, value_data,
                   process_name, process_id, is_persistence, source
            FROM registry_events
            {whereClause}
            ORDER BY {orderByClause}
            LIMIT @limit OFFSET @offset;
            """,
            parameters,
            pageSize,
            offset);

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Registry,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: _globalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Registry: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private TelemetryPageResponse QueryNetworkPageLocked(
        int requestedPage,
        int pageSize,
        string searchText,
        string filterKey,
        string? sortColumn,
        bool sortDescending,
        string? locateItemKey,
        bool includeIcons,
        TelemetryFilterGroup? filterGroup)
    {
        var conditions = new List<string>(3);
        var parameters = new List<SqliteParameter>(4);

        switch (filterKey.ToUpperInvariant())
        {
            case "BLOCKED":
                conditions.Add("is_blocked = 1");
                break;
            case "ALLOWED":
                conditions.Add("is_blocked = 0");
                break;
            case "TCP":
                conditions.Add("UPPER(protocol) = 'TCP'");
                break;
            case "UDP":
                conditions.Add("UPPER(protocol) = 'UDP'");
                break;
            case "DNS":
                conditions.Add("UPPER(protocol) = 'DNS'");
                break;
        }

        if (!string.IsNullOrEmpty(searchText))
        {
            string pattern = BuildLikePattern(searchText);
            conditions.Add("""
                (remote_endpoint LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR (domain_name IS NOT NULL AND domain_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR protocol LIKE @search ESCAPE '\' COLLATE NOCASE
                 OR CAST(remote_port AS TEXT) LIKE @search ESCAPE '\'
                 OR (process_name IS NOT NULL AND process_name LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND CAST(process_id AS TEXT) LIKE @search ESCAPE '\')
                 OR (process_name IS NOT NULL AND process_id > 0 AND (process_name || ' (' || CAST(process_id AS TEXT) || ')') LIKE @search ESCAPE '\' COLLATE NOCASE)
                 OR (process_id > 0 AND ('PID ' || CAST(process_id AS TEXT)) LIKE @search ESCAPE '\' COLLATE NOCASE))
                """);
            parameters.Add(new SqliteParameter("@search", pattern));
        }

        if (TelemetryFilterSqlBuilder.TryBuildWhereFragment(
            TelemetryPageTab.Network,
            filterGroup,
            parameters,
            out string filterGroupFragment))
        {
            conditions.Add(filterGroupFragment);
        }

        string whereClause = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : string.Empty;
        string orderByClause = BuildNetworkOrderByClause(sortColumn, sortDescending);

        int totalCount = ExecuteCountWithParametersLocked($"SELECT COUNT(*) FROM network_events {whereClause};", parameters);
        int totalPages = Math.Max(1, (totalCount + pageSize - 1) / pageSize);
        int effectivePage = Math.Clamp(requestedPage, 1, totalPages);
        int? locatedRowIndex = null;

        long? locateSeq = TryParseLocateLong(locateItemKey, "net:");
        if (totalCount > 0 && locateSeq.HasValue)
        {
            long? index = LocateRowIndexLocked(
                $"SELECT sequence, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM network_events {whereClause}",
                "sequence = @locateKey",
                parameters,
                "@locateKey",
                locateSeq.Value);
            if (index.HasValue)
            {
                effectivePage = (int)(index.Value / pageSize) + 1;
                locatedRowIndex = (int)(index.Value % pageSize);
            }
        }

        int offset = (effectivePage - 1) * pageSize;
        List<TelemetryNetworkEvent> rows = ReadNetworkEventsLocked(
            $"""
            SELECT sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                   process_name, process_id, is_blocked, bytes_sent, source
            FROM network_events
            {whereClause}
            ORDER BY {orderByClause}
            LIMIT @limit OFFSET @offset;
            """,
            parameters,
            pageSize,
            offset);

        var pids = new HashSet<int>();
        for (int i = 0; i < rows.Count; i++)
        {
            if (rows[i].ProcessId > 0)
            {
                pids.Add(rows[i].ProcessId);
            }
        }

        Dictionary<int, string> pidPaths = QueryProcessImagePathsByPidLocked(pids);
        Dictionary<string, string>? icons = includeIcons ? QueryIconsForPathsLocked(pidPaths.Values) : null;

        return new TelemetryPageResponse(
            SandboxId: SandboxId,
            Tab: TelemetryPageTab.Network,
            Page: effectivePage,
            PageSize: pageSize,
            TotalCount: totalCount,
            TotalPages: totalPages,
            LastSequence: _globalSequence,
            LocatedRowIndexOnPage: locatedRowIndex,
            Network: rows,
            ProcessImagePathsByPid: pidPaths,
            ProcessIconsBase64: icons);
    }

    private long? LocateProcessRowIndexLocked(
        string whereClause,
        string orderByClause,
        List<SqliteParameter> baseParameters,
        ProcessLocateKey locateKey)
    {
        string rankedSubquery =
            $"SELECT instance_key, process_id, process_start_key, (ROW_NUMBER() OVER (ORDER BY {orderByClause}) - 1) AS idx FROM processes {whereClause}";

        if (locateKey.ProcessStartKey.HasValue)
        {
            return LocateRowIndexLocked(
                rankedSubquery,
                "process_start_key = @locateKey",
                baseParameters,
                "@locateKey",
                unchecked((long)locateKey.ProcessStartKey.Value));
        }

        if (locateKey.ProcessId.HasValue && locateKey.StartedAtTicks.HasValue)
        {
            string instanceKey = string.Create(
                CultureInfo.InvariantCulture,
                $"p:{locateKey.ProcessId.Value}:{locateKey.StartedAtTicks.Value}");
            return LocateRowIndexLocked(
                rankedSubquery,
                "instance_key = @locateKey",
                baseParameters,
                "@locateKey",
                instanceKey);
        }

        if (locateKey.ProcessId.HasValue)
        {
            return LocateRowIndexLocked(
                rankedSubquery,
                "process_id = @locateKey",
                baseParameters,
                "@locateKey",
                locateKey.ProcessId.Value);
        }

        return null;
    }

    private long? LocateRowIndexLocked(
        string rankedSubquerySql,
        string matchPredicateSql,
        List<SqliteParameter> baseParameters,
        string locateParameterName,
        object locateParameterValue)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = $"SELECT idx FROM ({rankedSubquerySql}) WHERE {matchPredicateSql} LIMIT 1;";
        AddClonedParameters(cmd, baseParameters);
        cmd.Parameters.AddWithValue(locateParameterName, locateParameterValue);

        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull
            ? null
            : Convert.ToInt64(scalar, CultureInfo.InvariantCulture);
    }

    private int ExecuteCountWithParametersLocked(string sql, List<SqliteParameter> parameters)
    {
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        AddClonedParameters(cmd, parameters);
        object? scalar = cmd.ExecuteScalar();
        return scalar is null or DBNull ? 0 : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);
    }

    private Dictionary<int, string> QueryProcessImagePathsByPidLocked(IEnumerable<int> pids)
    {
        var distinct = new List<int>();
        var seen = new HashSet<int>();
        foreach (int pid in pids)
        {
            if (pid > 0 && seen.Add(pid))
            {
                distinct.Add(pid);
            }
        }

        var result = new Dictionary<int, string>();
        if (distinct.Count == 0)
        {
            return result;
        }

        const int ChunkSize = 250;
        for (int start = 0; start < distinct.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, distinct.Count - start);
            using SqliteCommand cmd = _connection.CreateCommand();
            var inClause = new StringBuilder(count * 5);

            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string paramName = string.Create(CultureInfo.InvariantCulture, $"@p{i}");
                inClause.Append(paramName);
                cmd.Parameters.AddWithValue(paramName, distinct[start + i]);
            }

            cmd.CommandText = $"""
                SELECT process_id, image_path
                FROM processes
                WHERE process_id IN ({inClause})
                  AND image_path IS NOT NULL
                  AND length(trim(image_path)) > 0
                ORDER BY is_alive ASC, started_at_ticks ASC;
                """;

            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                int pid = reader.GetInt32(0);
                string path = reader.GetString(1).Trim();
                if (!string.IsNullOrEmpty(path))
                {
                    result[pid] = path;
                }
            }
        }

        return result;
    }

    private Dictionary<string, string> QueryIconsForPathsLocked(IEnumerable<string?> rawPaths)
    {
        var requested = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string? raw in rawPaths)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim();
            if (seen.Add(trimmed))
            {
                requested.Add(trimmed);
            }
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (requested.Count == 0)
        {
            return result;
        }

        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        const int ChunkSize = 250;
        for (int start = 0; start < requested.Count; start += ChunkSize)
        {
            int count = Math.Min(ChunkSize, requested.Count - start);
            using SqliteCommand cmd = _connection.CreateCommand();
            var inClause = new StringBuilder(count * 5);

            for (int i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    inClause.Append(", ");
                }

                string paramName = string.Create(CultureInfo.InvariantCulture, $"@i{i}");
                inClause.Append(paramName);
                cmd.Parameters.AddWithValue(paramName, requested[start + i]);
            }

            cmd.CommandText = $"SELECT image_path, icon_png FROM process_icons WHERE image_path IN ({inClause});";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string path = reader.GetString(0);
                byte[] pngBytes = ReadBlobBytes(reader, 1);
                if (pngBytes.Length > 0)
                {
                    found[path] = Convert.ToBase64String(pngBytes);
                }
            }
        }

        for (int i = 0; i < requested.Count; i++)
        {
            if (found.TryGetValue(requested[i], out string? iconBase64))
            {
                result[requested[i]] = iconBase64;
            }
        }

        return result;
    }

    private Dictionary<string, string> ReadAllProcessIconsLocked(List<string?> preferredProcessPaths)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = string.Create(
            CultureInfo.InvariantCulture,
            $"SELECT image_path, icon_png FROM process_icons LIMIT {MaxProcessIconRows};");

        int totalBase64Chars = 0;
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string path = reader.GetString(0);
            byte[] pngBytes = ReadBlobBytes(reader, 1);
            if (!PngHeaderValidator.IsValidPng(pngBytes))
            {
                continue;
            }

            string encoded = Convert.ToBase64String(pngBytes);
            if (totalBase64Chars + encoded.Length > MaxProcessIconsQueryBase64Chars)
            {
                break;
            }

            totalBase64Chars += encoded.Length;
            result[path] = encoded;
        }

        // Align keys to exact casing used on processes so Ordinal dictionary lookups also succeed.
        for (int i = 0; i < preferredProcessPaths.Count; i++)
        {
            string? procPath = preferredProcessPaths[i];
            if (!string.IsNullOrWhiteSpace(procPath) && result.TryGetValue(procPath, out string? icon))
            {
                result[procPath.Trim()] = icon;
            }
        }

        return result;
    }

    private List<TelemetryProcessRecord> ReadProcessesLocked(
        string sql,
        List<SqliteParameter>? parameters = null,
        int? limit = null,
        int? offset = null)
    {
        var results = new List<TelemetryProcessRecord>();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryProcessRecord(
                ProcessId: reader.GetInt32(0),
                ParentProcessId: reader.GetInt32(1),
                ImageName: reader.GetString(2),
                ImagePath: reader.IsDBNull(3) ? null : reader.GetString(3),
                CommandLine: reader.IsDBNull(4) ? null : reader.GetString(4),
                StartedAtUtc: FromUtcTicks(reader.GetInt64(5)),
                ExitedAtUtc: reader.IsDBNull(6) ? null : FromUtcTicks(reader.GetInt64(6)),
                ExitCode: reader.IsDBNull(7) ? null : reader.GetInt32(7),
                IsAlive: reader.GetInt32(8) != 0,
                IsTrackedRoot: reader.GetInt32(9) != 0,
                Source: (TelemetrySource)reader.GetInt32(10),
                ProcessStartKey: unchecked((ulong)reader.GetInt64(11)),
                ParentProcessStartKey: unchecked((ulong)reader.GetInt64(12)),
                CreatorProcessId: reader.GetInt32(13),
                CreationMethod: reader.IsDBNull(14) ? null : reader.GetString(14)));
        }

        return results;
    }

    private List<TelemetryArtifactRecord> ReadArtifactsLocked(
        string sql,
        List<SqliteParameter>? parameters = null,
        int? limit = null,
        int? offset = null)
    {
        var results = new List<TelemetryArtifactRecord>();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadArtifactRecord(reader));
        }

        return results;
    }

    private List<TelemetryArtifactRecord> ReadArtifactsLocked(string sql, long cursor)
    {
        return ReadArtifactsLocked(
            sql,
            [new SqliteParameter("@cursor", cursor)],
            limit: null,
            offset: null);
    }

    private List<TelemetryFileEvent> ReadFileEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadFileEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryFileEvent> ReadFileEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryFileEvent>();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryFileEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Action: reader.GetString(2),
                Path: reader.GetString(3),
                ProcessName: reader.IsDBNull(4) ? null : reader.GetString(4),
                ProcessId: reader.GetInt32(5),
                SizeBytes: reader.GetInt64(6),
                Sha256: reader.IsDBNull(7) ? null : reader.GetString(7),
                CanExtract: reader.GetInt32(8) != 0,
                Source: (TelemetrySource)reader.GetInt32(9)));
        }

        return results;
    }

    private List<TelemetryRegistryEvent> ReadRegistryEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadRegistryEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryRegistryEvent> ReadRegistryEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryRegistryEvent>();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryRegistryEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Action: reader.GetString(2),
                KeyPath: reader.GetString(3),
                ValueName: reader.IsDBNull(4) ? null : reader.GetString(4),
                ValueData: reader.IsDBNull(5) ? null : reader.GetString(5),
                ProcessName: reader.IsDBNull(6) ? null : reader.GetString(6),
                ProcessId: reader.GetInt32(7),
                IsPersistence: reader.GetInt32(8) != 0,
                Source: (TelemetrySource)reader.GetInt32(9)));
        }

        return results;
    }

    private List<TelemetryNetworkEvent> ReadNetworkEventsLocked(
        string sql,
        long? cursor = null)
    {
        List<SqliteParameter>? parameters = cursor.HasValue
            ? [new SqliteParameter("@cursor", cursor.Value)]
            : null;
        return ReadNetworkEventsLocked(sql, parameters, limit: null, offset: null);
    }

    private List<TelemetryNetworkEvent> ReadNetworkEventsLocked(
        string sql,
        List<SqliteParameter>? parameters,
        int? limit,
        int? offset)
    {
        var results = new List<TelemetryNetworkEvent>();
        using SqliteCommand cmd = _connection.CreateCommand();
        cmd.CommandText = sql;
        if (parameters is not null)
        {
            AddClonedParameters(cmd, parameters);
        }

        if (limit.HasValue)
        {
            cmd.Parameters.AddWithValue("@limit", limit.Value);
        }

        if (offset.HasValue)
        {
            cmd.Parameters.AddWithValue("@offset", offset.Value);
        }

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new TelemetryNetworkEvent(
                Sequence: reader.GetInt64(0),
                TimestampUtc: ParseUtc(reader.GetString(1)),
                Protocol: reader.GetString(2),
                RemoteEndpoint: reader.GetString(3),
                DomainName: reader.IsDBNull(4) ? null : reader.GetString(4),
                RemotePort: (ushort)Math.Clamp(reader.GetInt32(5), 0, ushort.MaxValue),
                ProcessName: reader.IsDBNull(6) ? null : reader.GetString(6),
                ProcessId: reader.GetInt32(7),
                IsBlocked: reader.GetInt32(8) != 0,
                BytesSent: reader.GetInt64(9),
                Source: (TelemetrySource)reader.GetInt32(10)));
        }

        return results;
    }

    private static int ResolveParentIndex(
        List<TelemetryProcessRecord> processes,
        Dictionary<ulong, List<int>> byStartKey,
        Dictionary<int, List<int>> byPid,
        int childIndex,
        TelemetryProcessRecord child)
    {
        // 1. Exact OS kernel identity match via ParentProcessStartKey (disambiguated across boots by timeline).
        if (child.ParentProcessStartKey > 0
            && child.ParentProcessStartKey != child.ProcessStartKey)
        {
            int startKeyParent = FindNearestInstanceByStartKey(
                byStartKey,
                processes,
                child.ParentProcessStartKey,
                childIndex,
                child.StartedAtUtc);
            if (startKeyParent >= 0)
            {
                return startKeyParent;
            }
        }

        // 2. Indirect/spoofed creation lineage or missing OS parent -> resolve via CreatorProcessId.
        if (child.CreatorProcessId > 0)
        {
            bool useCreator = IsIndirectCreationMethod(child.CreationMethod)
                || child.ParentProcessId <= 0
                || FindNearestInstanceByPid(
                    byPid,
                    processes,
                    child.ParentProcessId,
                    childIndex,
                    child.StartedAtUtc,
                    allowLiveFallback: false) < 0;

            if (useCreator)
            {
                int creatorParent = FindNearestInstanceByPid(
                    byPid,
                    processes,
                    child.CreatorProcessId,
                    childIndex,
                    child.StartedAtUtc,
                    allowLiveFallback: true);
                if (creatorParent >= 0)
                {
                    return creatorParent;
                }
            }
        }

        // 3. Fallback to ParentProcessId matching an instance whose StartedAtUtc <= child.StartedAtUtc.
        if (child.ParentProcessId > 0)
        {
            return FindNearestInstanceByPid(
                byPid,
                processes,
                child.ParentProcessId,
                childIndex,
                child.StartedAtUtc,
                allowLiveFallback: false);
        }

        return -1;
    }

    private static int FindNearestInstanceByStartKey(
        Dictionary<ulong, List<int>> byStartKey,
        List<TelemetryProcessRecord> processes,
        ulong targetStartKey,
        int childIndex,
        DateTimeOffset childStartedAtUtc)
    {
        if (targetStartKey == 0 || !byStartKey.TryGetValue(targetStartKey, out List<int>? candidates))
        {
            return -1;
        }

        if (candidates.Count == 1)
        {
            return candidates[0] != childIndex ? candidates[0] : -1;
        }

        int bestLiveAtSpawn = -1;
        int bestEarlierAny = -1;

        for (int i = 0; i < candidates.Count; i++)
        {
            int candidateIndex = candidates[i];
            if (candidateIndex == childIndex)
            {
                continue;
            }

            TelemetryProcessRecord candidate = processes[candidateIndex];
            if (candidate.StartedAtUtc <= childStartedAtUtc)
            {
                bestEarlierAny = candidateIndex;

                bool aliveAtSpawn = candidate.IsAlive
                    || !candidate.ExitedAtUtc.HasValue
                    || candidate.ExitedAtUtc.Value >= childStartedAtUtc;
                if (aliveAtSpawn)
                {
                    bestLiveAtSpawn = candidateIndex;
                }
            }
        }

        return bestLiveAtSpawn >= 0 ? bestLiveAtSpawn : bestEarlierAny;
    }

    private static int FindNearestInstanceByPid(
        Dictionary<int, List<int>> byPid,
        List<TelemetryProcessRecord> processes,
        int targetPid,
        int childIndex,
        DateTimeOffset childStartedAtUtc,
        bool allowLiveFallback)
    {
        if (targetPid <= 0 || !byPid.TryGetValue(targetPid, out List<int>? candidates))
        {
            return -1;
        }

        int bestLiveAtSpawn = -1;
        int bestEarlierAny = -1;
        int bestLiveFallback = -1;

        for (int i = 0; i < candidates.Count; i++)
        {
            int candidateIndex = candidates[i];
            if (candidateIndex == childIndex)
            {
                continue;
            }

            TelemetryProcessRecord candidate = processes[candidateIndex];
            if (candidate.StartedAtUtc <= childStartedAtUtc)
            {
                // Candidates are sorted ascending by StartedAtUtc, so later matches are nearer in time.
                bestEarlierAny = candidateIndex;

                bool aliveAtSpawn = candidate.IsAlive
                    || !candidate.ExitedAtUtc.HasValue
                    || candidate.ExitedAtUtc.Value >= childStartedAtUtc;
                if (aliveAtSpawn)
                {
                    bestLiveAtSpawn = candidateIndex;
                }
            }
            else if (allowLiveFallback && candidate.IsAlive)
            {
                bestLiveFallback = candidateIndex;
            }
        }

        if (bestLiveAtSpawn >= 0)
        {
            return bestLiveAtSpawn;
        }

        if (bestEarlierAny >= 0)
        {
            return bestEarlierAny;
        }

        return allowLiveFallback ? bestLiveFallback : -1;
    }

    private static bool IsIndirectCreationMethod(string? creationMethod)
    {
        if (string.IsNullOrWhiteSpace(creationMethod))
        {
            return false;
        }

        string method = creationMethod.Trim();
        return string.Equals(method, "RemoteThread", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Wmi", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "Service", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "ScheduledTask", StringComparison.OrdinalIgnoreCase)
            || string.Equals(method, "PpidSpoofed", StringComparison.OrdinalIgnoreCase);
    }

    private static TelemetryArtifactRecord ReadArtifactRecord(SqliteDataReader reader)
    {
        string normalizedPath = reader.GetString(0);
        return new TelemetryArtifactRecord(
            ItemKey: $"artifact:{normalizedPath.ToUpperInvariant()}",
            FileName: reader.GetString(1),
            NormalizedPath: normalizedPath,
            InitialAction: reader.GetString(2),
            FirstSequence: reader.GetInt64(3),
            LatestSequence: reader.GetInt64(4),
            LastWriteUtc: ParseUtc(reader.GetString(5)),
            SizeBytes: reader.GetInt64(6),
            Sha256: reader.IsDBNull(7) ? null : reader.GetString(7),
            ProcessName: reader.IsDBNull(8) ? null : reader.GetString(8),
            ProcessId: reader.GetInt32(9),
            CanExtract: reader.GetInt32(10) != 0,
            Source: (TelemetrySource)reader.GetInt32(11),
            IsFromDiskScan: reader.GetInt32(12) != 0);
    }

    private static byte[] ReadBlobBytes(SqliteDataReader reader, int ordinal)
    {
        long length = reader.GetBytes(ordinal, 0, null, 0, 0);
        if (length <= 0)
        {
            return [];
        }

        byte[] buffer = new byte[length];
        _ = reader.GetBytes(ordinal, 0, buffer, 0, buffer.Length);
        return buffer;
    }

    private static string BuildProcessOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "PID" or "PROCESSID" => $"process_id {dir}, started_at_ticks {dir}",
            "IMAGENAME" or "NAME" => $"image_name COLLATE NOCASE {dir}, process_id {dir}",
            "PARENTPID" or "PARENTPROCESSID" => $"parent_process_id {dir}, process_id {dir}",
            "STATUS" or "ISALIVE" => descending
                ? "is_alive ASC, process_id DESC"
                : "is_alive DESC, process_id ASC",
            "METHOD" or "CREATIONMETHOD" => $"COALESCE(creation_method, '') COLLATE NOCASE {dir}, started_at_ticks {dir}, process_id {dir}",
            "STARTEDAT" or "STARTEDATUTC" => $"started_at_ticks {dir}, process_id {dir}",
            _ => $"started_at_ticks {dir}, process_id {dir}",
        };
    }

    private static string BuildArtifactOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "PATH" or "NORMALIZEDPATH" => $"normalized_path COLLATE NOCASE {dir}, file_name COLLATE NOCASE {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}
                """,
            "SIZE" or "SIZEBYTES" => $"size_bytes {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            "LASTWRITE" or "LASTWRITEUTC" => $"last_write_utc {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            "ACTION" or "CANEXTRACT" => $"can_extract {dir}, file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
            _ => $"file_name COLLATE NOCASE {dir}, normalized_path COLLATE NOCASE {dir}",
        };
    }

    private static string BuildFileOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "ACTION" => $"action COLLATE NOCASE {dir}, sequence {dir}",
            "PATH" => $"path COLLATE NOCASE {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            "SIZE" or "SIZEBYTES" => $"size_bytes {dir}, sequence {dir}",
            _ => $"sequence {dir}",
        };
    }

    private static string BuildRegistryOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "ACTION" => $"action COLLATE NOCASE {dir}, sequence {dir}",
            "KEYPATH" => $"key_path COLLATE NOCASE {dir}, sequence {dir}",
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN source = 2 AND process_id <= 0 THEN 'Disk Scan'
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            _ => $"sequence {dir}",
        };
    }

    private static string BuildNetworkOrderByClause(string? sortColumn, bool descending)
    {
        string dir = descending ? "DESC" : "ASC";
        return (sortColumn?.ToUpperInvariant() ?? string.Empty) switch
        {
            "TIMESTAMP" or "TIMESTAMPUTC" => $"timestamp_utc {dir}, sequence {dir}",
            "PROTOCOL" => $"protocol COLLATE NOCASE {dir}, sequence {dir}",
            "DESTINATION" => $"""
                (COALESCE(NULLIF(trim(domain_name), ''), remote_endpoint)
                 || CASE WHEN remote_port > 0 THEN ':' || CAST(remote_port AS TEXT) ELSE '' END) COLLATE NOCASE {dir}, sequence {dir}
                """,
            "PROCESS" => $"""
                CASE
                    WHEN process_name IS NOT NULL AND length(trim(process_name)) > 0 THEN
                        CASE WHEN process_id > 0 THEN process_name || ' (' || CAST(process_id AS TEXT) || ')' ELSE process_name END
                    WHEN process_id > 0 THEN 'PID ' || CAST(process_id AS TEXT)
                    ELSE '—'
                END COLLATE NOCASE {dir}, sequence {dir}
                """,
            "STATUS" or "ISBLOCKED" => $"is_blocked {dir}, sequence {dir}",
            _ => $"sequence {dir}",
        };
    }

    private static void AddClonedParameters(SqliteCommand target, List<SqliteParameter> source)
    {
        for (int i = 0; i < source.Count; i++)
        {
            target.Parameters.AddWithValue(source[i].ParameterName, source[i].Value ?? DBNull.Value);
        }
    }

    private static string BuildLikePattern(string query)
    {
        return "%" + TelemetryFilterSqlBuilder.EscapeLikeValue(query) + "%";
    }

    private static bool MatchesDiskScanSearchTerm(string query)
    {
        return ContainsOrdinalIgnoreCase("Disk Scan", query)
            || ContainsOrdinalIgnoreCase("DiskDiff", query)
            || ContainsOrdinalIgnoreCase("磁盘扫描", query);
    }

    private static bool ContainsOrdinalIgnoreCase(string source, string term)
    {
        return source.Contains(term, StringComparison.OrdinalIgnoreCase);
    }

    private static ProcessLocateKey? TryParseLocateProcessKey(string? locateKey)
    {
        const string Prefix = "proc:";
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> payload = locateKey.AsSpan(Prefix.Length).Trim();
        if (payload.IsEmpty)
        {
            return null;
        }

        if ((payload.StartsWith("k:", StringComparison.OrdinalIgnoreCase))
            && ulong.TryParse(payload[2..], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong startKey))
        {
            return new ProcessLocateKey(ProcessStartKey: startKey, ProcessId: null, StartedAtTicks: null);
        }

        int colonIdx = payload.IndexOf(':');
        if (colonIdx > 0
            && int.TryParse(payload[..colonIdx], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pidWithTicks)
            && long.TryParse(payload[(colonIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks))
        {
            return new ProcessLocateKey(ProcessStartKey: null, ProcessId: pidWithTicks, StartedAtTicks: ticks);
        }

        if (int.TryParse(payload, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
        {
            return new ProcessLocateKey(ProcessStartKey: null, ProcessId: pid, StartedAtTicks: null);
        }

        return null;
    }

    private static bool MatchesProcessLocateKey(TelemetryProcessRecord process, ProcessLocateKey locateKey)
    {
        if (locateKey.ProcessStartKey.HasValue)
        {
            return process.ProcessStartKey == locateKey.ProcessStartKey.Value;
        }

        if (locateKey.ProcessId.HasValue && locateKey.StartedAtTicks.HasValue)
        {
            return process.ProcessId == locateKey.ProcessId.Value
                && process.StartedAtUtc.UtcTicks == locateKey.StartedAtTicks.Value;
        }

        return locateKey.ProcessId.HasValue && process.ProcessId == locateKey.ProcessId.Value;
    }

    private static long? TryParseLocateLong(string? locateKey, string prefix)
    {
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return long.TryParse(
            locateKey.AsSpan(prefix.Length),
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out long value)
            ? value
            : null;
    }

    private static string? TryParseLocateArtifactPath(string? locateKey)
    {
        const string Prefix = "artifact:";
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string raw = locateKey[Prefix.Length..].Trim();
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        return TryNormalizeConcreteDrivePath(raw, out string normalized) ? normalized : raw;
    }
}
