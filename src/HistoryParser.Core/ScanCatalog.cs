namespace HistoryParser.Core;

/// <summary>Everything a scan can read, as the list to choose from before one. Leaving something out means it is not read at all.</summary>
public static class ScanCatalog
{
    /// <param name="Label">Also how it is named when it was left out.</param>
    /// <param name="Readers">The names of the collectors and checks behind it.</param>
    public sealed record Item(string Group, string Label, string Tip, params string[] Readers);

    public const string Memory = "Process memory", GameLogs = "Game and launcher logs";

    public static readonly IReadOnlyList<Item> Items =
    [
        new("Programs that ran", "Prefetch", "Programs, run times and every file they opened", "Prefetch"),
        new("Programs that ran", "BAM", "Last run per user, deleted entries and key permissions included", "BAM / DAM", "BAM deleted entries"),
        new("Programs that ran", "Amcache", "Program files and drivers with SHA-1 and publisher", "Amcache"),
        new("Programs that ran", "PCA", "Windows 11's launch log", "PCA (Windows 11)"),
        new("Programs that ran", "UserAssist", "Programs started from Explorer", "UserAssist"),
        new("Programs that ran", "ShimCache", "Files Windows checked for compatibility", "ShimCache"),
        new("Programs that ran", "MuiCache", "Names of programs that showed a window", "MuiCache"),
        new("Programs that ran", "Java usage", "Java runtimes that were started", "Java usage (.oracle_jre_usage)"),
        new("Programs that ran", "Taskbar and compatibility", "Taskbar use and the compatibility assistant", "Taskbar & compatibility records"),
        new("Programs that ran", "Privacy access", "Programs that used the microphone, camera or location", "Privacy access records"),
        new("Programs that ran", "Registry run records", "Jump-list times, memory diagnostics and network tracing keys", "Registry run records"),
        new("Programs that ran", "Scheduled tasks", "What each task last started, and when", "Scheduled tasks"),
        new("Programs that ran", "Crash reports", "Programs that crashed", "Crash reports"),
        new("Programs that ran", "Loaded drivers", "Kernel drivers loaded now", "Loaded drivers"),

        new("Files and history", "USN journal", "Files created, deleted, renamed and changed", "USN Journal"),
        new("Files and history", "Recycle Bin", "Deleted files and where they were", "Recycle Bin"),
        new("Files and history", "Recent files", "Shortcuts Windows keeps to opened files", "Recent shortcuts"),
        new("Files and history", "Jump lists", "Files opened per program", "Jump lists"),
        new("Files and history", "File dialogs", "Files picked in Open and Save windows", "File dialogs"),
        new("Files and history", "Command history", "PowerShell, CMD, Run box and Explorer", "Command history"),
        new("Files and history", Memory, "Paths left in Explorer, Java and Windows services", "Process memory strings"),
        new("Files and history", "USB devices", "Devices connected and removed", "USB devices"),
        new("Files and history", "Program arguments", "What programs were started with", "Program arguments"),
        new("Files and history", GameLogs, "Launch arguments in up to 90 days of logs", GameLogs),

        new("Tampering", "Recording settings", "Whether Windows is still recording what runs", "System state", "Recording"),
        new("Tampering", "Services", "Stopped, frozen or restarted services", "Services"),
        new("Tampering", "Event logs", "Cleared, disabled, locked or edited logs, and the events in them", "Event logs"),
        new("Tampering", "Evidence files", "Records deleted or replaced on disk", "Evidence files"),
        new("Tampering", "Running programs", "Programs whose code was replaced in memory", "Running programs"),
        new("Tampering", "Antivirus", "What it caught, and when it was off", "Antivirus", "Defender detections"),
    ];

    /// <summary>The names of the collectors and checks to leave out when only <paramref name="chosen"/> (labels) are scanned.</summary>
    public static HashSet<string> Skip(IEnumerable<string> chosen)
    {
        var keep = chosen.ToHashSet(StringComparer.Ordinal);
        return Items.Where(i => !keep.Contains(i.Label)).SelectMany(i => i.Readers).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>What was left out, as the list names it.</summary>
    public static List<string> Labels(IReadOnlyCollection<string> skipped) =>
        Items.Where(i => i.Readers.Any(skipped.Contains)).Select(i => i.Label).ToList();
}
