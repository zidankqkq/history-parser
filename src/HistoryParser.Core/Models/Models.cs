namespace HistoryParser.Core.Models;

/// <summary>Where a piece of evidence came from.</summary>
public enum EvidenceSource
{
    Prefetch,
    Bam,
    Dam,
    Pca,
    UserAssist,
    ShimCache,
    MuiCache,
    JavaUsage,
    RecycleBin,
    UsnJournal,
    EventLog,
    ProcessMemory,
    ShellHistory,
    Amcache,
    RecentShortcut,
    FeatureUsage,
    CompatAssistant,
    CrashReport,
    Defender,
    CapabilityAccess,
    JumpList,
    /// <summary>A driver or kernel module that is loaded right now (the kernel's own list).</summary>
    LoadedDriver,
    /// <summary>A file picked in an Open / Save dialog, or a program that showed one.</summary>
    FileDialog,
    /// <summary>The last time Windows updated a program's jump list (Search\JumplistData): it was started or open then.</summary>
    JumpListTime,
    /// <summary>The last time Windows' memory diagnostics looked at a running program (RADAR). File name only.</summary>
    Radar,
    /// <summary>The first time a program used Windows' network connection libraries (a Tracing key). File name only.</summary>
    Tracing,
    /// <summary>What Task Scheduler says a task last started, and when.</summary>
    ScheduledTask,
}

/// <summary>What the evidence says happened to the file.</summary>
public enum EvidenceKind
{
    /// <summary>The file itself was started as a process.</summary>
    Execution,
    /// <summary>The file was loaded by another process (DLLs, jars run through javaw, ...).</summary>
    LoadedModule,
    /// <summary>The file is referenced, but the source carries no run time.</summary>
    Presence,
    Created,
    Deleted,
    Renamed,
    Modified,
    TimestampChanged,
    Recycled,
    /// <summary>A hard link (second name for the same file) was added or removed under this name.</summary>
    HardLinked,
}

public enum FileType { Exe, Dll, Jar, Script, Other }

public enum FileStatus { Exists, Deleted, InRecycleBin, Renamed, Missing, DriveNotConnected, Unknown }

/// <summary>Invalid = the contents changed after signing (the only failure that proves tampering); Untrusted = signed, but the certificate is expired, unknown, revoked or distrusted.</summary>
public enum SignatureStatus { NotChecked, Signed, Unsigned, Invalid, WindowsFile, NotApplicable, Untrusted }

public enum Severity { Info, Low, Medium, High }

public enum FindingCategory
{
    Integrity,
    ClockTampering,
    TimelineInconsistency,
    Deletion,
    AntiForensics,
    Driver,
    LogTampering,
    ServiceTampering,
    Usb,
    Arguments,
    Process,
    Defender,
    Persistence,
    Boot,
    Hardware,
    Injection,
    /// <summary>A kind an older version had and this one no longer does. Only in reports opened from file.</summary>
    Other,
}

public enum CheckState { Ok, Warning, Bad, Unknown }

public sealed record Evidence
{
    public required EvidenceSource Source { get; init; }
    public required EvidenceKind Kind { get; init; }
    /// <summary>Normalized full path (drive-letter form) when known. Pseudo entries start with '['.</summary>
    public required string Path { get; init; }
    public DateTime? TimeUtc { get; init; }
    public string Detail { get; init; } = "";
    /// <summary>Which record/process/user produced this (prefetch file name, SID, process name ...).</summary>
    public string? Origin { get; init; }
    public int? RunCount { get; init; }
    /// <summary>File last-modified time as recorded by the source (ShimCache).</summary>
    public DateTime? FileModifiedUtc { get; init; }
    /// <summary>What the file really is when its content says otherwise than its name (a jar renamed to .png).</summary>
    public FileType? ActualType { get; init; }
    /// <summary>Other side of a rename.</summary>
    public string? RelatedPath { get; init; }
}

/// <summary>
/// One record of one source as the source itself keeps it: a Prefetch file, a BAM entry, a file or driver Amcache lists. The
/// merged file list is built from <see cref="Evidence"/>; these are kept beside it so a source can be read on its own.
/// </summary>
public sealed record SourceRecord
{
    public required EvidenceSource Source { get; init; }
    public required string Path { get; init; }
    /// <summary>Prefetch and BAM: the last run. Amcache: when Windows wrote the record, which is not a run time.</summary>
    public DateTime? TimeUtc { get; init; }
    /// <summary>Every run time a Prefetch file keeps, newest first.</summary>
    public List<DateTime> Runs { get; init; } = new();
    public int? RunCount { get; init; }
    /// <summary>The Prefetch file's name, "BAM" or "DAM", or a driver's service.</summary>
    public string Record { get; init; } = "";
    public string User { get; init; } = "";
    /// <summary>A BAM entry that was deleted and read back from the registry file.</summary>
    public bool IsDeletedEntry { get; init; }
    /// <summary>In Amcache's list of drivers rather than its list of program files.</summary>
    public bool IsDriver { get; init; }
    /// <summary>Every file a Prefetch file names, whatever its kind.</summary>
    public List<string> Files { get; init; } = new();
    /// <summary>The ones of <see cref="Files"/> that hold a program under another kind of name, without a valid signature.</summary>
    public List<string> Disguised { get; init; } = new();
    public string Publisher { get; init; } = "";
    public string Product { get; init; } = "";
    public string Version { get; init; } = "";
    public string Sha1 { get; init; } = "";
    public FileStatus Status { get; set; } = FileStatus.Unknown;
    public SignatureStatus Signature { get; set; } = SignatureStatus.NotChecked;
    public string? Signer { get; set; }
}

public sealed record Finding
{
    public required Severity Severity { get; init; }
    public required FindingCategory Category { get; init; }
    public required string Title { get; init; }
    public required string Detail { get; init; }
    public string? Path { get; init; }
    public DateTime? TimeUtc { get; init; }
    /// <summary>Left by this screenshare suite itself, not by the player (see SelfTraces).</summary>
    public bool ByThisTool { get; init; }
    /// <summary>
    /// What the check that raised it graded it, before <see cref="Analysis.Verdict"/> decided the level it is shown at. Kept so
    /// the level can be worked out again (a report opened later, another build) from the same grade. Null in older reports.
    /// </summary>
    public Severity? Grade { get; init; }
    /// <summary>
    /// For a finding with no time of its own: the latest it can have happened (the last write of the history file or
    /// registry key it was read from). A finding that cannot be later than the period's start is not part of the period.
    /// </summary>
    public DateTime? NotAfterUtc { get; init; }
}

/// <param name="SinceUtc">When what the check reports came about (an exclusion was added, a journal was deleted), where that is known.</param>
public sealed record IntegrityCheck(string Area, string Name, CheckState State, string Detail, DateTime? SinceUtc = null)
{
    /// <summary>What the check reports came about before the period the scan was asked for: still true now, but not new.</summary>
    public bool Before(DateTime? periodStartUtc) => SinceUtc is { } since && periodStartUtc is { } start && since < start;
}

public sealed record SourceStatus(string Name, bool Success, int Items, string Message, TimeSpan Duration);

/// <summary>A detected change of the system clock (from an event, or inferred from out-of-order records).</summary>
public sealed record ClockChange
{
    public required string Source { get; init; }
    public required DateTime OldTimeUtc { get; init; }
    public required DateTime NewTimeUtc { get; init; }
    public string Detail { get; init; } = "";
    /// <summary>How suspicious this change is on its own (a time-service correction is not a user moving the clock).</summary>
    public Severity Severity { get; init; } = Severity.Medium;
    public TimeSpan Delta => NewTimeUtc - OldTimeUtc;
    public bool IsRollback => NewTimeUtc < OldTimeUtc;
}

public sealed record MemoryHit
{
    public required string Process { get; init; }
    public required int Pid { get; init; }
    public required string Path { get; init; }
    /// <summary>Timestamp text embedded in the string (DPS format), exactly as recorded.</summary>
    public string? RecordedTime { get; init; }
    public string Raw { get; init; } = "";
}

/// <summary>One command typed or run by a user (shell history, Run box, terminal buffers, event logs ...).</summary>
public sealed record CommandEntry
{
    /// <summary>Grouping for filters: PowerShell, CMD / Terminal, Run box, Explorer, Bash, Event log, Running.</summary>
    public required string Group { get; init; }
    /// <summary>Where exactly it came from (file, key, log).</summary>
    public required string Source { get; init; }
    public required string Command { get; init; }
    public string User { get; init; } = "";
    /// <summary>Exact time when the source records one; most histories only keep order.</summary>
    public DateTime? TimeUtc { get; init; }
    /// <summary>
    /// For an entry with no time: the latest it can have been typed, which is when its history file or registry key was last
    /// written. It says "not after", never "at".
    /// </summary>
    public DateTime? NotAfterUtc { get; init; }
    /// <summary>Position within its source, newest = highest, so order is kept when there is no time.</summary>
    public int Order { get; init; }
    public string Detail { get; init; } = "";
    /// <summary>Why the command is suspicious (anti-forensics), or null.</summary>
    public string? Suspicion { get; init; }
    /// <summary>
    /// Code PowerShell wrote for itself, not something a person typed or a script file held: the wrapper it generates
    /// for each built-in module of the "cmdletization" kind (scheduled tasks, network adapters, Defender settings) the
    /// first time a command of that module is used. Lists keep these out of the way; a rule that matches one still flags it.
    /// </summary>
    public bool Generated { get; init; }
}

public sealed record MachineInfo
{
    public string ComputerName { get; init; } = "";
    public string UserName { get; init; } = "";
    public string OsVersion { get; init; } = "";
    public DateTime BootTimeUtc { get; init; }
    public DateTime? OsInstallUtc { get; init; }
    /// <summary>When the user of the session the scan ran in signed in; null when Windows did not say.</summary>
    public DateTime? SignInUtc { get; init; }
    /// <summary>When the desktop shell (Explorer) started.</summary>
    public DateTime? ShellStartUtc { get; init; }
    /// <summary>When the game that was running at the scan started (the earliest, when several ran); null when none ran.</summary>
    public DateTime? GameStartUtc { get; init; }
    /// <summary>That game's program and process id, for the reader.</summary>
    public string GameProgram { get; init; } = "";
    /// <summary>Every game found: the ones running at the scan, and earlier starts Prefetch still records. Newest start first.</summary>
    public List<GameStart> Games { get; init; } = new();
    public string TimeZone { get; init; } = "";
    public bool IsElevated { get; init; }
    public string ToolVersion { get; init; } = "";
    /// <summary>
    /// SHA-256 of the program file that made this scan, lower case; empty for a developer build, whose code is not in that file,
    /// and for reports made before this was recorded. A report is a text file: this is what it says, not proof of what ran.
    /// </summary>
    public string ToolSha256 { get; init; } = "";
}

/// <summary>
/// One start of the game: a game running at the scan (it has a process id), or an earlier start that Prefetch still
/// records. The details are what the game was started with, so the reader can tell which game this is.
/// </summary>
public sealed record GameStart
{
    public required DateTime StartUtc { get; init; }
    /// <summary>The program's file name.</summary>
    public string Program { get; init; } = "";
    public string Path { get; init; } = "";
    /// <summary>The process id while it runs; null for an earlier start.</summary>
    public int? Pid { get; init; }
    /// <summary>The game folder, version and account it was started with (its --gameDir, --version and --username), when given.</summary>
    public string GameDir { get; init; } = "";
    public string Version { get; init; } = "";
    public string Account { get; init; } = "";
    /// <summary>What shows it is the game: "Running", or "Prefetch" for an earlier start.</summary>
    public string How { get; init; } = "";
    /// <summary>
    /// A Java program running at the scan that is not recognisably the game: it was not started with the game's arguments
    /// and the game's graphics library is not loaded. Listed so the reader can decide what it is; never taken for the
    /// game's start unless the reader picks it.
    /// </summary>
    public bool Unrecognised { get; init; }
    /// <summary>The file a Java program that is not recognisably the game was started to run (its -jar), when given.</summary>
    public string Runs { get; init; } = "";
}

public sealed class FileRecord
{
    public required string Path { get; set; }
    public required string Name { get; set; }
    public FileType Type { get; set; }
    /// <summary>One of Windows' own files: routine (see <see cref="Routine"/>) and in the Windows folder.</summary>
    public bool IsWindowsFile { get; set; }
    /// <summary>
    /// Why this file is kept out of the way by default, or null when it stays in view. Set only on what can be verified now
    /// (on disk, signature and its chain, built name) - never on a place or a name. See Analysis.RoutineFiles.
    /// </summary>
    public string? Routine { get; set; }
    [System.Text.Json.Serialization.JsonObjectCreationHandling(System.Text.Json.Serialization.JsonObjectCreationHandling.Populate)]
    public List<Evidence> Evidence { get; } = new();
    [System.Text.Json.Serialization.JsonObjectCreationHandling(System.Text.Json.Serialization.JsonObjectCreationHandling.Populate)]
    public List<Finding> Findings { get; } = new();

    /// <summary>Latest time the file was started or loaded.</summary>
    public DateTime? LastExecutionUtc { get; set; }
    /// <summary>Latest timestamp of any kind.</summary>
    public DateTime? LastActivityUtc { get; set; }
    public int? RunCount { get; set; }
    public bool WasExecutedDirectly { get; set; }
    public bool WasLoaded { get; set; }
    /// <summary>Where the file was downloaded from (its Zone.Identifier stream), when known.</summary>
    public string? DownloadedFrom { get; set; }
    /// <summary>A trace this screenshare suite left itself (verified by exact hash or Microsoft signature; see SelfTraces).</summary>
    public bool IsThisTool { get; set; }

    public FileStatus Status { get; set; } = FileStatus.Unknown;
    public string StatusDetail { get; set; } = "";
    public DateTime? DeletedUtc { get; set; }

    public long? Size { get; set; }
    public string? Sha256 { get; set; }
    public SignatureStatus Signature { get; set; } = SignatureStatus.NotChecked;
    public string? Signer { get; set; }
    /// <summary>Both NTFS timestamp sets (administrator scans only).</summary>
    public Parsers.NtfsTimes? Ntfs { get; set; }
    /// <summary>Version-resource fields built into the program: who it claims to be.</summary>
    public string? Company { get; set; }
    public string? OriginalName { get; set; }
    public string? Description { get; set; }

    public IReadOnlyCollection<EvidenceSource> Sources => Evidence.Select(e => e.Source).Distinct().OrderBy(s => s).ToArray();
    /// <summary>Strongest finding; Info (this program's own traces) does not make a file "flagged".</summary>
    public Severity? MaxSeverity => Findings.Where(f => f.Severity > Severity.Info).Select(f => (Severity?)f.Severity).Max();
}

/// <summary>
/// A folder Explorer recorded as opened (ShellBags) — kept even after the folder is deleted. Also archives browsed
/// like folders (a .zip / modpack) and folders inside them.
/// </summary>
public sealed record FolderVisit
{
    /// <summary>Full path; starts with "…\" when Explorer only kept the last part of it.</summary>
    public required string Path { get; init; }
    public required string User { get; init; }
    /// <summary>When it was opened, if it is the most recently opened folder inside its parent (only that one is dated).</summary>
    public DateTime? OpenedUtc { get; init; }
    /// <summary>When Explorer last updated its record of this folder: it, or a folder inside it, was being opened then.</summary>
    public DateTime? RecordUpdatedUtc { get; init; }
    /// <summary>The folder's own modified time when Explorer recorded it.</summary>
    public DateTime? FolderModifiedUtc { get; init; }
    /// <summary>"Folder", "Archive" (a .zip / modpack opened like a folder) or "Inside archive".</summary>
    public string What { get; init; } = "Folder";
    /// <summary>Whether it is still there; null when that cannot be checked (inside an archive, partial path, drive not present).</summary>
    public bool? Exists { get; init; }
    /// <summary>Where in the registry it was read.</summary>
    public string Source { get; init; } = "";

    public DateTime? LastActivityUtc => OpenedUtc > RecordUpdatedUtc || RecordUpdatedUtc == null ? OpenedUtc : RecordUpdatedUtc;
    public string State => Exists switch { true => "Exists", false => "Gone", null => "Unknown" };
}

public sealed class ScanResult
{
    public required MachineInfo Machine { get; init; }
    public required DateTime StartedUtc { get; init; }
    public required DateTime FinishedUtc { get; init; }
    public required List<FileRecord> Files { get; init; }
    public required List<Finding> Findings { get; init; }
    public required List<IntegrityCheck> Checks { get; init; }
    public required List<SourceStatus> Sources { get; init; }
    /// <summary>How long each step after the reading took (verifying, building, hashing). Empty in older reports.</summary>
    public List<SourceStatus> Phases { get; init; } = new();
    public required List<ClockChange> ClockChanges { get; init; }
    public required List<MemoryHit> MemoryHits { get; init; }
    public List<CommandEntry> Commands { get; init; } = new();
    /// <summary>Starts, stops, start-type changes and kills of evidence-recording services.</summary>
    public List<Bypass.ServiceEvent> ServiceEvents { get; init; } = new();
    /// <summary>Folders (and archives) opened in Explorer, from the ShellBags; most recent first.</summary>
    public List<FolderVisit> Folders { get; init; } = new();
    /// <summary>What Prefetch, BAM and Amcache hold, record by record. Empty in a report saved before these were kept.</summary>
    public List<SourceRecord> SourceRecords { get; init; } = new();
    /// <summary>What the person scanning left out (see <see cref="ScanCatalog"/>). An empty list there means "not looked at", never "nothing found".</summary>
    public List<string> NotScanned { get; init; } = new();
    /// <summary>True for a copy made with "Hide private details" (names masked, personal history removed).</summary>
    public bool PrivateDetailsHidden { get; init; }
    /// <summary>The time range chosen before the scan; only things from <see cref="SinceUtc"/> on are kept.</summary>
    public TimeWindow Window { get; init; } = TimeWindow.All;
    public DateTime? SinceUtc { get; init; }
    /// <summary>Every evidence item, newest first.</summary>
    public required List<Evidence> Timeline { get; init; }
}

public sealed class ScanOptions
{
    public bool ScanProcessMemory { get; set; } = true;
    public bool ReadUsnJournal { get; set; } = true;
    /// <summary>Names of the collectors and checks to leave out (see <see cref="ScanCatalog"/>).</summary>
    public HashSet<string> Skip { get; set; } = new();
    /// <summary>Walk the whole System event log to look for out-of-order timestamps (slower).</summary>
    public bool CheckEventLogOrdering { get; set; } = true;
    public bool InspectFiles { get; set; } = true;
    /// <summary>Also record USN changes to forensic artifact files (logs, shortcuts, histories). Used by the tampering checks.</summary>
    public bool IncludeArtifactFiles { get; set; }
    /// <summary>Tampering checks: read Minecraft and launcher logs for launch arguments (the slowest audit).</summary>
    public bool ReadGameLogs { get; set; } = true;
    /// <summary>How far apart two timestamps for the same event may be before they count as disagreeing.</summary>
    public TimeSpan Tolerance { get; set; } = TimeSpan.FromMinutes(2);
    public KeywordLists Keywords { get; set; } = KeywordLists.Default();
    /// <summary>Which period to show. Everything is still read and cross-checked; older items are dropped afterwards.</summary>
    public TimeWindow Window { get; set; } = TimeWindow.All;
    /// <summary>False keeps the full history in the result (Log Parser trims after its own audits).</summary>
    public bool TrimToWindow { get; set; } = true;
}

public sealed record ScanProgress(string Message, int Completed, int Total);

/// <summary>How far back a scan's results go.</summary>
public enum TimeWindow
{
    ThisBoot, Day, ThreeDays, Week, Month, All,
    /// <summary>Since the user signed in. One boot can span several sign-ins (Fast Startup keeps the boot across shutdowns).</summary>
    SignIn,
    /// <summary>Since the game that is running started.</summary>
    Game,
}

public static class TimeWindows
{
    /// <summary>Start of the window for a scan of this PC, or null for everything.</summary>
    public static DateTime? Since(TimeWindow w, DateTime nowUtc, MachineInfo machine) =>
        Since(w, nowUtc, machine.BootTimeUtc, machine.SignInUtc, machine.GameStartUtc);

    /// <summary>
    /// Start of the window, or null for everything. A period whose start is not known falls back to the next wider one
    /// (game, then sign-in, then boot): never to a narrower one, so nothing is cut that the period asked for.
    /// </summary>
    public static DateTime? Since(TimeWindow w, DateTime nowUtc, DateTime bootUtc, DateTime? signInUtc = null, DateTime? gameUtc = null) => w switch
    {
        TimeWindow.Game => gameUtc ?? signInUtc ?? bootUtc,
        TimeWindow.SignIn => signInUtc ?? bootUtc,
        TimeWindow.ThisBoot => bootUtc,
        TimeWindow.Day => nowUtc.AddDays(-1),
        TimeWindow.ThreeDays => nowUtc.AddDays(-3),
        TimeWindow.Week => nowUtc.AddDays(-7),
        TimeWindow.Month => nowUtc.AddDays(-30),
        _ => null,
    };

    /// <summary>The period that is really shown: one whose start is not known becomes the next wider one that is, so the name on screen is true.</summary>
    public static TimeWindow Effective(TimeWindow w, MachineInfo machine) => w switch
    {
        TimeWindow.Game when machine.GameStartUtc == null => Effective(TimeWindow.SignIn, machine),
        TimeWindow.SignIn when machine.SignInUtc == null => TimeWindow.ThisBoot,
        _ => w,
    };

    public static string Label(TimeWindow w) => w switch
    {
        TimeWindow.Game => "since the game started",
        TimeWindow.SignIn => "since sign-in",
        TimeWindow.ThisBoot => "since the last boot",
        TimeWindow.Day => "last 24 hours",
        TimeWindow.ThreeDays => "last 3 days",
        TimeWindow.Week => "last 7 days",
        TimeWindow.Month => "last 30 days",
        _ => "everything",
    };

    /// <summary>Command-line spelling: boot, 24h, 3d, 7d, 30d, all.</summary>
    public static TimeWindow? Parse(string s) => s.ToLowerInvariant() switch
    {
        "boot" => TimeWindow.ThisBoot, "24h" or "1d" => TimeWindow.Day, "3d" => TimeWindow.ThreeDays,
        "7d" or "1w" => TimeWindow.Week, "30d" => TimeWindow.Month, "all" => TimeWindow.All,
        "signin" => TimeWindow.SignIn, "game" => TimeWindow.Game, _ => null,
    };

    /// <summary>
    /// Undated findings describe the PC's state now (a service disabled, a log turned off) and always stay;
    /// dated ones stay when they fall in the window; ones about a file stay when that file is kept. An undated one that is
    /// known to be no later than a time before the window (a line of a history file last written before it) is outside it.
    /// </summary>
    public static bool Keep(Finding f, DateTime since, ISet<string>? keptFiles = null) =>
        f.TimeUtc is { } t ? t >= since
        : f.NotAfterUtc is { } latest && latest < since ? false
        : f.Path == null || keptFiles == null || keptFiles.Contains(f.Path);

    /// <summary>The same for a command: one with a time by that time, one without by the latest it can have been typed.</summary>
    public static bool Keep(CommandEntry c, DateTime since) =>
        c.TimeUtc is { } t ? t >= since : c.NotAfterUtc is not { } latest || latest >= since;
}
