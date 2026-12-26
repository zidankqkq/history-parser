using HistoryParser.Core.Models;
using HistoryParser.Core.Native;
using HistoryParser.Core.Parsers;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Collectors;

/// <summary>Windows 11 22H2+ Program Compatibility Assistant launch records (UTC).</summary>
public sealed class PcaCollector : ICollector
{
    public string Name => "PCA (Windows 11)";

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\pca");
        if (!Directory.Exists(dir)) return 0;
        int items = 0;

        string launch = Path.Combine(dir, "PcaAppLaunchDic.txt");
        if (File.Exists(launch))
        {
            foreach (var e in PcaParser.ParseLaunchDic(TextDecoding.Decode(SafeFile.ReadAllBytesShared(launch))))
            {
                ctx.Add(new Evidence
                {
                    Source = EvidenceSource.Pca, Kind = EvidenceKind.Execution, Path = ctx.Paths.Normalize(e.Path),
                    TimeUtc = e.TimeUtc, Origin = "PcaAppLaunchDic.txt", Detail = "Last launch (PcaAppLaunchDic)",
                });
                items++;
            }
            ctx.Check("PCA", "PCA launch log", CheckState.Ok,
                $"PcaAppLaunchDic.txt last written {Util.When.L(File.GetLastWriteTimeUtc(launch))}.");
        }

        foreach (var name in new[] { "PcaGeneralDb0.txt", "PcaGeneralDb1.txt" })
        {
            ct.ThrowIfCancellationRequested();
            string file = Path.Combine(dir, name);
            if (!File.Exists(file)) continue;
            foreach (var e in PcaParser.ParseGeneralDb(TextDecoding.Decode(SafeFile.ReadAllBytesShared(file))))
            {
                // GeneralDb rows are compatibility events (crashes, installer detection ...) logged
                // while the program ran — proof it ran, but not a launch time to compare with Prefetch.
                ctx.Add(new Evidence
                {
                    Source = EvidenceSource.Pca, Kind = EvidenceKind.Presence, Path = ctx.Paths.Normalize(e.Path),
                    TimeUtc = e.TimeUtc, Origin = name, Detail = $"PCA compatibility event ({name}): {e.Extra}",
                });
                items++;
            }
        }
        return items;
    }
}

/// <summary>
/// Oracle Java 8's usage stamps: one <c>&lt;hash&gt;.timestamp</c> file per Java runtime, holding the runtime's folder
/// and the Unix time in milliseconds of its last start. Machine-wide in
/// <c>%ProgramData%\Oracle\Java\.oracle_jre_usage</c> (where they were on the dev PC, 2026-12-17) and per user in
/// <c>%USERPROFILE%\.oracle_jre_usage</c>. A stamp names no jar or program, and each start overwrites the time.
/// </summary>
public sealed class JavaUsageCollector : ICollector
{
    public string Name => "Java usage (.oracle_jre_usage)";

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        var folders = new List<(string Dir, string Origin)>();
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (programData.Length > 0)
            folders.Add((Path.Combine(programData, @"Oracle\Java\.oracle_jre_usage"), "All users"));
        foreach (var profile in UserProfiles())
            folders.Add((Path.Combine(profile, ".oracle_jre_usage"), Path.GetFileName(profile)));

        int items = 0;
        foreach (var (dir, origin) in folders)
        {
            if (!Directory.Exists(dir)) continue;
            string[] files;
            try { files = Directory.GetFiles(dir, "*.timestamp"); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();
                string text;
                DateTime written;
                try
                {
                    text = TextDecoding.Decode(SafeFile.ReadAllBytesShared(file, 1 << 16));
                    written = File.GetLastWriteTimeUtc(file);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
                var stamp = ParseStamp(text);
                if (stamp is null) continue;
                var (javaHome, lastUsedUtc, rest) = stamp.Value;
                ctx.Add(new Evidence
                {
                    Source = EvidenceSource.JavaUsage, Kind = EvidenceKind.Execution,
                    Path = ctx.Paths.Normalize(Path.Combine(javaHome, "bin", "javaw.exe")),
                    TimeUtc = lastUsedUtc ?? written, Origin = origin,
                    Detail = $"Last start of the Java runtime {javaHome}" +
                             (lastUsedUtc is null ? " (time from the stamp file's date; its value did not read as a time)" : "") +
                             $". One time per runtime, overwritten at each start; names no jar. Stamp: {file}" +
                             (rest.Length > 0 ? $"; recorded value: {rest}" : ""),
                });
                items++;
            }
        }
        return items;
    }

    /// <summary>
    /// Reads a stamp's text: line 1 the runtime folder, line 2 Unix milliseconds. The time is null when line 2 is not a
    /// plausible time (before 2000 or more than a day ahead of now); <c>Remainder</c> then keeps what was there.
    /// </summary>
    public static (string JavaHome, DateTime? LastUsedUtc, string Remainder)? ParseStamp(string text)
    {
        var lines = text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToArray();
        if (lines.Length == 0) return null;
        DateTime? time = null;
        var rest = lines.Skip(1).ToList();
        if (rest.Count > 0 && long.TryParse(rest[0], out long ms) && ms >= 946_684_800_000L &&
            ms <= DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeMilliseconds())
        {
            time = DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime;
            rest.RemoveAt(0);
        }
        return (lines[0], time, string.Join(" ", rest));
    }

    internal static IEnumerable<string> UserProfiles()
    {
        string root = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";
        try { return Directory.GetDirectories(root); }
        catch (UnauthorizedAccessException) { return [Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)]; }
    }
}

/// <summary>$Recycle.Bin on every fixed drive: original path and deletion time of recycled files.</summary>
public sealed class RecycleBinCollector : ICollector
{
    public string Name => "Recycle Bin";

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        int items = 0;
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
        {
            string bin = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin");
            if (!Directory.Exists(bin)) continue;
            foreach (var sidDir in Directory.GetDirectories(bin))
            {
                string[] infoFiles;
                try { infoFiles = Directory.GetFiles(sidDir, "$I*"); }
                catch (UnauthorizedAccessException) { continue; }

                var dirInfo = new DirectoryInfo(sidDir);
                string user = WinApi.SidToName(dirInfo.Name);
                if (infoFiles.Length == 0 && ctx.NowUtc - dirInfo.LastWriteTimeUtc < TimeSpan.FromHours(2))
                {
                    ctx.Check("Recycle Bin", $"Recycle Bin ({drive.Name}, {user})", CheckState.Warning,
                        $"Empty, last changed {Util.When.L(dirInfo.LastWriteTimeUtc)} — it was emptied recently.");
                }

                foreach (var info in infoFiles)
                {
                    ct.ThrowIfCancellationRequested();
                    RecycleBinEntry entry;
                    try { entry = RecycleBinParser.Parse(SafeFile.ReadAllBytesShared(info, 1 << 16)); }
                    catch (Exception e) when (e is FormatException or IOException or OverflowException) { continue; }
                    string rName = "$R" + Path.GetFileName(info)[2..];
                    bool contentPresent = File.Exists(Path.Combine(sidDir, rName)) || Directory.Exists(Path.Combine(sidDir, rName));
                    ctx.Add(new Evidence
                    {
                        Source = EvidenceSource.RecycleBin, Kind = EvidenceKind.Recycled,
                        Path = ctx.Paths.Normalize(entry.OriginalPath), TimeUtc = entry.DeletedUtc, Origin = user,
                        Detail = $"Moved to Recycle Bin by {user}; {entry.Size:N0} bytes; stored as {rName}" +
                                 (contentPresent ? "" : " (content already removed)"),
                    });
                    items++;
                }
            }
        }
        return items;
    }
}
