using System.Text;

namespace HistoryParser.Core.Util;

public static class FileTime
{
    static readonly long Min = new DateTime(1990, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
    static readonly long Max = new DateTime(2200, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();

    /// <summary>FILETIME to UTC, or null for zero/garbage values.</summary>
    public static DateTime? ToUtc(long fileTime) =>
        fileTime < Min || fileTime > Max ? null : DateTime.FromFileTimeUtc(fileTime);
}

public static class Rot13
{
    public static string Decode(string s)
    {
        var chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c is >= 'a' and <= 'z') chars[i] = (char)('a' + (c - 'a' + 13) % 26);
            else if (c is >= 'A' and <= 'Z') chars[i] = (char)('A' + (c - 'A' + 13) % 26);
        }
        return new string(chars);
    }
}

public static class TextDecoding
{
    /// <summary>Decodes text that may be UTF-16LE (with or without BOM) or UTF-8.</summary>
    public static string Decode(byte[] bytes)
    {
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);

        // No BOM: UTF-16LE text of ASCII-range characters has a zero in nearly every odd byte.
        int sample = Math.Min(bytes.Length, 512) & ~1, oddZeros = 0;
        for (int i = 1; i < sample; i += 2) if (bytes[i] == 0) oddZeros++;
        return sample > 0 && oddZeros > sample / 4
            ? Encoding.Unicode.GetString(bytes)
            : Encoding.UTF8.GetString(bytes);
    }
}

internal static class SafeFile
{
    /// <summary>
    /// The latest a file's content can have been written. Its last-write time says so, but any program may set that
    /// to a date it likes; the file system then notes when the entry was last changed, and that time is not offered
    /// for setting along with the others. The later of the two: a history file whose date was set back still counts
    /// as written when that was done.
    /// </summary>
    public static DateTime NotWrittenAfterUtc(string path)
    {
        var written = File.GetLastWriteTimeUtc(path);
        return Native.WinApi.FileChangeTimeUtc(path) is { } changed && changed > written ? changed : written;
    }

    /// <summary>Reads a file without blocking the writer (Windows keeps some artifacts open).</summary>
    public static byte[] ReadAllBytesShared(string path, int maxBytes = 64 * 1024 * 1024)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (fs.Length > maxBytes) throw new InvalidDataException($"{path} is larger than {maxBytes} bytes.");
        var buffer = new byte[fs.Length];
        fs.ReadExactly(buffer);
        return buffer;
    }
}

public static class FileTypes
{
    public static Models.FileType FromPath(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".exe" or ".com" or ".scr" => Models.FileType.Exe,
        ".dll" or ".sys" => Models.FileType.Dll,
        ".jar" => Models.FileType.Jar,
        ".bat" or ".cmd" or ".ps1" or ".vbs" or ".js" or ".jse" or ".wsf" or ".hta" or ".ahk" or ".py" or ".pyw" => Models.FileType.Script,
        _ => Models.FileType.Other,
    };

    /// <summary>Names Java code legitimately travels under (old mods were .zip, LiteLoader mods .litemod).</summary>
    public static bool IsJavaContainerName(string path) =>
        Path.GetExtension(path).ToLowerInvariant() is ".jar" or ".zip" or ".litemod" or ".jmod" or ".war" or ".ear";

    /// <summary>
    /// True when the file holds compiled Java classes whatever its name says. Java finds a jar's contents from the end
    /// of the file, so a picture with a jar appended still runs; this reads it the same way.
    /// </summary>
    public static bool IsJavaArchive(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 22 || fs.Length > 512L * 1024 * 1024) return false;
            // The end record is in the last 64 KB + 22 bytes (its comment is at most 64 KB).
            int tailLength = (int)Math.Min(fs.Length, 65_557);
            var tail = new byte[tailLength];
            fs.Seek(-tailLength, SeekOrigin.End);
            fs.ReadExactly(tail);
            int end = -1;
            for (int i = tailLength - 22; i >= 0; i--)
                if (BitConverter.ToUInt32(tail, i) == 0x06054B50) { end = i; break; }
            if (end < 0) return false;
            uint directorySize = BitConverter.ToUInt32(tail, end + 12);
            // Like Java, place the central directory just before the end record, wherever the file says it starts:
            // anything put in front of the archive (a picture) shifts it, and that must not hide it.
            long endAt = fs.Length - tailLength + end, start = endAt - directorySize;
            if (directorySize == 0 || directorySize > 64L * 1024 * 1024 || start < 0) return false;
            var dir = new byte[directorySize];
            fs.Seek(start, SeekOrigin.Begin);
            fs.ReadExactly(dir);
            for (int p = 0, n = 0; p + 46 <= dir.Length && n < 50_000; n++)
            {
                if (BitConverter.ToUInt32(dir, p) != 0x02014B50) return false;
                int nameLength = BitConverter.ToUInt16(dir, p + 28), extra = BitConverter.ToUInt16(dir, p + 30), comment = BitConverter.ToUInt16(dir, p + 32);
                if (p + 46 + nameLength > dir.Length) return false;
                if (nameLength > 6 && IsCode(Encoding.UTF8.GetString(dir, p + 46, nameLength))) return true;
                p += 46 + nameLength + extra + comment;
            }
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or EndOfStreamException)
        {
            return false;
        }

        // Compiled classes, or jars nested the way Fabric (META-INF/jars) and Forge (META-INF/jarjar) bundle them.
        static bool IsCode(string name) =>
            name.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) &&
            (name.StartsWith("META-INF/jars/", StringComparison.OrdinalIgnoreCase) || name.StartsWith("META-INF/jarjar/", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Extensions that say "not code": a jar renamed to one of these is hiding.</summary>
    public static bool LooksHarmless(string path) =>
        Path.GetExtension(path).ToLowerInvariant() is ".png" or ".jpg" or ".jpeg" or ".gif" or ".bmp" or ".ico" or ".webp" or ".txt" or ".log"
            or ".ini" or ".cfg" or ".json" or ".xml" or ".pdf" or ".doc" or ".docx" or ".mp3" or ".mp4" or ".wav" or ".ogg" or ".exe" or ".dll";

    /// <summary>
    /// File names the change journal is read for: programs, libraries, drivers, jars, Prefetch files, and the scripts an
    /// interpreter runs. Not .js: web projects and app updates create those by the thousand, and one that was run through
    /// Windows Script Host is still recorded by Prefetch.
    /// </summary>
    public static bool IsInteresting(ReadOnlySpan<char> name) =>
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".pf", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".vbs", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".py", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".pyw", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".hta", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".wsf", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".scr", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".com", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".ahk", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Files Windows uses as evidence of activity: event logs, Amcache/registry hives, recent-item
    /// shortcuts and jump lists, shell history, PCA logs, SRUM, and the files Java creates when a tool
    /// attaches to a running JVM. Deleting or rewriting them is a classic bypass.
    /// </summary>
    public static bool IsArtifact(ReadOnlySpan<char> name) =>
        name.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".hve", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".automaticDestinations-ms", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith(".customDestinations-ms", StringComparison.OrdinalIgnoreCase) ||
        name.EndsWith("_history.txt", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("PcaAppLaunchDic", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("PcaGeneralDb", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("SRUDB.dat", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith(".attach_pid", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// One of Windows' own files: in the Windows folder, on disk now, and verified by its signature (see
    /// <see cref="Analysis.RoutineFiles"/>). Being in the Windows folder is not enough - anything can be copied there, parts of
    /// it are writable without administrator rights, and a file that is gone cannot be verified at all. Reads the file the first
    /// time it is asked about.
    /// </summary>
    public static bool IsWindowsFile(string path) =>
        Analysis.RoutineFiles.InWindowsFolder(path) && Analysis.RoutineFiles.Reason(path) != null;

    // Inno Setup (is-XXXX.tmp), NSIS (nsXXXX.tmp), 7-Zip SFX (7zSXXXX) and WiX Burn ({GUID}\.be / .cr) unpack folders.
    static readonly System.Text.RegularExpressions.Regex InstallerFolder = new(
        @"\\Temp\\(is-[^\\]+\.tmp|ns[a-z][^\\]*\.tmp|7z[SO][^\\]+|\{[0-9A-F-]{36}\}\\\.(be|cr))\\",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);
    static readonly System.Text.RegularExpressions.Regex InstallerName = new(
        @"(^|[-_. ])(setup|install|installer|uninstall|unins\d*|update|updater|vc_?redist|redist)([-_. ]|\.exe$)|^dotnet-.*\.exe$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// An installer's or updater's own helper in Temp. Being in Temp alone proves nothing — cheats run from there
    /// too — so only files that look like installer parts get the "installers do this all the time" allowance.
    /// </summary>
    public static bool IsInstallerTemp(string path) =>
        path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) &&
        (InstallerFolder.IsMatch(path) || InstallerName.IsMatch(Path.GetFileName(path)));

    // The exact names Windows gives the temporary copy while it saves a file: ReplaceFile's "<name>~RF<hex>.TMP", and
    // the 20-character uppercase ".temp" name Explorer writes before swapping a jump list into CustomDestinations.
    static readonly System.Text.RegularExpressions.Regex ReplaceFileCopy = new(@"~RF[0-9a-f]+\.TMP$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.Compiled);
    static readonly System.Text.RegularExpressions.Regex JumpListCopy = new(@"^[A-Z0-9]{20}\.temp$",
        System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// Whether <paramref name="copy"/> is the temporary copy Windows uses while saving <paramref name="target"/>:
    /// one of Windows' exact naming patterns, in the same folder as the file being saved. A name like "loader.tmp", or a
    /// .tmp somewhere else, does not qualify.
    /// </summary>
    public static bool IsWindowsSaveCopy(string copy, string target)
    {
        if (!string.Equals(Path.GetDirectoryName(copy), Path.GetDirectoryName(target), StringComparison.OrdinalIgnoreCase)) return false;
        string name = Path.GetFileName(copy);
        return ReplaceFileCopy.IsMatch(name) && name.StartsWith(Path.GetFileName(target), StringComparison.OrdinalIgnoreCase) ||
               JumpListCopy.IsMatch(name) && target.Contains(@"\CustomDestinations\", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// How times are written inside findings and checks: the scanned PC's local time, the same clock the tables
/// show, so a finding never shows two different times for one event.
/// </summary>
/// <summary>
/// How every time in the program is written: day, month name, time ("26 Dec 00:35:03"), in the scanned PC's own time.
/// A list leaves the year out when the time is within the 300 days before the scan, so the part that differs from row
/// to row is what is read; a sentence, and anything that is kept or copied out, always carries the year. Files meant
/// for other programs (CSV) keep the sortable yyyy-MM-dd form.
/// </summary>
public static class When
{
    static readonly System.Globalization.CultureInfo Inv = System.Globalization.CultureInfo.InvariantCulture;

    /// <summary>For a sentence, a detail field or a copied line: "26 Dec 2026 00:35:03".</summary>
    public static string L(DateTime? utc) => utc is { } t ? t.ToLocalTime().ToString("dd MMM yyyy HH:mm:ss", Inv) : "unknown time";

    /// <summary>To the minute, with the year: "26 Dec 2026 00:35".</summary>
    public static string LMinute(DateTime utc) => utc.ToLocalTime().ToString("dd MMM yyyy HH:mm", Inv);

    /// <summary>True when the year can be left out: from 300 days before the scan to a day after it. A time further in
    /// the future than that is worth its year - a clock that was set forward leaves those.</summary>
    public static bool Near(DateTime utc, DateTime? scanUtc) => scanUtc is { } scan && (scan - utc).TotalDays is < 300 and > -1;

    public static bool ScanDay(DateTime utc, DateTime? scanUtc) => scanUtc is { } scan && utc.ToLocalTime().Date == scan.ToLocalTime().Date;

    public static string Date(DateTime utc, DateTime? scanUtc) => utc.ToLocalTime().ToString(Near(utc, scanUtc) ? "dd MMM" : "dd MMM yyyy", Inv);

    public static string Clock(DateTime utc) => utc.ToLocalTime().ToString("HH:mm:ss", Inv);

    /// <summary>For a list: "26 Dec 00:35:03", or with the year when it is not near the scan.</summary>
    public static string Row(DateTime utc, DateTime? scanUtc) => Date(utc, scanUtc) + " " + Clock(utc);

    /// <summary>For a label: "26 Dec 00:35".</summary>
    public static string Minute(DateTime utc, DateTime? scanUtc) => Date(utc, scanUtc) + " " + utc.ToLocalTime().ToString("HH:mm", Inv);

    /// <summary>"12 min before the scan": how far a time is from the moment the scan began.</summary>
    public static string FromScan(DateTime utc, DateTime scanUtc)
    {
        var gap = scanUtc - utc;
        if (gap.Duration() < TimeSpan.FromSeconds(1)) return "when the scan began";
        return Span(gap.Duration()) + (gap > TimeSpan.Zero ? " before the scan" : " after the scan began");
    }

    /// <summary>"12 min ago", counted from now.</summary>
    public static string Ago(DateTime utc, DateTime nowUtc)
    {
        var gap = nowUtc - utc;
        return gap.Duration() < TimeSpan.FromSeconds(1) ? "now" : gap > TimeSpan.Zero ? Span(gap) + " ago" : "in " + Span(gap.Duration()) + " (later than this PC's clock)";
    }

    static string Span(TimeSpan t) =>
        t.TotalSeconds < 60 ? $"{(int)t.TotalSeconds} s"
        : t.TotalMinutes < 60 ? $"{(int)t.TotalMinutes} min {t.Seconds} s"
        : t.TotalHours < 48 ? $"{(int)t.TotalHours} h {t.Minutes} min"
        : t.TotalDays < 60 ? $"{(int)t.TotalDays} days {t.Hours} h"
        : $"{(int)t.TotalDays} days";

    /// <summary>What hovering a time shows: how long ago, how long before the scan, and both clocks in full.</summary>
    public static string Full(DateTime utc, DateTime? scanUtc, DateTime? nowUtc = null) =>
        (nowUtc is { } now ? Ago(utc, now) + "\n" : "") + (scanUtc is { } scan ? FromScan(utc, scan) + "\n" : "") +
        $"{L(utc)}  this PC's time\n{utc.ToUniversalTime().ToString("dd MMM yyyy HH:mm:ss", Inv)}  UTC";
}
