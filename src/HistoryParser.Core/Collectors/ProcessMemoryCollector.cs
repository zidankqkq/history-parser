using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using HistoryParser.Core.Models;
using HistoryParser.Core.Native;
using HistoryParser.Core.Parsers;
using static HistoryParser.Core.Native.NativeMethods;

namespace HistoryParser.Core.Collectors;

/// <summary>
/// Reads (never writes) the private memory of a few Windows processes that keep paths of recently
/// run programs: Explorer, the Diagnostic Policy Service (DPS), the Program Compatibility Assistant
/// (PcaSvc), Connected User Experiences (DiagTrack), Application Information (Appinfo, which starts elevated
/// programs) and the DCOM launcher (DcomLaunch), plus any running Java process (whose
/// command line also lists the jars on its classpath).
/// CSRSS is a protected process and cannot be read from user mode; that is reported, not bypassed.
/// </summary>
public sealed class ProcessMemoryCollector : ICollector
{
    public string Name => "Process memory strings";

    const long MaxBytesPerProcess = 1L << 30;
    /// <summary>The Java heap is one huge region of game objects; paths live in the smaller native heaps.</summary>
    const long MaxJavaRegion = 256L << 20;
    const int MinStringLength = 8;
    /// <summary>Paths with characters outside ASCII whose file and folder are both gone, by how often each was met (see <see cref="Keep"/>).</summary>
    readonly Dictionary<string, (int Times, string Label, int Pid, string Raw)> _unusual = new(StringComparer.OrdinalIgnoreCase);

    static readonly Regex PathPattern = new(
        @"(?:[a-zA-Z]:\\|\\Device\\HarddiskVolume\d+\\)[^<>:""|?*\r\n\t\0]{1,260}?\.(?:exe|dll|jar)(?![a-zA-Z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        if (!ctx.Options.ScanProcessMemory) return 0;
        bool debug = WinApi.TryEnableDebugPrivilege();

        var targets = new List<(string Label, int Pid, bool Java)>();
        // Appinfo starts every "Run as administrator" program; DcomLaunch starts COM servers and brokered apps.
        foreach (var svc in new[] { "DPS", "PcaSvc", "DiagTrack", "Appinfo", "DcomLaunch" })
        {
            var s = WinApi.QueryService(svc);
            if (s.Pid > 0 && targets.All(t => t.Pid != s.Pid)) targets.Add(($"{svc} (svchost)", s.Pid, false));
        }
        foreach (var name in new[] { "explorer", "javaw", "java" })
            foreach (var p in Process.GetProcessesByName(name))
                using (p) targets.Add(($"{name}.exe", p.Id, name != "explorer"));

        int items = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failures = new List<string>();
        foreach (var (label, pid, java) in targets)
        {
            ct.ThrowIfCancellationRequested();
            if (java && WinApi.GetCommandLine(pid) is { } cmd)
                items += OnString(ctx, $"{label} command line", pid, cmd, seen);
            try
            {
                var sw = Stopwatch.StartNew();
                long scanned = ScanProcess(pid, java ? MaxJavaRegion : long.MaxValue, ct,
                    s => items += OnString(ctx, label, pid, s, seen));
                ctx.Check("Memory", $"{label} pid {pid}", CheckState.Ok,
                    $"Scanned {scanned / (1024 * 1024):N0} MB of private memory in {sw.Elapsed.TotalSeconds:0.0}s.");
            }
            catch (UnauthorizedAccessException e)
            {
                failures.Add($"{label}: {e.Message}");
            }
        }

        ctx.Check("Memory", "csrss.exe", CheckState.Unknown,
            "Protected process (PPL): its memory cannot be read without a kernel driver. Not scanned by design.");
        if (!debug)
            failures.Add("SeDebugPrivilege could not be enabled (not running as administrator?)");
        if (failures.Count > 0)
            ctx.Check("Memory", "Process access", CheckState.Warning, string.Join("; ", failures));

        int kept = 0;
        foreach (var (path, met) in _unusual.Where(u => Keep(false, false, u.Value.Times)))
        {
            Hit(ctx, met.Label, met.Pid, path, met.Raw, Unusual(path, $"the same text was met {met.Times} times in memory"));
            kept++;
        }
        items += kept;
        if (_unusual.Count > 0)
            ctx.Check("Memory", "Paths with unusual characters", CheckState.Ok,
                $"{_unusual.Count} paths with characters outside ASCII point at nothing on this PC. " +
                (kept > 0 ? $"{kept} met more than once are listed. " : "") +
                (_unusual.Count > kept ? $"{_unusual.Count - kept} met only once are left out as damaged text." : ""));
        return items;
    }

    /// <summary>
    /// Whether a path with characters outside ASCII is listed. Memory that was partly written over gives text with stray
    /// characters in it, which is not a path anything ran from; a path that really has such a character (a letter of
    /// another alphabet that looks like a Latin one, a space that cannot be seen) is one way to keep a program out of
    /// lists that expect plain letters. So it is listed when something stands for it: the file is there, its folder is
    /// there (the usual case: the program was deleted, the folder was not), or the same text was met more than once.
    /// </summary>
    internal static bool Keep(bool fileExists, bool folderExists, int timesMet) => fileExists || folderExists || timesMet >= 2;

    /// <summary>What the row says about such a path: which characters, and why it is listed although no file is there.</summary>
    internal static string Unusual(string path, string because)
    {
        var odd = path.Where(c => c > 0x7F).Distinct().Take(6).Select(c => $"U+{(int)c:X4}");
        return $"The path has characters outside ASCII ({string.Join(", ", odd)}) and its file is not there now; listed because {because}";
    }

    static bool FolderExists(string path)
    {
        try { return Path.GetDirectoryName(path) is { Length: > 3 } folder && Directory.Exists(folder); }
        catch (Exception e) when (e is ArgumentException or PathTooLongException) { return false; }
    }

    static void Hit(ScanContext ctx, string label, int pid, string path, string raw, string note = "")
    {
        ctx.MemoryHits.Add(new MemoryHit { Process = label, Pid = pid, Path = path, Raw = Clip(Util.Secrets.Mask(raw)) });
        ctx.Add(new Evidence
        {
            Source = EvidenceSource.ProcessMemory, Kind = EvidenceKind.Presence, Path = path, Origin = label,
            Detail = note.Length > 0 ? $"Found in {label}. {note}" : $"Found in {label}",
        });
    }

    int OnString(ScanContext ctx, string label, int pid, string s, HashSet<string> seen)
    {
        int added = 0;
        if (DpsStringParser.Match(s) is { } dps)
        {
            if (seen.Add($"{pid}|dps|{dps.Name}|{dps.Time}"))
            {
                ctx.MemoryHits.Add(new MemoryHit { Process = label, Pid = pid, Path = dps.Name, RecordedTime = dps.Time, Raw = Clip(Util.Secrets.Mask(s)) });
                ctx.Add(new Evidence
                {
                    Source = EvidenceSource.ProcessMemory, Kind = EvidenceKind.Presence, Path = "?\\" + dps.Name,
                    Origin = label, Detail = $"DPS string, recorded time {dps.Time} (timezone not verified — shown as written)",
                });
                added++;
            }
        }

        foreach (Match m in PathPattern.Matches(s))
        {
            var path = ctx.Paths.Normalize(CleanPath(m.Value));
            string note = "";
            if (path.Any(c => c > 0x7F) && !File.Exists(path))
            {
                if (!FolderExists(path))
                {
                    // Neither is there: counted, and listed once every process was read if it was met again (see Keep).
                    _unusual[path] = _unusual.TryGetValue(path, out var met) ? met with { Times = met.Times + 1 } : (1, label, pid, s);
                    continue;
                }
                note = Unusual(path, "its folder is there");
            }
            if (!seen.Add($"{pid}|{path}")) continue;
            Hit(ctx, label, pid, path, s, note);
            added++;
        }
        return added;
    }

    /// <summary>Paths inside JSON blobs are escaped ("C:\\Program Files\\x.exe").</summary>
    internal static string CleanPath(string p)
    {
        while (p.Contains(@"\\", StringComparison.Ordinal)) p = p.Replace(@"\\", @"\");
        return p;
    }

    static string Clip(string s) => s.Length > 300 ? s[..300] + "…" : s;

    /// <summary>Reads committed private regions and hands every candidate string to <paramref name="onString"/>.</summary>
    public static long ScanProcess(int pid, long maxRegion, CancellationToken ct, Action<string> onString,
        byte[][]? asciiNeedles = null, byte[][]? wideNeedles = null, bool multiLine = false)
    {
        using var h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h.IsInvalid) throw new UnauthorizedAccessException($"OpenProcess failed (error {Marshal.GetLastWin32Error()})");

        long scanned = 0;
        IntPtr address = IntPtr.Zero;
        var buffer = new byte[4 << 20];
        var mbiSize = (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        while (scanned < MaxBytesPerProcess && VirtualQueryEx(h, address, out var mbi, mbiSize) != UIntPtr.Zero)
        {
            ct.ThrowIfCancellationRequested();
            long regionSize = (long)(ulong)mbi.RegionSize;
            bool readable = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 && mbi.Protect != 0 &&
                            regionSize <= maxRegion;
            if (readable)
            {
                for (long offset = 0; offset < regionSize && scanned < MaxBytesPerProcess; offset += buffer.Length)
                {
                    int chunk = (int)Math.Min(buffer.Length, regionSize - offset);
                    if (!ReadProcessMemory(h, mbi.BaseAddress + (nint)offset, buffer, (UIntPtr)chunk, out var read)) break;
                    int n = (int)(ulong)read;
                    scanned += n;
                    StringExtractor.Extract(buffer.AsSpan(0, n), MinStringLength, onString,
                        asciiNeedles ?? StringExtractor.FileNeedlesAscii, wideNeedles ?? StringExtractor.FileNeedlesWide, multiLine);
                }
            }
            long next = (long)mbi.BaseAddress + regionSize;
            if (next <= (long)address) break;
            address = (IntPtr)next;
        }
        return scanned;
    }
}

public static class StringExtractor
{
    public static readonly byte[][] FileNeedlesAscii = Needles(Encoding.ASCII);
    public static readonly byte[][] FileNeedlesWide = Needles(Encoding.Unicode);
    /// <summary>Console prompts: every prompt contains a drive path ("C:\").</summary>
    public static readonly byte[][] PromptNeedlesAscii = [Encoding.ASCII.GetBytes(":\\")];
    public static readonly byte[][] PromptNeedlesWide = [Encoding.Unicode.GetBytes(":\\")];

    static byte[][] Needles(Encoding e) =>
        new[] { ".exe", ".EXE", ".dll", ".DLL", ".jar", ".JAR", ".Exe", ".Dll", ".Jar", "!!" }.Select(e.GetBytes).ToArray();

    /// <summary>Windows input calls a script needs to fake clicks or key presses (for reading whole scripts out of PowerShell).</summary>
    public static readonly byte[][] InputNeedlesAscii = InputNeedles(Encoding.ASCII);
    public static readonly byte[][] InputNeedlesWide = InputNeedles(Encoding.Unicode);

    static byte[][] InputNeedles(Encoding e) =>
        new[] { "mouse_event", "SendInput", "keybd_event", "MOUSEEVENTF_", "SendKeys", "PostMessage", "SendMessage" }.Select(e.GetBytes).ToArray();

    /// <summary>The longest run grown around one hit: scripts are long, but a run has to end somewhere.</summary>
    const int MaxRun = 256 * 1024;

    static bool AsciiPrintable(byte b) => b is >= 0x20 and < 0x7F;
    static bool AsciiText(byte b) => AsciiPrintable(b) || b is (byte)'\r' or (byte)'\n' or (byte)'\t';

    static bool WidePrintable(ReadOnlySpan<byte> d, int i)
    {
        if (i < 0 || i + 1 >= d.Length) return false;
        char c = (char)(d[i] | (d[i + 1] << 8));
        return c is >= ' ' and < (char)0x7F || (c >= 0xA0 && c < 0xD800 && InFileNames(c));
    }

    /// <summary>
    /// A character a file name can hold and a person can put there: letters and digits of any alphabet, and also marks,
    /// punctuation, symbols, the spaces that are not the ordinary one and the characters that take no room at all. The
    /// last kinds matter most: a name with a space that cannot be seen in it used to end the text right there, and the
    /// path with it. Characters no alphabet has (unassigned, private use) and line breaks still end it.
    /// </summary>
    static bool InFileNames(char c) => char.GetUnicodeCategory(c) is not
        (System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.OtherNotAssigned or
         System.Globalization.UnicodeCategory.PrivateUse or System.Globalization.UnicodeCategory.Surrogate or
         System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator);

    static bool WideText(ReadOnlySpan<byte> d, int i) =>
        WidePrintable(d, i) || (i >= 0 && i + 1 < d.Length && d[i + 1] == 0 && d[i] is (byte)'\r' or (byte)'\n' or (byte)'\t');

    /// <summary>
    /// Finds every occurrence of a file extension ('.exe' / '.dll' / '.jar') or DPS '!!' marker in
    /// ASCII or UTF-16LE, grows it to the surrounding run of printable characters, and emits that
    /// run once. Searching for the needles first (vectorized) is far faster than walking every byte.
    /// </summary>
    public static void Extract(ReadOnlySpan<byte> data, int minLength, Action<string> onString) =>
        Extract(data, minLength, onString, FileNeedlesAscii, FileNeedlesWide);

    /// <param name="multiLine">Keep line breaks and tabs inside a run, so a whole script comes out as one string.</param>
    public static void Extract(ReadOnlySpan<byte> data, int minLength, Action<string> onString,
        byte[][] asciiNeedles, byte[][] wideNeedles, bool multiLine = false)
    {
        var hits = new List<int>();
        var wideHits = new List<int>();
        int max = multiLine ? MaxRun : int.MaxValue / 4;

        // File names are found in one pass over the data, in any mix of capitals; other needles one search each.
        if (ReferenceEquals(asciiNeedles, FileNeedlesAscii) && ReferenceEquals(wideNeedles, FileNeedlesWide)) FileHits(data, hits, wideHits);
        else
        {
            Collect(data, asciiNeedles, hits);
            Collect(data, wideNeedles, wideHits);
        }
        int lastEnd = -1;
        foreach (var pos in hits)
        {
            if (pos < lastEnd) continue;
            int s = pos, e = pos;
            while (s > 0 && pos - s < max && (multiLine ? AsciiText(data[s - 1]) : AsciiPrintable(data[s - 1]))) s--;
            while (e < data.Length && e - pos < max && (multiLine ? AsciiText(data[e]) : AsciiPrintable(data[e]))) e++;
            if (e - s >= minLength) onString(Encoding.ASCII.GetString(data[s..e]));
            lastEnd = e;
        }

        lastEnd = -1;
        foreach (var pos in wideHits)
        {
            if (pos < lastEnd) continue;
            int s = pos, e = pos;
            while (pos - s < max * 2 && (multiLine ? WideText(data, s - 2) : WidePrintable(data, s - 2))) s -= 2;
            while (e - pos < max * 2 && (multiLine ? WideText(data, e) : WidePrintable(data, e))) e += 2;
            if ((e - s) / 2 >= minLength) onString(Encoding.Unicode.GetString(data[s..e]));
            lastEnd = e;
        }
    }

    /// <summary>
    /// Where ".exe", ".dll", ".jar" (in any capitals: Windows keeps the spelling a file was given, so ".eXe" is as much a
    /// program as ".exe") and the DPS marker "!!" stand, as plain bytes and as two-byte characters. One pass: every dot
    /// and exclamation mark is found with a vector search and the few bytes after it are looked at.
    /// </summary>
    static void FileHits(ReadOnlySpan<byte> d, List<int> ascii, List<int> wide)
    {
        int i = 0;
        while (i < d.Length)
        {
            int at = d[i..].IndexOfAny((byte)'.', (byte)'!');
            if (at < 0) break;
            i += at;
            if (d[i] == (byte)'!')
            {
                if (i + 1 < d.Length && d[i + 1] == (byte)'!') ascii.Add(i);
                else if (i + 3 < d.Length && d[i + 1] == 0 && d[i + 2] == (byte)'!' && d[i + 3] == 0) wide.Add(i);
            }
            else if (i + 3 < d.Length && IsProgramExtension(d[i + 1], d[i + 2], d[i + 3])) ascii.Add(i);
            else if (i + 7 < d.Length && d[i + 1] == 0 && d[i + 3] == 0 && d[i + 5] == 0 && d[i + 7] == 0 &&
                     IsProgramExtension(d[i + 2], d[i + 4], d[i + 6])) wide.Add(i);
            i++;
        }
    }

    static bool IsProgramExtension(byte a, byte b, byte c)
    {
        int x = a | 0x20, y = b | 0x20, z = c | 0x20; // a letter in lower case; anything else stays something else
        return (x == 'e' && y == 'x' && z == 'e') || (x == 'd' && y == 'l' && z == 'l') || (x == 'j' && y == 'a' && z == 'r');
    }

    static void Collect(ReadOnlySpan<byte> data, byte[][] needles, List<int> hits)
    {
        foreach (var needle in needles)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int i = data[offset..].IndexOf(needle);
                if (i < 0) break;
                hits.Add(offset + i);
                offset += i + needle.Length;
            }
        }
        hits.Sort();
    }
}
