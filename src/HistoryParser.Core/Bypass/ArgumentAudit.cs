using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using HistoryParser.Core.Collectors;
using HistoryParser.Core.Models;
using HistoryParser.Core.Native;
using static HistoryParser.Core.Native.NativeMethods;

namespace HistoryParser.Core.Bypass;

/// <summary>
/// Program arguments, live and historical, checked against the editable argument rules:
/// running processes, process-creation events (Security 4688 / Sysmon 1, when enabled), PowerShell
/// launches, and Minecraft / launcher log files (which often print the full JVM command line).
/// Also inspects running Java processes for an active Java agent and for code loaded from files
/// that were deleted afterwards.
/// </summary>
public static class ArgumentAudit
{
    public static int Run(BypassContext ctx, CancellationToken ct)
    {
        int items = 0;
        using (ctx.Step("Program arguments: running programs")) items += Running(ctx, ct);
        using (ctx.Step("Program arguments: process-creation events")) items += ProcessEvents(ctx);
        if (ctx.ReadGameLogs)
            using (ctx.Step("Program arguments: game and launcher logs")) items += LauncherLogs(ctx, ct);
        return items;
    }

    /// <summary>
    /// File names of Java agents that launchers ship. Used to say so in the reason and for nothing else: a name is all
    /// that is matched, and anything can carry it, so an agent under one of these names is listed like any other.
    /// </summary>
    internal static readonly Dictionary<string, string> KnownLauncherAgents = new(StringComparer.OrdinalIgnoreCase)
    {
        ["theseus.jar"] = "Modrinth App",
    };

    static readonly System.Text.RegularExpressions.Regex AgentArg = new(@"-javaagent:(""[^""]+""|[^\s,]+)",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    public static List<string> AgentsIn(string commandLine) =>
        AgentArg.Matches(commandLine).Select(m => m.Groups[1].Value.Trim('"')).ToList();

    /// <summary>Names the launcher an agent list belongs to, when every agent is a known launcher agent.</summary>
    public static string? KnownLauncher(IReadOnlyList<string> agents) =>
        agents.Count > 0 && agents.All(a => KnownLauncherAgents.ContainsKey(Path.GetFileName(a)))
            ? string.Join(", ", agents.Select(a => KnownLauncherAgents[Path.GetFileName(a)]).Distinct())
            : null;

    // Same arguments seen in many places (old logs repeat the same JVM line) are reported once.
    static readonly System.Text.RegularExpressions.Regex LogPrefix = new(@"^\s*\[[^\]]*\]\s*(\[[^\]]*\]\s*)*");

    static readonly System.Text.RegularExpressions.Regex EncodedArg = new(@"\s-e(nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>Text hidden in a PowerShell <c>-EncodedCommand</c> (Base64 of UTF-16), or null.</summary>
    public static string? DecodePowerShell(string commandLine)
    {
        var m = EncodedArg.Match(commandLine);
        if (!m.Success) return null;
        // Long commands may have been cut when they were logged; decode the complete part.
        var b64 = m.Groups[2].Value;
        bool partial = b64.Length % 4 != 0;
        if (partial) b64 = b64[..(b64.Length / 4 * 4)];
        try
        {
            var bytes = Convert.FromBase64String(b64);
            if (bytes.Length % 2 != 0) bytes = bytes[..^1];
            var text = System.Text.Encoding.Unicode.GetString(bytes);
            return partial ? text + " …(cut off)" : text;
        }
        catch (FormatException) { return null; }
    }

    static readonly System.Text.RegularExpressions.Regex JarArgument = new(@"(?:^|\s)-jar\s+(?:""([^""]+)""|(\S+))",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>The file a java / javaw command starts with -jar when it is not named like Java code; otherwise null.</summary>
    internal static string? DisguisedJarArgument(string program, string commandLine)
    {
        if (!Path.GetFileNameWithoutExtension(program).Equals("javaw", StringComparison.OrdinalIgnoreCase) &&
            !Path.GetFileNameWithoutExtension(program).Equals("java", StringComparison.OrdinalIgnoreCase)) return null;
        var m = JarArgument.Match(commandLine);
        if (!m.Success) return null;
        string target = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        return Util.FileTypes.IsJavaContainerName(target) ? null : target;
    }

    static void Record(BypassContext ctx, string program, int? pid, string commandLine, string source, DateTime? time,
        bool includeWildcardRules = true, HashSet<string>? reported = null)
    {
        // The game's command line carries the account's session token: its value is never kept (see Util.Secrets).
        commandLine = Util.Secrets.Mask(commandLine);
        var reasons = ctx.ArgumentRules.Match(program, commandLine, includeWildcardRules);
        var severity = Severity.Medium;
        if (reasons.Count > 0 && KnownLauncher(AgentsIn(commandLine)) is { } launcher)
        {
            // The agent carries the name of a launcher's own. That is said, and it changes nothing: the name is all that
            // was matched, and a file under that name can be anything.
            reasons = reasons.Select(r => r.Contains("Java agent", StringComparison.Ordinal)
                ? $"loads a Java agent with the file name of {launcher}'s own (the name only; the file is not checked here)" : r).ToList();
        }

        // Java runs "-jar cape.png" as happily as "-jar client.jar": a jar under another name is hiding.
        if (DisguisedJarArgument(program, commandLine) is { } disguised)
        {
            bool provenCode = File.Exists(disguised) && Util.FileTypes.IsJavaArchive(disguised);
            reasons.Add(provenCode ? $"runs a jar renamed to \"{Path.GetFileName(disguised)}\" (its content is Java code)"
                                   : $"runs \"{Path.GetFileName(disguised)}\" as a jar although it is not named .jar");
            if (provenCode && Util.FileTypes.LooksHarmless(disguised)) severity = Severity.High;
        }

        // Show what an encoded PowerShell command really runs, and judge it by that.
        var decoded = DecodePowerShell(commandLine)?.Trim();
        string? shownDecoded = decoded == null ? null : Clip(decoded, 400);
        if (decoded != null)
        {
            // Decoded text first, so it survives the length cap on very long command lines.
            commandLine = $"[decoded] {decoded}{Environment.NewLine}{commandLine}";
            if (ctx.Keywords.ClassifyAt(decoded) is { } hit)
            {
                reasons.Add($"the encoded command {hit.Meaning}");
                severity = Severity.High;
                shownDecoded = KeywordLists.Around(decoded, hit.Index, hit.Length, 400); // the part that matched
            }
            // Editors, installers and automation tools run encoded PowerShell all the time; on its own, with
            // decoded text that matches no rule, it is context rather than a lead.
            else if (reasons.Count > 0 && reasons.All(r => r.Contains("encoded PowerShell", StringComparison.Ordinal)))
                severity = Severity.Low;
        }
        // This program's own launcher is not the player's doing.
        if (Analysis.SelfTraces.IsOurCommand(decoded ?? commandLine))
        {
            reasons.Clear();
            commandLine = $"[{Analysis.SelfTraces.Label}] {commandLine}";
        }
        ctx.Arguments.Add(new ArgumentHit
        {
            Program = program, Pid = pid, CommandLine = commandLine.Length > 8000 ? commandLine[..8000] + "…" : commandLine,
            Source = source, TimeUtc = time, Reasons = string.Join("; ", reasons), Agents = AgentsIn(commandLine),
        });
        if (reasons.Count == 0) return;
        string key = program + "|" + string.Join(";", reasons) + "|" + LogPrefix.Replace(commandLine, "");
        if (reported != null && !reported.Add(key)) return;
        ctx.Flag(severity, FindingCategory.Arguments, $"Flagged arguments: {program}",
            $"{source}: {program} {(pid is { } p ? $"(pid {p}) " : "")}{string.Join("; ", reasons)}. " +
            (shownDecoded != null ? $"Hidden command: {shownDecoded}" : $"Command line: {Clip(commandLine, 400)}"),
            timeUtc: time);
    }

    static string Clip(string s, int n) => s.Length > n ? s[..n] + "…" : s;

    // ---- running processes -----------------------------------------------------------------

    static int Running(BypassContext ctx, CancellationToken ct)
    {
        int items = 0;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                ct.ThrowIfCancellationRequested();
                if (p.Id <= 4 || p.Id == Environment.ProcessId) continue; // not ourselves
                var cmd = WinApi.GetCommandLine(p.Id);
                if (string.IsNullOrWhiteSpace(cmd)) continue;
                string program = p.ProcessName + ".exe";
                Record(ctx, program, p.Id, cmd, "Running now", WinApi.GetProcessStartUtc(p.Id));
                items++;
                if (program.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase) || program.Equals("java.exe", StringComparison.OrdinalIgnoreCase))
                    InspectJava(ctx, p.Id, program, cmd);
            }
        }
        return items;
    }

    /// <summary>
    /// instrument.dll = Java's agent library is in use; a module whose file is gone = loaded, then moved or deleted.
    /// Both are stated as what was read. An agent that is not on the command line is not proof of injection: Java also
    /// takes agents from its environment, from argument files and from the jar it starts, and a mod or client that
    /// attaches to its own game loads the same library. So each of those places is read and named before anything is said.
    /// </summary>
    static void InspectJava(BypassContext ctx, int pid, string program, string commandLine)
    {
        var modules = Modules(pid);
        if (modules.Any(m => Path.GetFileName(m).Equals("instrument.dll", StringComparison.OrdinalIgnoreCase)))
        {
            var agents = AgentsIn(commandLine);
            var elsewhere = AgentsNamedElsewhere(commandLine, WinApi.GetEnvironment(pid));
            if (agents.Count > 0)
                ctx.Flag(Severity.Medium, FindingCategory.Process, $"Java agent active in {program} (pid {pid})",
                    $"The game was started with Java agent(s) on its command line: {string.Join(", ", agents)}. Launchers and clients use agents too; " +
                    "what each one is has to be read from the file." +
                    (KnownLauncher(agents) is { } launcher ? $" The file name is that of {launcher}'s own agent; the name is all that was matched." : ""));
            else if (elsewhere.Agents.Count > 0)
                ctx.Flag(Severity.Medium, FindingCategory.Process, $"Java agent active in {program} (pid {pid})",
                    $"The command line names no agent; it is named {string.Join("; ", elsewhere.Agents)}. An agent given this way does not show " +
                    "in the command line, which is a reason to use it. What the agent is has to be read from the file.");
            else
                ctx.Flag(Severity.Medium, FindingCategory.Process, $"Java agent in {program} (pid {pid}) that is not on its command line",
                    "Java's agent library (instrument.dll) is loaded in this process, and its command line names no agent. " +
                    $"The other places an agent can be named at start were read: {string.Join("; ", elsewhere.Checked)}. " +
                    (elsewhere.Complete
                        ? "None names one, so an agent was loaded while the game was running. A mod or a client that attaches to its own game does that, " +
                          "and so does a program that injects into it. "
                        : "Not all of them could be read, so the agent was either named in one of those or loaded while the game was running. ") +
                    "Which agent it is cannot be read from outside the game.");
        }
        foreach (var m in modules.Where(m => m.Length > 3 && m[1] == ':'))
        {
            // "Not found" and "could not be looked at" are different answers, and only the first says anything.
            switch (IsGone(m))
            {
                case true:
                    ctx.Flag(Severity.High, FindingCategory.Process, $"Code loaded from a deleted file in {program}",
                        $"{program} (pid {pid}) has {m} loaded, and there is no file at that path now (the folder was read and does not hold it). " +
                        "Windows does not let a loaded library be deleted the ordinary way, so it was renamed or moved after loading, or loaded from a file opened for deletion.", m);
                    break;
                case null:
                    ctx.Flag(Severity.Low, FindingCategory.Process, $"Loaded file could not be checked in {program}",
                        $"{program} (pid {pid}) has {m} loaded, and whether that file is still there could not be read (the folder or drive did not answer). Nothing follows from that.", m);
                    break;
            }
        }
    }

    static readonly System.Text.RegularExpressions.Regex ArgumentFile = new(@"(?:^|\s)@(""[^""]+""|[^\s""]+)");

    /// <summary>
    /// The places besides the command line where an agent can be named when Java starts: three environment variables, the
    /// argument files the command line points at, and the manifest of the jar it starts (Launcher-Agent-Class).
    /// </summary>
    /// <param name="environment">The process's environment; null when it could not be read.</param>
    /// <returns>The agents found, each with where it is named; what was read, for the finding; and whether every place could be read.</returns>
    internal static (List<string> Agents, List<string> Checked, bool Complete) AgentsNamedElsewhere(string commandLine, IReadOnlyDictionary<string, string>? environment)
    {
        var agents = new List<string>();
        var looked = new List<string>();
        bool complete = true;

        string[] variables = ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"];
        if (environment == null)
        {
            complete = false;
            looked.Add($"its environment ({string.Join(", ", variables)}) could not be read");
        }
        else
        {
            var set = variables.Where(v => environment.TryGetValue(v, out var value) && value.Length > 0).ToList();
            foreach (var v in set)
                foreach (var a in AgentsIn(environment[v])) agents.Add($"in its environment variable {v}: {a}");
            looked.Add(set.Count == 0 ? $"its environment sets none of {string.Join(", ", variables)}"
                : $"its environment sets {string.Join(", ", set)}, {(agents.Count > 0 ? "which names one" : "with no agent in it")}");
        }

        var files = ArgumentFile.Matches(commandLine).Select(m => m.Groups[1].Value.Trim('"')).Where(f => f.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        int read = 0, before = agents.Count;
        foreach (var file in files)
        {
            try
            {
                if (!File.Exists(file)) continue; // "@name" is also just text in a game's own arguments
                if (new FileInfo(file).Length > 4 << 20) { complete = false; continue; }
                read++;
                foreach (var a in AgentsIn(File.ReadAllText(file))) agents.Add($"in the argument file {file}: {a}");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { complete = false; }
        }
        looked.Add(files.Count == 0 ? "the command line points at no argument file"
            : $"{read} of {files.Count} argument file(s) read, {(agents.Count > before ? "one names an agent" : "none names an agent")}");

        if (JarArgument.Match(commandLine) is { Success: true } jar)
        {
            string path = jar.Groups[1].Success ? jar.Groups[1].Value : jar.Groups[2].Value;
            try
            {
                using var zip = ZipFile.OpenRead(path);
                string manifest = "";
                if (zip.GetEntry("META-INF/MANIFEST.MF") is { Length: < 1 << 20 } entry)
                {
                    using var reader = new StreamReader(entry.Open());
                    manifest = reader.ReadToEnd();
                }
                var line = manifest.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("Launcher-Agent-Class:", StringComparison.OrdinalIgnoreCase));
                if (line != null) agents.Add($"by the jar it was started from ({path}), whose manifest says {line}");
                looked.Add(line != null ? "the jar it was started from names one in its manifest" : "the jar it was started from names none in its manifest");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or NotSupportedException)
            {
                complete = false;
                looked.Add($"the jar it was started from ({path}) could not be read");
            }
        }
        else looked.Add("it was not started from a jar with -jar, so no jar's manifest can name one");
        return (agents, looked, complete);
    }

    /// <summary>
    /// True: nothing is at that path, and the folder (or, when the folder is gone as well, the drive) answered. False: it is
    /// there. Null: it cannot be told - access was refused, or the drive did not answer. A failed look is not "deleted".
    /// </summary>
    internal static bool? IsGone(string path)
    {
        try
        {
            File.GetAttributes(path);
            return false;
        }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException)
        {
            try { return Path.GetPathRoot(path) is { Length: > 0 } root && Directory.Exists(root) ? true : null; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    public static List<string> Modules(int pid)
    {
        var list = new List<string>();
        using var h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h.IsInvalid) return list;
        var handles = new IntPtr[2048];
        if (!EnumProcessModulesEx(h, handles, handles.Length * IntPtr.Size, out int needed, LIST_MODULES_ALL)) return list;
        int count = Math.Min(handles.Length, needed / IntPtr.Size);
        var name = new char[1024];
        for (int i = 0; i < count; i++)
        {
            int n = GetModuleFileNameEx(h, handles[i], name, name.Length);
            if (n > 0) list.Add(new string(name, 0, n));
        }
        return list;
    }

    // ---- process-creation history ------------------------------------------------------------

    static int ProcessEvents(BypassContext ctx)
    {
        int items = 0;
        foreach (var r in Events.Read("Security", "*[System[EventID=4688]]", 5000))
        {
            var d = Events.Data(r);
            var cmd = d.GetValueOrDefault("CommandLine") ?? "";
            if (cmd.Length == 0) continue;
            Record(ctx, Path.GetFileName(d.GetValueOrDefault("NewProcessName") ?? "?"), null, cmd, "Process created (Security 4688)", Events.Utc(r));
            items++;
        }
        foreach (var r in Events.Read("Microsoft-Windows-Sysmon/Operational", "*[System[EventID=1]]", 5000))
        {
            var d = Events.Data(r);
            var cmd = d.GetValueOrDefault("CommandLine") ?? "";
            if (cmd.Length == 0) continue;
            Record(ctx, Path.GetFileName(d.GetValueOrDefault("Image") ?? "?"), null, cmd, "Process created (Sysmon 1)", Events.Utc(r));
            items++;
        }
        // PowerShell launches are already collected as commands by History Parser.
        foreach (var c in ctx.History.Commands.Where(c => c.Source.StartsWith("PowerShell started", StringComparison.Ordinal)))
        {
            Record(ctx, "powershell.exe", null, c.Command, "PowerShell started (event 400)", c.TimeUtc);
            items++;
        }
        return items;
    }

    // ---- launcher / game logs -----------------------------------------------------------------

    static readonly string[] LogRoots =
    [
        @"AppData\Roaming\.minecraft", @".lunarclient", @"AppData\Roaming\.feather", @"AppData\Roaming\PrismLauncher",
        @"AppData\Roaming\ModrinthApp", @"AppData\Roaming\com.modrinth.theseus", @"AppData\Roaming\Badlion Client",
        @"AppData\Roaming\.tlauncher", @"AppData\Roaming\MultiMC", @"AppData\Roaming\gdlauncher_next", @"AppData\Roaming\.salwyrr",
    ];

    const long MaxLogBytes = 25L * 1024 * 1024;
    const int MaxLogFiles = 150;

    static int LauncherLogs(BypassContext ctx, CancellationToken ct)
    {
        var files = new List<FileInfo>();
        foreach (var profile in JavaUsageCollector.UserProfiles())
            foreach (var root in LogRoots)
            {
                var dir = Path.Combine(profile, root);
                if (Directory.Exists(dir)) files.AddRange(LogFiles(dir, 0));
            }

        var chosen = files.Where(f => ctx.NowUtc - f.LastWriteTimeUtc < TimeSpan.FromDays(90))
            .OrderByDescending(f => f.LastWriteTimeUtc).Take(MaxLogFiles).ToList();
        // Reading and matching a log is the slow part and each file stands by itself, so the files are read side by
        // side. What was found is recorded afterwards in the files' own order, newest first, exactly as before.
        var found = new List<string>?[chosen.Count];
        Parallel.For(0, chosen.Count, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8) }, i =>
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var hits = new List<string>();
            try
            {
                foreach (var line in ReadLines(chosen[i]))
                {
                    if (line.Length < 8 || !line.Contains('-')) continue;
                    // Game logs: only the Java rules, not the "any program" word list (mods log words like "@Inject").
                    if (ctx.ArgumentRules.Match("javaw.exe", line, includeWildcard: false).Count == 0) continue;
                    if (seen.Add(line)) hits.Add(line);
                }
            }
            // A log that breaks off part way (still being written, a damaged archive) keeps what was read before that.
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { }
            found[i] = hits;
        });

        int items = 0;
        var reported = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < chosen.Count; i++)
            foreach (var line in found[i] ?? [])
            {
                Record(ctx, "javaw.exe", null, line.Trim(), $"Launcher log: {chosen[i].FullName}", chosen[i].LastWriteTimeUtc, false, reported);
                items++;
            }
        return items;
    }

    static IEnumerable<FileInfo> LogFiles(string dir, int depth)
    {
        if (depth > 5) yield break;
        string[] files, dirs;
        try
        {
            files = Directory.GetFiles(dir);
            dirs = Directory.GetDirectories(dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { yield break; }
        foreach (var f in files)
        {
            var name = Path.GetFileName(f);
            bool log = name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".log.gz", StringComparison.OrdinalIgnoreCase) ||
                       name.Equals("launcher_log.txt", StringComparison.OrdinalIgnoreCase);
            if (!log) continue;
            var fi = new FileInfo(f);
            if (fi.Length <= MaxLogBytes) yield return fi;
        }
        foreach (var d in dirs)
        {
            var n = Path.GetFileName(d);
            // Skip the game's asset and library trees; they are huge and contain no logs.
            if (n is "assets" or "libraries" or "versions" or "resourcepacks" or "saves" or "screenshots" or "shaderpacks" or "jre" or "runtime") continue;
            foreach (var f in LogFiles(d, depth + 1)) yield return f;
        }
    }

    static IEnumerable<string> ReadLines(FileInfo file)
    {
        using var fs = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Stream s = file.Name.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(fs, CompressionMode.Decompress) : fs;
        using var reader = new StreamReader(s);
        long total = 0;
        for (string? line = reader.ReadLine(); line != null && total < MaxLogBytes * 4; line = reader.ReadLine())
        {
            total += line.Length;
            yield return line;
        }
    }
}

/// <summary>System processes running from the wrong folder, and kernel drivers worth a second look.</summary>
public static class ProcessAudit
{
    static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string System32 = Path.Combine(Windows, "System32");
    static readonly string SysWow64 = Path.Combine(Windows, "SysWOW64");

    static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "csrss", "lsass", "services", "smss", "wininit", "winlogon", "dwm", "conhost", "taskhostw",
        "RuntimeBroker", "spoolsv", "SearchIndexer", "sihost", "fontdrvhost", "dllhost", "ctfmon", "audiodg", "explorer",
    };

    /// <summary>Drivers that are signed but known to be abused to load unsigned kernel code (driver mappers).</summary>
    internal static readonly Dictionary<string, string> AbusedDrivers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["iqvw64e.sys"] = "Intel network diagnostics driver used by kdmapper",
        ["gdrv.sys"] = "Gigabyte driver used to map unsigned drivers",
        ["RTCore64.sys"] = "MSI Afterburner driver abused for kernel memory access",
        ["dbutil_2_3.sys"] = "Dell BIOS utility driver abused for kernel access",
        ["capcom.sys"] = "Capcom driver that runs arbitrary kernel code",
        ["mhyprot2.sys"] = "Genshin anti-cheat driver abused to kill processes",
        ["cpuz141.sys"] = "CPU-Z driver abused for kernel memory access",
        ["AsrDrv104.sys"] = "ASRock driver abused for kernel access",
        ["kprocesshacker.sys"] = "Process Hacker kernel driver",
        ["SystemInformer.sys"] = "System Informer kernel driver",
        ["procexp152.sys"] = "Process Explorer kernel driver",
        ["WinRing0x64.sys"] = "WinRing0 hardware access driver (also used by fan/RGB tools)",
    };

    public static int Run(BypassContext ctx, CancellationToken ct)
    {
        int items = 0;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (!SystemNames.Contains(p.ProcessName) || ImagePath(p.Id) is not { } path) continue;
                var dir = Path.GetDirectoryName(path) ?? "";
                bool ok = dir.Equals(System32, StringComparison.OrdinalIgnoreCase) || dir.Equals(SysWow64, StringComparison.OrdinalIgnoreCase) ||
                          (p.ProcessName.Equals("explorer", StringComparison.OrdinalIgnoreCase) && dir.Equals(Windows, StringComparison.OrdinalIgnoreCase));
                if (ok) continue;
                ctx.Flag(Severity.High, FindingCategory.Process, $"Fake system process: {p.ProcessName}.exe",
                    $"A process named like a Windows component ({p.ProcessName}.exe, pid {p.Id}) is running from {path} instead of {System32}.", path);
                items++;
            }
        }
        items += Drivers(ctx);
        return items;
    }

    internal static string? ImagePath(int pid)
    {
        using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h.IsInvalid) return null;
        var buf = new char[1024];
        int size = buf.Length;
        return QueryFullProcessImageName(h, 0, buf, ref size) ? new string(buf, 0, size) : null;
    }

    static int Drivers(BypassContext ctx)
    {
        var bases = new IntPtr[4096];
        if (!EnumDeviceDrivers(bases, bases.Length * IntPtr.Size, out int needed)) return 0;
        int count = Math.Min(bases.Length, needed / IntPtr.Size);
        var name = new char[1024];
        int items = 0;
        for (int i = 0; i < count; i++)
        {
            int n = GetDeviceDriverFileName(bases[i], name, name.Length);
            if (n <= 0) continue;
            var path = NormalizeDriverPath(new string(name, 0, n));
            var file = Path.GetFileName(path);
            bool windows = path.StartsWith(Windows, StringComparison.OrdinalIgnoreCase);
            bool installed = path.Contains(@"\Program Files", StringComparison.OrdinalIgnoreCase) ||
                             path.Contains(@"\ProgramData\", StringComparison.OrdinalIgnoreCase);
            string note = "";
            bool flagged = false;
            if (AbusedDrivers.TryGetValue(file, out var why))
            {
                note = why;
                flagged = true;
                ctx.Flag(Severity.Medium, FindingCategory.Process, $"Abusable kernel driver loaded: {file}",
                    $"{file} is loaded right now ({why}). Legitimate tools ship some of these too; check which program installed it.", path);
            }
            else if (!windows && !installed)
            {
                note = "loaded from outside Windows and Program Files";
                flagged = true;
                ctx.Flag(Severity.High, FindingCategory.Process, $"Driver loaded from an unusual folder: {file}",
                    $"The kernel driver {path} is loaded. Drivers normally live in Windows or an installed program's folder; " +
                    "one loaded from a user folder is how kernel cheats and mappers start.", path);
            }
            ctx.Drivers.Add(new DriverRow { Name = file, Path = path, Note = note, Flagged = flagged });
            items++;
        }
        return items;
    }

    public static string NormalizeDriverPath(string raw)
    {
        var p = raw;
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Windows + p[11..];
        else if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        else if (p.StartsWith(@"\Windows\", StringComparison.OrdinalIgnoreCase)) p = Path.GetPathRoot(Windows)!.TrimEnd('\\') + p;
        else if (!p.Contains(':')) p = Path.Combine(System32, "drivers", Path.GetFileName(p));
        return p;
    }
}
