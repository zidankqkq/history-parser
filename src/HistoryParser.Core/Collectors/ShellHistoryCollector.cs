using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using HistoryParser.Core.Models;
using HistoryParser.Core.Native;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Collectors;

/// <summary>
/// Everything a user typed or launched from a shell: PowerShell history (every host), Git Bash and
/// Python history, Windows Terminal's saved buffers, prompts still on screen in open console windows,
/// command lines of running shells, the Win+R Run box, Explorer's address bar and search box, and the
/// PowerShell / process-creation event logs. Anti-forensic commands are flagged.
/// </summary>
public sealed class ShellHistoryCollector : ICollector
{
    public string Name => "Command history";

    static readonly KeywordLists Defaults = KeywordLists.Default();

    /// <summary>Classifies with the default rules (kept for tests and callers without scan options).</summary>
    public static string? Classify(string line) => Defaults.Classify(line);

    KeywordLists _rules = Defaults;

    // "PS C:\Users\x> command" and "C:\Users\x>command" as they appear on screen.
    static readonly Regex PsPrompt = new(@"^\s*PS [A-Za-z]:\\[^>\r\n]{0,240}>\s?(?<cmd>\S.{0,2000})$", RegexOptions.Compiled);
    static readonly Regex CmdPrompt = new(@"^\s*[A-Za-z]:\\[^>\r\n<|""]{0,240}>(?<cmd>[^\s>].{0,2000})$", RegexOptions.Compiled);

    /// <summary>Extracts the command from a screen line that starts with a PowerShell or cmd prompt.</summary>
    public static (string Shell, string Command)? ParsePromptLine(string line)
    {
        line = line.TrimEnd();
        if (PsPrompt.Match(line) is { Success: true } ps) return ("PowerShell", ps.Groups["cmd"].Value.Trim());
        if (CmdPrompt.Match(line) is { Success: true } cmd) return ("cmd", cmd.Groups["cmd"].Value.Trim());
        return null;
    }

    readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    readonly object _gate = new();
    int _items;

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        _rules = ctx.Options.Keywords;
        foreach (var profile in JavaUsageCollector.UserProfiles())
        {
            ct.ThrowIfCancellationRequested();
            string user = Path.GetFileName(profile);
            PowerShellHistory(ctx, profile, user);
            PlainHistory(ctx, Path.Combine(profile, ".bash_history"), "Bash", "Git Bash history", user);
            PlainHistory(ctx, Path.Combine(profile, ".python_history"), "Bash", "Python history", user);
            TerminalBuffers(ctx, profile, user);
        }
        using (ctx.Step("Command history: registry lists")) RegistryHistory(ctx);
        using (ctx.Step("Command history: running shells")) RunningShells(ctx);
        // These four read different places and take nearly all of the time, so they are read side by side. What each adds
        // is kept apart by its own source name, so the order they finish in changes nothing.
        try
        {
            Parallel.Invoke(new ParallelOptions { CancellationToken = ct },
                () => { using (ctx.Step("Command history: open console windows")) ConsoleScreens(ctx, ct); },
                () => { using (ctx.Step("Command history: PowerShell started (400)")) PowerShellEngineLog(ctx); },
                () => { using (ctx.Step("Command history: PowerShell script blocks (4104)")) ScriptBlockLog(ctx, ct); },
                () => { using (ctx.Step("Command history: processes created (4688)")) ProcessCreationLog(ctx); });
        }
        catch (AggregateException e)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e.Flatten().InnerExceptions[0]).Throw();
        }
        _ready.Clear();
        return _items;
    }

    /// <summary>Answers of <see cref="Judge"/> worked out ahead for a batch of rows, by the text as it was read.</summary>
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Command, bool Ours, (CommandRule Rule, int Index, int Length)? Found)> _ready = new(StringComparer.Ordinal);

    /// <summary>What a command is kept as, whether it is this program's own, and the rule it matches.</summary>
    (string Command, bool Ours, (CommandRule Rule, int Index, int Length)? Found) Judge(string command)
    {
        // A command line can carry an account's session token (a running game's does): its value is never kept.
        command = Util.Secrets.Mask(command.Trim());
        if (command.Length == 0) return (command, false, null);
        // The History Parser launcher downloads and runs a script — exactly what the rules
        // look for — but it is this program, not the player.
        bool ours = Analysis.SelfTraces.IsOurCommand(command);
        // Judged on the whole text before it is shortened for display: padding a command must not push
        // the part that matters out of view.
        return (command, ours, ours ? null : _rules.Find(command));
    }

    /// <param name="notAfter">For an entry with no time: when its history file or registry key was last written. It cannot be later than that.</param>
    void Add(ScanContext ctx, string group, string source, string command, string user, DateTime? time, int order,
        string detail = "", bool dedupe = true, DateTime? notAfter = null, bool generated = false, int keep = 4000)
    {
        (command, bool ours, var found) = _ready.TryGetValue(command, out var ready) ? ready : Judge(command);
        if (command.Length == 0) return;
        (string Meaning, int Index, int Length)? hit = found is { } f ? (f.Rule.Meaning, f.Index, f.Length) : null;
        var full = command;
        if (command.Length > keep) command = hit is { } at ? KeywordLists.Around(command, at.Index, at.Length, keep) : command[..keep] + "…";
        lock (_gate)
        {
            if (dedupe && !_seen.Add(group + "\n" + source + "\n" + command)) return;
            _items++;
        }
        if (ours) detail = (Analysis.SelfTraces.Label + ": the History Parser launcher. " + detail).Trim();
        ctx.Commands.Add(new CommandEntry
        {
            Group = group, Source = source, Command = command, User = user, TimeUtc = time, Order = order,
            Detail = detail, Suspicion = hit?.Meaning, NotAfterUtc = time == null ? notAfter : null, Generated = generated,
        });
        if (hit is { } h)
        {
            // Show the flagged part: a long script's first few hundred characters are usually boilerplate.
            string when = time != null ? "" : notAfter is { } latest
                ? $" The entry has no time of its own; it is no later than {Util.When.L(latest)}, when that history was last written."
                : " The entry has no time of its own.";
            // A rule that begins where a command begins matched a command that was run; any other rule matched text that
            // names something, which a search or a note does as well.
            ctx.Flag(found!.Value.Rule.Acts ? Severity.High : Severity.Medium, FindingCategory.AntiForensics, $"Command that {h.Meaning}",
                $"{source} ({user}): \"{KeywordLists.Around(full, h.Index, h.Length, 300)}\"{(detail.Length > 0 ? $" — {detail}" : "")}.{when}",
                timeUtc: time, notAfterUtc: notAfter);
        }
    }

    // ---- files -----------------------------------------------------------------------------

    void PowerShellHistory(ScanContext ctx, string profile, string user)
    {
        var dir = Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine");
        if (!Directory.Exists(dir)) return;
        foreach (var file in Directory.GetFiles(dir, "*_history.txt"))
        {
            // ConsoleHost_history.txt, "Visual Studio Code Host_history.txt", ...
            string host = Path.GetFileName(file)[..^"_history.txt".Length];
            var lines = ReadLines(file);
            if (lines == null) continue;
            var written = SafeFile.NotWrittenAfterUtc(file);
            for (int i = 0; i < lines.Length; i++)
            {
                bool last = i == lines.Length - 1;
                Add(ctx, "PowerShell", $"PowerShell history · {host}", lines[i], user, null, i,
                    last ? $"most recent entry; history file last written {Util.When.L(written)}" : $"entry {i + 1} of {lines.Length}",
                    dedupe: false, notAfter: written);
            }
        }
    }

    void PlainHistory(ScanContext ctx, string file, string group, string source, string user)
    {
        var lines = ReadLines(file);
        if (lines == null) return;
        var written = SafeFile.NotWrittenAfterUtc(file);
        for (int i = 0; i < lines.Length; i++)
            Add(ctx, group, source, lines[i], user, null, i, $"entry {i + 1} of {lines.Length}", dedupe: false, notAfter: written);
    }

    /// <summary>Windows Terminal (1.21+) saves each tab's screen when "restore previous session" is on.</summary>
    void TerminalBuffers(ScanContext ctx, string profile, string user)
    {
        var packages = Path.Combine(profile, @"AppData\Local\Packages");
        if (!Directory.Exists(packages)) return;
        string[] dirs;
        try { dirs = Directory.GetDirectories(packages, "Microsoft.WindowsTerminal*"); }
        catch (UnauthorizedAccessException) { return; }
        foreach (var pkg in dirs)
        {
            var state = Path.Combine(pkg, "LocalState");
            if (!Directory.Exists(state)) continue;
            foreach (var file in Directory.GetFiles(state, "buffer_*.txt"))
            {
                var lines = ReadLines(file);
                if (lines == null) continue;
                var written = SafeFile.NotWrittenAfterUtc(file);
                for (int i = 0; i < lines.Length; i++)
                {
                    if (ParsePromptLine(lines[i]) is not { } p) continue;
                    Add(ctx, "CMD / Terminal", $"Windows Terminal saved tab ({p.Shell})", p.Command, user, null, i,
                        $"{Path.GetFileName(file)}, saved {Util.When.L(written)}", notAfter: written);
                }
            }
        }
    }

    static string[]? ReadLines(string file)
    {
        if (!File.Exists(file)) return null;
        try
        {
            return TextDecoding.Decode(SafeFile.ReadAllBytesShared(file, 32 << 20))
                .Split('\n').Select(l => l.TrimEnd('\r', '\0')).Where(l => l.Trim().Length > 0).ToArray();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return null; }
    }

    // ---- registry -----------------------------------------------------------------------------

    void RegistryHistory(ScanContext ctx)
    {
        foreach (var sid in WinApi.LoadedUserSids())
        {
            string user = WinApi.SidToName(sid);
            const string explorer = @"Software\Microsoft\Windows\CurrentVersion\Explorer";

            using (var run = Registry.Users.OpenSubKey($@"{sid}\{explorer}\RunMRU"))
            {
                if (run != null)
                {
                    var order = (run.GetValue("MRUList") as string) ?? "";
                    var written = WinApi.GetKeyLastWriteUtc(run);
                    foreach (var name in run.GetValueNames().Where(n => n.Length == 1))
                    {
                        if (run.GetValue(name) is not string cmd) continue;
                        if (cmd.EndsWith(@"\1", StringComparison.Ordinal)) cmd = cmd[..^2];
                        int pos = order.IndexOf(name, StringComparison.Ordinal);
                        bool newest = pos == 0;
                        Add(ctx, "Run box", "Win+R Run box", cmd, user, newest ? written : null,
                            order.Length - Math.Max(pos, 0),
                            newest ? "most recent Run entry (time = when the list last changed)" : $"Run history position {pos + 1}",
                            notAfter: written);
                    }
                }
            }

            using (var typed = Registry.Users.OpenSubKey($@"{sid}\{explorer}\TypedPaths"))
            {
                if (typed != null)
                {
                    var written = WinApi.GetKeyLastWriteUtc(typed);
                    foreach (var name in typed.GetValueNames())
                        if (typed.GetValue(name) is string path && int.TryParse(name.AsSpan(3), out int n))
                            Add(ctx, "Explorer", "Explorer address bar", path, user, n == 1 ? written : null, 100 - n,
                                n == 1 ? "most recently typed path" : $"typed path #{n}", notAfter: written);
                }
            }

            using (var search = Registry.Users.OpenSubKey($@"{sid}\{explorer}\WordWheelQuery"))
            {
                if (search != null)
                {
                    var written = WinApi.GetKeyLastWriteUtc(search);
                    foreach (var name in search.GetValueNames().Where(n => n != "MRUListEx"))
                        if (search.GetValue(name) is byte[] raw)
                            Add(ctx, "Explorer", "Explorer search box", Encoding.Unicode.GetString(raw).TrimEnd('\0'), user, null,
                                int.TryParse(name, out int idx) ? idx : 0, "searched in File Explorer", notAfter: written);
                }
            }
        }
    }

    // ---- live processes ------------------------------------------------------------------------

    static readonly string[] ShellNames =
        ["cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "javaw", "java", "bash", "wsl"];

    void RunningShells(ScanContext ctx)
    {
        foreach (var name in ShellNames)
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                {
                    if (WinApi.GetCommandLine(p.Id) is not { } cmd) continue;
                    Add(ctx, "Running", $"Running process: {name}.exe (pid {p.Id})", cmd, "", WinApi.GetProcessStartUtc(p.Id), 0,
                        "command line of a process that is running now (time = process start)");
                }
            }
        }
    }

    /// <summary>
    /// Console windows keep their screen text in the host process (conhost / OpenConsole / Windows
    /// Terminal). Lines that start with a prompt show commands typed in tabs that are still open —
    /// the only place cmd.exe history exists at all.
    /// </summary>
    void ConsoleScreens(ScanContext ctx, CancellationToken ct)
    {
        if (!ctx.Options.ScanProcessMemory) return;
        foreach (var name in new[] { "conhost", "OpenConsole", "WindowsTerminal" })
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                {
                    try
                    {
                        ProcessMemoryCollector.ScanProcess(p.Id, 256L << 20, ct, s =>
                        {
                            // Screen rows are stored back to back and padded with spaces.
                            foreach (var line in ScreenRows.Split(s))
                                if (ParsePromptLine(line) is { } prompt && prompt.Command.Length >= 2)
                                    Add(ctx, "CMD / Terminal", $"Open console window ({prompt.Shell}, {name}.exe)", prompt.Command, "",
                                        null, 0, $"read from the screen text of {name}.exe pid {p.Id}");
                        }, StringExtractor.PromptNeedlesAscii, StringExtractor.PromptNeedlesWide);
                    }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }
    }

    // ---- event logs ----------------------------------------------------------------------------

    static readonly Regex ScreenRows = new(@"\r?\n| {6,}", RegexOptions.Compiled);

    static readonly Regex HostApplication = new(@"HostApplication=(?<cmd>[^\r\n]+)", RegexOptions.Compiled);

    /// <summary>"Windows PowerShell" event 400: the command line each PowerShell engine started with.</summary>
    void PowerShellEngineLog(ScanContext ctx)
    {
        var starts = new List<(string Command, DateTime? Time)>();
        foreach (var r in Recent("Windows PowerShell", "*[System[EventID=400]]", 3000))
        {
            var text = string.Join("\n", r.Properties.Select(p => p.Value as string ?? ""));
            if (HostApplication.Match(text) is not { Success: true } m) continue;
            starts.Add((m.Groups["cmd"].Value, r.TimeCreated?.ToUniversalTime()));
        }
        // Judged several at a time, listed in the log's order (see the script blocks below).
        Parallel.ForEach(starts.Select(s => s.Command).Distinct(StringComparer.Ordinal),
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8) }, text => _ready.TryAdd(text, Judge(text)));
        foreach (var (command, time) in starts)
            Add(ctx, "Event log", "PowerShell started (event 400)", command, "", time, 0, "how a PowerShell session was launched");
    }

    sealed record Block(string Script, string? Path, string User, string Id, int Number, int Total, DateTime? Time);

    /// <summary>Every script block the log holds (the newest 5,000 events), newest first.</summary>
    static List<Block> ScriptBlocks(CancellationToken ct)
    {
        // An account's name is looked up once, not once for each of its events.
        var names = new Dictionary<string, string>();
        var blocks = new List<Block>();
        foreach (var r in Recent("Microsoft-Windows-PowerShell/Operational", "*[System[EventID=4104]]", 5000))
        {
            ct.ThrowIfCancellationRequested();
            var values = r.Properties;
            var script = values.Count > 2 ? values[2].Value as string : null;
            if (string.IsNullOrWhiteSpace(script)) continue;
            string user = "";
            if (r.UserId?.Value is { } who && !names.TryGetValue(who, out user!)) names[who] = user = WinApi.SidToName(who);
            blocks.Add(new Block(script, values.Count > 4 ? values[4].Value as string : null, user ?? "",
                values.Count > 3 ? values[3].Value?.ToString() ?? "" : "",
                values[0].Value is int n ? n : 0, values[1].Value is int total ? total : 0, r.TimeCreated?.ToUniversalTime()));
        }
        return blocks;
    }

    /// <summary>Event 4104 script blocks. Interactive input has no script path; files are only kept when suspicious.</summary>
    void ScriptBlockLog(ScanContext ctx, CancellationToken ct)
    {
        // Read first, judge after. Windows works a record's values out again every time they are asked for, so they are
        // asked for once per record; and judging a script is the slow part, which each script gets by itself.
        var blocks = ScriptBlocks(ct);

        var judged = new (ScriptInput.Verdict? Clicker, string? Shown)[blocks.Count];
        Parallel.For(0, blocks.Count, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8) }, i =>
        {
            var b = blocks[i];
            // What was typed is always kept; a script file only when a rule matches it, and then by the line that matched.
            string? shown = string.IsNullOrEmpty(b.Path) ? b.Script
                : _rules.Classify(b.Script) == null ? null
                : b.Script.Split('\n').FirstOrDefault(l => _rules.Classify(l) != null)?.Trim() ?? b.Script;
            judged[i] = (ScriptInput.Judge(b.Script), shown);
        });

        // Long scripts are logged in several parts (MessageNumber / MessageTotal, same ScriptBlockId): they are judged
        // whole too, and listed as the one script they are - a row per part starts in the middle of a word and turns one
        // script into a dozen rows.
        var parts = new Dictionary<string, (SortedList<int, string> Texts, string User, DateTime? Time, string? Path, int Total)>();
        var flagged = new HashSet<string>();
        var rows = new List<(string Shown, string? Path, string User, DateTime? Time, string Note, bool Generated, int Keep)>();
        void Clicker(ScriptInput.Verdict? verdict, string text, string id, string user, DateTime? time, string? path)
        {
            if (verdict is not { } v || !flagged.Add(id)) return;
            ctx.Flag(v.High ? Severity.High : Severity.Medium, FindingCategory.Process, v.Title,
                $"{v.Why} PowerShell script block log (4104){(string.IsNullOrEmpty(path) ? ", typed or pasted" : $", from {path}")} ({user}): " +
                $"\"{KeywordLists.Around(text, v.Index, v.Length, 300)}\".", timeUtc: time);
        }

        for (int i = 0; i < blocks.Count; i++)
        {
            var b = blocks[i];
            Clicker(judged[i].Clicker, b.Script, b.Id.Length > 0 ? b.Id : b.Script, b.User, b.Time, b.Path);
            if (b.Id.Length > 0 && b.Number > 0 && b.Total > 1)
            {
                if (!parts.TryGetValue(b.Id, out var p)) parts[b.Id] = p = (new SortedList<int, string>(), b.User, b.Time, b.Path, b.Total);
                else if (b.Time < p.Time) parts[b.Id] = p = p with { Time = b.Time };
                p.Texts[b.Number] = b.Script;
                continue;
            }
            if (judged[i].Shown is { } shown) rows.Add((shown, b.Path, b.User, b.Time, "", string.IsNullOrEmpty(b.Path) && IsGenerated(b.Script), 4000));
        }

        // The same for each script that came in parts, put back together: judging it does not depend on any other.
        var scripts = parts.ToArray();
        var wholes = new (string Text, string Note, ScriptInput.Verdict? Clicker, string? Shown)[scripts.Length];
        var several = new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8) };
        Parallel.For(0, scripts.Length, several, i =>
        {
            var p = scripts[i].Value;
            string whole = JoinParts(p.Texts, p.Total, out string note);
            string? shown = string.IsNullOrEmpty(p.Path) ? whole
                : _rules.Classify(whole) == null ? null
                : whole.Split('\n').FirstOrDefault(l => _rules.Classify(l) != null)?.Trim() ?? whole;
            wholes[i] = (whole, note, p.Texts.Count > 1 ? ScriptInput.Judge(whole) : null, shown);
        });
        for (int i = 0; i < scripts.Length; i++)
        {
            var (id, p) = scripts[i];
            Clicker(wholes[i].Clicker, wholes[i].Text, id, p.User, p.Time, p.Path);
            if (wholes[i].Shown is not { } shown) continue;
            // Whether it is PowerShell's own code is read from how the script begins and ends, where those parts are still in the log.
            bool generated = string.IsNullOrEmpty(p.Path) && IsGenerated(wholes[i].Text, hasStart: p.Texts.Keys[0] == 1, hasEnd: p.Texts.Keys[^1] >= p.Total);
            // As much of it is kept as its parts kept between them when each was a row, so a search still reaches as far.
            rows.Add((shown, p.Path, p.User, p.Time, wholes[i].Note, generated, Math.Min(4000 * p.Texts.Count, 60_000)));
        }

        // Matching the rules against megabytes of script is the slow part of this log. Each row's answer depends on
        // that row alone, so they are worked out several at a time and the rows are then listed in their order.
        Parallel.ForEach(rows.Select(r => r.Shown).Distinct(StringComparer.Ordinal), several, text => _ready.TryAdd(text, Judge(text)));
        foreach (var r in rows)
        {
            bool interactive = string.IsNullOrEmpty(r.Path);
            Add(ctx, "Event log", interactive ? "PowerShell typed command (4104)" : $"PowerShell script (4104): {Path.GetFileName(r.Path)}",
                r.Shown, r.User, r.Time, 0, (interactive ? "script block logging" : $"from {r.Path}") + r.Note, generated: r.Generated, keep: r.Keep);
        }
    }

    /// <summary>
    /// The parts of one script in their order. A part the log no longer holds leaves a mark where it was, so text from
    /// either side of the hole is never read as one line.
    /// </summary>
    internal static string JoinParts(SortedList<int, string> texts, int total, out string note)
    {
        var whole = new System.Text.StringBuilder();
        int expected = 1, missing = 0;
        foreach (var (number, text) in texts)
        {
            if (number > expected) { whole.Append("\n… [").Append(number - expected).Append(number - expected == 1 ? " part is" : " parts are").Append(" no longer in the log] …\n"); missing += number - expected; }
            whole.Append(text);
            expected = number + 1;
        }
        if (total >= expected) missing += total - expected + 1;
        note = total > 1 ? $", logged in {total} parts" + (missing > 0 ? $" ({missing} no longer in the log)" : "") : "";
        return whole.ToString();
    }

    /// <summary>
    /// True for the wrapper PowerShell generates for a module of the "cmdletization" kind: every variable it declares
    /// begins $__cmdletization_, which nothing a person types does. Told by what the text is, not by which module.
    /// </summary>
    /// <summary>
    /// Code PowerShell wrote for itself: the module it generates around a CIM class the first time one of that class's
    /// commands is used (Get-ScheduledTask, Get-NetAdapter). Nobody typed it. It is told by the fixed text such a module
    /// opens and closes with, not by a word in it: a word can be typed into any command, and a command that carries it
    /// must not be put out of the way for that. A script some of whose parts the log no longer has is judged by the
    /// ends that are left.
    /// </summary>
    internal static bool IsGenerated(string script, bool hasStart = true, bool hasEnd = true)
    {
        if (!script.Contains("$__cmdletization_", StringComparison.Ordinal)) return false;
        if (hasStart)
        {
            var start = script.AsSpan().TrimStart();
            if (!start.StartsWith("#requires -version 3.0", StringComparison.Ordinal)) return false;
            if (!start[..Math.Min(start.Length, 1500)].Contains("$script:ObjectModelWrapper = [Microsoft.PowerShell.Cmdletization.", StringComparison.Ordinal)) return false;
        }
        if (hasEnd)
        {
            var end = script.AsSpan().TrimEnd();
            var last = end[(end.LastIndexOfAny('\r', '\n') + 1)..].TrimStart();
            if (!last.StartsWith(@"Microsoft.PowerShell.Core\Export-ModuleMember -Function ", StringComparison.Ordinal)) return false;
        }
        return true;
    }

    /// <summary>Security 4688 with command lines (only present when process-creation auditing is on).</summary>
    void ProcessCreationLog(ScanContext ctx)
    {
        foreach (var r in Recent("Security", "*[System[EventID=4688]]", 5000))
        {
            var xml = XDocument.Parse(r.ToXml());
            string Data(string n) => xml.Descendants().FirstOrDefault(e => e.Name.LocalName == "Data" && (string?)e.Attribute("Name") == n)?.Value ?? "";
            var cmd = Data("CommandLine");
            if (cmd.Length == 0) continue;
            Add(ctx, "Event log", "Process created (Security 4688)", cmd, Data("SubjectUserName"), r.TimeCreated?.ToUniversalTime(), 0,
                $"parent {Path.GetFileName(Data("ParentProcessName"))}");
        }
    }

    static IEnumerable<EventRecord> Recent(string log, string xpath, int max)
    {
        EventLogReader reader;
        try { reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true }); }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException) { yield break; }
        using (reader)
        {
            for (int n = 0; n < max; n++)
            {
                EventRecord? r;
                try { r = reader.ReadEvent(); }
                catch (Exception e) when (e is EventLogException or UnauthorizedAccessException) { yield break; }
                if (r == null) yield break;
                using (r) yield return r;
            }
        }
    }
}
