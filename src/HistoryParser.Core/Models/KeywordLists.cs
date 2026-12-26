using System.Text;
using System.Text.RegularExpressions;

namespace HistoryParser.Core.Models;

/// <summary>A command pattern that gets flagged, with the reason shown to staff.</summary>
public sealed record CommandRule(string Pattern, string Meaning, Regex Regex)
{
    Regex? _fast;

    /// <summary>
    /// The same expression, compiled the first time a scan uses it. A scan puts every rule to thousands of log lines and
    /// scripts, where a compiled expression is several times quicker; the rule editor checks a rule on every keystroke and
    /// never needs it, so the cost of compiling is not paid there.
    /// </summary>
    internal Regex Fast => LazyInitializer.EnsureInitialized(ref _fast, () => new Regex(Regex.ToString(), Regex.Options | RegexOptions.Compiled, Regex.MatchTimeout));

    public bool IsMatch(string command) => Fast.IsMatch(command);

    /// <summary>The rule matches a command that is run (it begins with <see cref="StartToken"/>), not any text that names something.</summary>
    public bool Acts => Pattern.Contains(StartToken, StringComparison.Ordinal);

    /// <summary>
    /// Written in a regular expression, it stands for the place a command begins: the start of the text, after
    /// <c>; &amp; | ( {</c> or a new line, or handed to a shell (<c>cmd /c</c>, <c>powershell -c</c>, <c>call</c>,
    /// <c>start</c>), with a folder in front of the program allowed. A rule that starts with it matches a command that
    /// is run, and not one that is only named: in a search, a path that was opened, a note, or another command's text.
    /// </summary>
    public const string StartToken = "{start}";
    const string StartPattern = @"(?<s>(?:^|[;&|{(\r\n]|(?:^|[\s""'])(?:/c|/k|-c|-command|call|start|do|else|iex|invoke-expression)\s)\s*[""']?)(?:[\w:%\\.$-]*\\)?";

    /// <summary>
    /// Plain text matches anywhere in the command (case-insensitive). Text wrapped in slashes,
    /// like <c>/fsutil\s+usn/</c>, is a regular expression; <c>{start}</c> in one is <see cref="StartToken"/>.
    /// </summary>
    public static CommandRule Create(string pattern, string meaning)
    {
        pattern = pattern.Trim();
        bool regex = pattern.Length > 2 && pattern[0] == '/' && pattern[^1] == '/';
        var body = regex ? pattern[1..^1].Replace(StartToken, StartPattern, StringComparison.Ordinal) : Regex.Escape(pattern);
        return new CommandRule(pattern, meaning.Trim(),
            new Regex(body, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250)));
    }
}

/// <summary>
/// The command rules a scan flags - commands that erase or tamper with the execution records (clearing logs,
/// deleting the USN journal, stopping a recording service, changing the clock). History Parser judges by what a
/// command does to the records, never by program or cheat names. Staff can use the defaults, edit them on the start
/// screen, or load a rules file (same format as <see cref="ToText"/>).
/// </summary>
public sealed class KeywordLists
{
    public IReadOnlyList<CommandRule> Commands { get; }

    public KeywordLists(IEnumerable<CommandRule>? commands = null)
    {
        Commands = (commands ?? DefaultCommands()).ToArray();
    }

    // Every default rule needs the command to do something to a record: delete it, move it, lock it, stop what writes it.
    // A rule that fires on a record's name alone flags the person who opened the Prefetch folder, searched for "bam" or
    // pasted a path, and tells nothing about the one who wiped it. So each begins where a command begins ({start}) and
    // names the program or verb and then what it is turned on.
    const string Deletes = @"(del|erase|rd|rmdir|rm|ri|remove-item|clear-content)\b[^;&|\r\n]*";
    const string Moves = @"(move|mv|ren|rename|move-item|rename-item|attrib|icacls|cacls|takeown)(\.exe)?\b[^;&|\r\n]*";
    const string PrefetchFiles = @"((windows|windir%?|systemroot%?)[\\/]+prefetch\b|\.pf\b)";
    const string Recorders = @"(sysmain|dps|pcasvc|eventlog|diagtrack|bam|dam)\b";
    const string RegistryRecords = @"(userassist|\\bam\b|appcompat|muicache|shimcache|enableprefetcher)";

    static readonly (string Pattern, string Meaning)[] DefaultCommandText =
    [
        (@"/{start}fsutil(\.exe)?""?\s+usn\s+deletejournal\b/", "deletes the USN journal"),
        (@"/{start}wevtutil(\.exe)?""?\s+(cl|clear-log)\s+\S/", "clears an event log"),
        (@"/{start}(clear|remove)-eventlog\b/", "clears an event log"),
        ($@"/{{start}}{Deletes}{PrefetchFiles}/", "deletes Prefetch files"),
        ($@"/{{start}}{Moves}{PrefetchFiles}/", "moves, hides or locks Prefetch files"),
        (@"/{start}(set-date\s+\S|(date|time)\s+\d)/", "changes the system clock"),
        ($@"/{{start}}(sc|net1?)(\.exe)?""?\s+(stop|config|pause|delete)\s+""?{Recorders}/", "stops or reconfigures a forensic service"),
        ($@"/{{start}}(stop|set|suspend|remove)-service\b[^;|\r\n]*\b{Recorders}/", "stops or reconfigures a forensic service"),
        (@"/{start}(vssadmin(\.exe)?""?\s+delete\b|cipher(\.exe)?""?\s+\/w|sdelete(64)?(\.exe)?""?\s+\S)/", "wipes data"),
        ($@"/{{start}}reg(\.exe)?""?\s+(delete|add)\b[^;&|\r\n]*{RegistryRecords}/", "deletes or changes execution records in the registry"),
        ($@"/{{start}}(remove|clear|set|new)-item(property)?\b[^;|\r\n]*{RegistryRecords}/", "deletes or changes execution records in the registry"),
        ($@"/{{start}}{Deletes}(\$recycle\.bin|\\appcompat\\pca\b|\\winevt\\|\.evtx\b)/", "deletes from evidence folders"),
        ($@"/{{start}}{Deletes}(consolehost_history|historysavepath)/", "erases shell history"),
        (@"/{start}set-psreadlineoption\b[^;|\r\n]*-historysave(style\s+['""]?savenothing|path\b)/", "turns off or moves shell history"),
    ];

    public static IEnumerable<CommandRule> DefaultCommands() =>
        DefaultCommandText.Select(c => CommandRule.Create(c.Pattern, c.Meaning));

    public static KeywordLists Default() => new(DefaultCommands());

    /// <summary>The reason a command is flagged, or null.</summary>
    public string? Classify(string command) => ClassifyAt(command)?.Meaning;

    /// <summary>The reason a command is flagged and where in it the rule matched, or null.</summary>
    public (string Meaning, int Index, int Length)? ClassifyAt(string command) =>
        Find(command) is { } hit ? (hit.Rule.Meaning, hit.Index, hit.Length) : null;

    /// <summary>The first rule a command matches and where in it, or null.</summary>
    public (CommandRule Rule, int Index, int Length)? Find(string command)
    {
        foreach (var rule in Commands)
        {
            try
            {
                // A rule that begins where a command begins does not count a command that is only quoted as text.
                for (var m = rule.Fast.Match(command); m.Success; m = m.NextMatch())
                    if (!rule.Acts || !InText(command, m)) return (rule, m.Index, m.Length);
            }
            catch (RegexMatchTimeoutException)
            {
                // Out of time on a very long text (a whole script put back together): the same rule again, a stretch
                // of lines at a time. A rule reads a command on its own line, so no line is cut and nothing is lost.
                if (FindInStretches(rule, command) is { } late) return late;
            }
        }
        return null;
    }

    internal static (CommandRule Rule, int Index, int Length)? FindInStretches(CommandRule rule, string text, int stretch = 16_384)
    {
        if (text.Length <= stretch) return null;
        for (int start = 0; start < text.Length;)
        {
            int end = Math.Min(start + stretch, text.Length);
            if (end < text.Length) end = text.IndexOf('\n', end) is int line and >= 0 ? line + 1 : text.Length;
            string piece = text[start..end];
            try
            {
                for (var m = rule.Fast.Match(piece); m.Success; m = m.NextMatch())
                    if (!rule.Acts || !InText(piece, m)) return (rule, start + m.Index, m.Length);
            }
            catch (RegexMatchTimeoutException) { }
            start = end;
        }
        return null;
    }

    // What stands before a quoted string when the string is handed to a shell to run.
    static readonly Regex HandedOver = new(@"(?:^|[\s""'(=,])(?:/c|/k|-c|-command|-argumentlist|-args|iex|invoke-expression|call|/tr)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    // The same words at the end of the place a rule began: the command follows them inside the string itself.
    static readonly Regex HandsOver = new(@"(?:/c|/k|-c|-command|call|start|iex|invoke-expression)\s+[""']?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>
    /// Whether a match of a rule that begins with <see cref="CommandRule.StartToken"/> sits inside a quoted string that is
    /// only text: a pattern a script searches for, a list of things to look for, a note. Such a string names the command
    /// and runs nothing. A string that is run is told apart by what hands it over (<c>cmd /c "â€¦"</c>,
    /// <c>powershell -Command "â€¦"</c>, <c>-ArgumentList "â€¦"</c>, <c>iex "â€¦"</c>), and a quoted program path
    /// (<c>"C:\Tools\x.exe" args</c>) is not a string around the command. Quotes are read on the command's own line.
    /// </summary>
    internal static bool InText(string text, Match m)
    {
        var start = m.Groups["s"];
        if (!start.Success || HandsOver.IsMatch(start.Value)) return false;
        int at = start.Index + start.Length;
        int lineStart = at == 0 ? 0 : text.LastIndexOf('\n', at - 1) + 1;
        int lineEnd = text.IndexOf('\n', at) is var n and >= 0 ? n : text.Length;
        char open = '\0';
        int opened = -1;
        for (int i = lineStart; i < at; i++)
        {
            char c = text[i];
            if (c is not ('"' or '\'')) continue;
            if (open == '\0') (open, opened) = (c, i);
            else if (open == c) open = '\0';
        }
        if (open == '\0') return false;
        int closed = text.IndexOf(open, at, lineEnd - at);
        if (closed < 0) return false; // never closed on this line: an apostrophe, not a string
        // Only the program is quoted, as a path with a space in it has to be.
        if (opened == at - 1 && text.AsSpan(at, closed - at).IndexOfAny(' ', '\t') < 0) return false;
        return !HandedOver.IsMatch(text[lineStart..opened]);
    }

    /// <summary>
    /// At most <paramref name="max"/> characters of <paramref name="text"/> that include the part at
    /// <paramref name="index"/> - so a long script shows the line that was flagged, not just its start.
    /// </summary>
    public static string Around(string text, int index, int length, int max)
    {
        if (text.Length <= max) return text;
        int start = Math.Clamp(index - max / 3, 0, text.Length - max);
        if (length > max - (index - start)) start = Math.Clamp(index, 0, text.Length - max);
        int end = start + max;
        return (start > 0 ? "…" : "") + text[start..end] + (end < text.Length ? "…" : "");
    }

    // ---- text format ----------------------------------------------------------------------

    /// <summary>
    /// A <c>[commands]</c> section, one <c>pattern =&gt; why it is flagged</c> per line; lines starting with <c>#</c>
    /// are comments. Older files may also have <c>[cheats]</c> / <c>[tools]</c> sections (name lists) - History Parser
    /// no longer matches names, so those sections are ignored. A file without a <c>[commands]</c> section keeps the defaults.
    /// </summary>
    public static KeywordLists Parse(string text)
    {
        var (lists, errors) = TryParse(text);
        if (errors.Count > 0) throw new FormatException(string.Join(Environment.NewLine, errors));
        return lists!;
    }

    public static (KeywordLists? Lists, List<string> Errors) TryParse(string text)
    {
        List<CommandRule>? commands = null;
        var errors = new List<string>();
        string section = "commands";
        var lines = text.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim().ToLowerInvariant();
                if (section == "commands") commands ??= new List<CommandRule>();
                else if (section is not ("cheats" or "tools")) errors.Add($"Line {i + 1}: unknown section [{section}].");
                continue;
            }
            // [cheats] / [tools] from an older file are read and ignored - names are no longer matched.
            if (section == "commands")
            {
                if (ParseCommand(line, out var rule, out var error)) commands!.Add(rule!);
                else errors.Add($"Line {i + 1}: {error}");
            }
        }
        return errors.Count > 0 ? (null, errors) : (new KeywordLists(commands ?? DefaultCommands().ToList()), errors);
    }

    public static bool ParseCommand(string line, out CommandRule? rule, out string? error)
    {
        rule = null;
        error = null;
        int arrow = line.LastIndexOf("=>", StringComparison.Ordinal);
        string pattern = arrow >= 0 ? line[..arrow].Trim() : line.Trim();
        string meaning = arrow >= 0 ? line[(arrow + 2)..].Trim() : "";
        if (pattern.Length == 0)
        {
            error = "the pattern before \"=>\" is empty.";
            return false;
        }
        if (meaning.Length == 0) meaning = $"matches the custom rule \"{pattern}\"";
        try
        {
            rule = CommandRule.Create(pattern, meaning);
            return true;
        }
        catch (ArgumentException e)
        {
            error = $"\"{pattern}\" is not a valid regular expression ({e.Message}).";
            return false;
        }
    }

    /// <summary>The rules in the file format above, ready to save or edit.</summary>
    public string ToText()
    {
        var sb = new StringBuilder();
        sb.AppendLine("# History Parser command rules");
        sb.AppendLine("# [commands]: pattern => why it is flagged. These catch commands that erase or tamper with the");
        sb.AppendLine("#   execution records. Plain text matches anywhere (case-insensitive); wrap a pattern in slashes");
        sb.AppendLine("#   for a regular expression, e.g. /fsutil\\s+usn/ => deletes the USN journal");
        sb.AppendLine("#   {start} in a regular expression is where a command begins: the start of the line, after ; & | ( {,");
        sb.AppendLine("#   or handed to a shell (cmd /c, powershell -c, call, start). A rule that starts with it matches a");
        sb.AppendLine("#   command that is run, not one that only names the record (a search, a path that was opened).");
        sb.AppendLine();
        sb.AppendLine("[commands]");
        foreach (var c in Commands) sb.AppendLine(CommandLine(c));
        return sb.ToString();
    }

    public static string CommandLine(CommandRule c) => $"{c.Pattern} => {c.Meaning}";

    public static KeywordLists LoadOrDefault(string path)
    {
        try
        {
            return File.Exists(path) ? Parse(File.ReadAllText(path)) : Default();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException) { return Default(); }
    }
}
