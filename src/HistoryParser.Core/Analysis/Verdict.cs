using System.Text.RegularExpressions;
using HistoryParser.Core.Models;

namespace HistoryParser.Core.Analysis;

/// <summary>
/// The level a finding is shown at. Flagged: it shows that the records were cleared, stopped, faked or gone round, or
/// that something ran in a way that has no everyday reason, and it belongs to this session or is true of the PC now.
/// Listed: it has everyday reasons too, or it is older than this session; a question to ask, not a result.
/// Background: kept so nothing is removed, and out of the way.
/// </summary>
public enum Level { Background, Listed, Flagged }

/// <summary>
/// Decides the level of every finding by what it means, never by how unusual the check that raised it found it. A check
/// grades how far from the ordinary something is; a screenshare asks another question: does it show tampering, in the
/// session that is being checked? A file replaced after it ran, a service that restarted and a program deleted after use
/// are unusual and show none of that by themselves, so no grade makes them flagged. A log cleared last month was cleared,
/// but not in the session being checked, so it is listed.
///
/// The level is stored in <see cref="Finding.Severity"/> (Flagged = High, Listed = Medium, Background = Low), so every
/// list, count and sort follows it; the check's own grade is kept in <see cref="Finding.Grade"/>, which makes judging
/// repeatable: a report opened later is judged again from the same grade.
/// </summary>
public static class Verdict
{
    /// <summary>
    /// Setting: true of the PC now, flagged whenever it was set. Event: something done to the records or a run with no
    /// everyday reason, flagged when it happened in this session. Lead: has everyday reasons, so listed. Graded: an event
    /// only at the check's highest grade, otherwise a lead.
    /// </summary>
    enum Means { Setting, Event, Graded, Lead }

    static readonly (Regex Title, Means Means)[] Table = Build(
        // ---- has everyday reasons, whatever the grade
        (@"^Run recorded after|^Ran, then|^File (replaced|attributes|differs)|launch (is newer|missing)|^BAM (time|key|lists nothing|stopped keeping up)|^Run time is next", Means.Lead),
        (@"^Java agent|^Unsigned (native library|program can)|^Code loaded from a deleted|^Loaded file could not|^Module hidden|^Something attached", Means.Lead),
        (@"^Windows refused to load|^Kernel driver installed|^Driver (loaded|set to load)|^Abusable kernel|blocklist|^Secure Boot", Means.Lead),
        (@"^Program deleted|^Mod removed|program files? (was|were) deleted|^Hard link|^Renamed program|^Claims to be|^Known program|disguised extension|^Run through", Means.Lead),
        (@"^USB drive|^Virtual disk|^Program ran from a removable|^Ran from a network|^Programmable USB|^This PC is a virtual|Remote Desktop", Means.Lead),
        (@"[Dd]efender|antivirus|[Rr]eal-time protection|^Starts with Windows|archiver|^Only Store|^Smart App|Restricted zone|^No PowerShell history|^PowerShell history is saved", Means.Lead),
        (@"^Event log starts recently|^Corrupt prefetch|settings changed recently|^Explorer |was killed$|^Windows shell replaced|^Extra program", Means.Lead),
        (@"^Name matches|^File in a hidden data stream|^Signed with a certificate", Means.Lead),
        // Counted on one PC only (written once as Windows starts, not again in five days): a lead until more PCs are counted.
        (@"^Prefetch settings written after", Means.Lead),
        // ---- how the PC is set now
        (@"^Prefetch (disabled|switched off|file frozen)|^FileInfo filter|^Event log (disabled|shrunk|session switched off|file locked)|^Event logging switched off", Means.Setting),
        (@" policy set \(|^\.NET usage logging|^PowerShell history turned off|^Amcache missing|^Recent-file history switched off", Means.Setting),
        (@" is blocked \(|^Drives hidden|^Programs blocked|^Settings pages hidden|certificates blocked|text is invisible|disabled in Device Manager|^Copy of the IFEO", Means.Setting),
        (@"^BAM permissions changed|^BAM's records key is gone", Means.Setting),
        // ---- done to the records
        (@"^Event log cleared|^Events deleted|^Event log service|^BAM entry deleted|^USN journal|^Recent items cleared|s wiped$", Means.Event),
        (@"^Registry key time was set", Means.Event),
        (@"^\.?[\w ]+ deleted$|^Prefetch file (deleted|is older)|clock|^Timestamp in the future|^Journal records dated|service stopped$|start type changed$|restarted after boot$|reloaded after boot$|suspended threads$", Means.Graded));

    static (Regex, Means)[] Build(params (string Title, Means Means)[] rows) =>
        rows.Select(r => (new Regex(r.Title, RegexOptions.CultureInvariant | RegexOptions.Compiled), r.Means)).ToArray();

    // Windows components that only ever run from the Windows folder. Others (find, sort, curl, tar) come with Git and many programs.
    static readonly Regex CoreName = new(
        @": (svchost|csrss|lsass|winlogon|services|smss|dwm|explorer|conhost|RuntimeBroker|taskhostw|dllhost|spoolsv|sihost|ctfmon|fontdrvhost|wininit|audiodg|SearchIndexer|taskmgr)\.exe$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    // PowerShell writes and deletes one of these at every start, to see whether scripts are restricted.
    static readonly Regex PolicyTest = new(@"\\__PSScriptPolicyTest_[a-z0-9]{8}\.[a-z0-9]{3}\.psm?1$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    // Parts of a Python program or a compiler, unpacked and removed at each use. Not something that is started by itself.
    static readonly Regex Part = new(@"\.(py|pyd|pyc)$|\\VBCSCompiler\\AnalyzerAssemblyLoader\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    static readonly KeywordLists DefaultRules = KeywordLists.Default();

    /// <summary>The level of a finding in a scan whose session began at <paramref name="bootUtc"/>.</summary>
    public static Level Judge(Finding f, DateTime bootUtc, DateTime nowUtc)
    {
        string t = f.Title;
        var grade = f.Grade ?? f.Severity;

        // A command is an event when it does something to a record. The rule that matched says so itself (a rule that
        // starts where a command begins is graded highest); for a report of a build whose rules also matched a record's
        // name alone, the command is put to this build's rules again. An entry with no time is never flagged: nothing
        // says it belongs to this session.
        if (t.StartsWith("Command that", StringComparison.Ordinal) || t.StartsWith("Suspicious scheduled task", StringComparison.Ordinal))
            return Dated(f, bootUtc, nowUtc, grade == Severity.High || Acts(f.Detail) ? Means.Event : Means.Lead, undated: Level.Listed);
        if (grade <= Severity.Low) return Level.Background;
        if (t.StartsWith("Windows program name", StringComparison.Ordinal))
            return Dated(f, bootUtc, nowUtc, CoreName.IsMatch(t) ? Means.Event : Means.Lead, undated: Level.Flagged);

        Means means = Means.Graded;
        foreach (var row in Table)
            if (row.Title.IsMatch(t)) { means = row.Means; break; }
        if (means == Means.Graded) means = grade == Severity.High ? Means.Event : Means.Lead;
        // A PC that shares its clock with another system, or whose battery is flat, has it corrected in the first minutes.
        if (t.Contains("clock", StringComparison.OrdinalIgnoreCase) && f.TimeUtc is { } c && (c - bootUtc).Duration() < TimeSpan.FromMinutes(10)) means = Means.Lead;

        var level = Dated(f, bootUtc, nowUtc, means, undated: Level.Flagged);
        // Leads with a known ordinary cause that can be told from the file itself: the name PowerShell gives its own test
        // script, and the parts of a Python program. They stay in the list of everything.
        if (level == Level.Listed && f.Path is { } path && (PolicyTest.IsMatch(path) || Part.IsMatch(path)) &&
            (t.StartsWith("Ran, then", StringComparison.Ordinal) || t.StartsWith("Program deleted right before", StringComparison.Ordinal)))
            return Level.Background;
        return level;
    }

    static Level Dated(Finding f, DateTime boot, DateTime now, Means means, Level undated)
    {
        if (means == Means.Setting) return Level.Flagged;
        // No time of its own, but no later than a moment before this session began: it is not of this session.
        DateTime? before = f.TimeUtc == null && f.NotAfterUtc is { } latest && latest < boot ? latest : null;
        if (means == Means.Event)
            return (f.TimeUtc ?? before) is { } t
                ? t >= boot ? Level.Flagged : now - t < TimeSpan.FromDays(30) ? Level.Listed : Level.Background
                : undated;
        return (f.TimeUtc is { } at && at < boot) || before != null ? Level.Background : Level.Listed;
    }

    /// <summary>Whether the command quoted in a finding is one this build's own rules flag: a command that does something to a record.</summary>
    internal static bool Acts(string detail)
    {
        int from = detail.IndexOf(": \"", StringComparison.Ordinal), to = detail.LastIndexOf('"');
        string command = from >= 0 && to > from + 3 ? detail[(from + 3)..to]
            : detail.IndexOf(") runs: ", StringComparison.Ordinal) is var r and > 0 ? detail[(r + 8)..] : detail;
        // A long command is quoted from a little before the part that matched, behind an ellipsis.
        return DefaultRules.Classify(command.TrimStart('…').Trim()) != null;
    }

    // ---- applying it ---------------------------------------------------------------------------------------------

    /// <summary>How a level is stored: every list, count and sort already goes by <see cref="Finding.Severity"/>.</summary>
    public static Severity Stored(Level level) => level switch { Level.Flagged => Severity.High, Level.Listed => Severity.Medium, _ => Severity.Low };

    /// <summary>The level a stored severity stands for; null for this suite's own traces, which have none.</summary>
    public static Level? Of(Severity severity) => severity switch
    {
        Severity.High => Level.Flagged, Severity.Medium => Level.Listed, Severity.Low => Level.Background, _ => null,
    };

    /// <summary>The word shown for a stored severity.</summary>
    public static string Name(Severity severity) => Of(severity) switch
    {
        Level.Flagged => "Flagged", Level.Listed => "Listed", Level.Background => "Background", _ => "Own trace",
    };

    public static string Name(Severity? severity) => severity is { } s ? Name(s) : "";

    /// <summary>The finding at its level. This suite's own traces are left as they are.</summary>
    public static Finding Apply(Finding f, DateTime bootUtc, DateTime nowUtc)
    {
        if (f.ByThisTool || (f.Grade ?? f.Severity) == Severity.Info) return f;
        var grade = f.Grade ?? f.Severity;
        var shown = Stored(Judge(f, bootUtc, nowUtc));
        return f.Grade == grade && f.Severity == shown ? f : f with { Grade = grade, Severity = shown };
    }

    /// <summary>Every finding of a scan, and of each of its files, at its level.</summary>
    public static void Apply(ScanResult r)
    {
        DateTime boot = r.Machine.BootTimeUtc, now = r.StartedUtc;
        Apply(r.Findings, boot, now);
        foreach (var file in r.Files) Apply(file.Findings, boot, now);
        r.Findings.Sort(Order);
    }

    public static void Apply(List<Finding> findings, DateTime bootUtc, DateTime nowUtc)
    {
        for (int i = 0; i < findings.Count; i++) findings[i] = Apply(findings[i], bootUtc, nowUtc);
    }

    /// <summary>Strongest level first, then newest first.</summary>
    public static int Order(Finding a, Finding b) =>
        b.Severity.CompareTo(a.Severity) is var level and not 0 ? level : (b.TimeUtc ?? DateTime.MinValue).CompareTo(a.TimeUtc ?? DateTime.MinValue);
}
