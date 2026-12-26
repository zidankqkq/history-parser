using HistoryParser.Core.Analysis;
using HistoryParser.Core.Bypass;
using HistoryParser.Core.Collectors;
using HistoryParser.Core.Models;

namespace HistoryParser.Core.Tests;

/// <summary>
/// A finding's level comes from what it means for the session being checked, a command is flagged for what it does and
/// not for what it names, and a record with no time is never put inside a session it cannot be shown to belong to.
/// </summary>
public class VerdictTests
{
    static readonly DateTime Boot = new(2026, 12, 25, 8, 0, 0, DateTimeKind.Utc);
    static readonly DateTime Now = Boot.AddHours(6);

    static Finding F(string title, Severity grade, DateTime? time = null, string detail = "", string? path = null, DateTime? notAfter = null) => new()
    {
        Severity = grade, Category = FindingCategory.AntiForensics, Title = title, Detail = detail, Path = path, TimeUtc = time, NotAfterUtc = notAfter,
    };

    static Level Judge(Finding f) => Verdict.Judge(f, Boot, Now);

    // ---- levels ------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("Prefetch disabled")]
    [InlineData("Event log disabled: Microsoft-Windows-PowerShell/Operational")]
    [InlineData("PowerShell history turned off (bob)")]
    [InlineData("BAM permissions changed")]
    [InlineData("Amcache missing")]
    public void A_setting_that_stops_recording_is_flagged_whenever_it_was_set(string title)
    {
        Assert.Equal(Level.Flagged, Judge(F(title, Severity.High)));
        Assert.Equal(Level.Flagged, Judge(F(title, Severity.High, Boot.AddDays(-200))));
    }

    [Fact]
    public void Something_done_to_the_records_is_flagged_only_in_this_session()
    {
        Assert.Equal(Level.Flagged, Judge(F("Event log cleared: System", Severity.High, Boot.AddHours(1))));
        Assert.Equal(Level.Listed, Judge(F("Event log cleared: System", Severity.High, Boot.AddDays(-3))));
        Assert.Equal(Level.Background, Judge(F("Event log cleared: System", Severity.High, Boot.AddDays(-60))));
    }

    [Theory]
    [InlineData("Ran, then deleted: tool.exe")]
    [InlineData("File replaced after it ran: mod.jar")]
    [InlineData("Java agent in javaw.exe (pid 4) that is not on its command line")]
    [InlineData("Code loaded from a deleted file in javaw.exe")]
    [InlineData("BAM stopped keeping up with Prefetch")]
    [InlineData("PowerShell history is saved to another file (bob)")]
    [InlineData("File in a hidden data stream was opened")]
    public void What_has_everyday_reasons_is_listed_whatever_its_grade(string title)
    {
        Assert.Equal(Level.Listed, Judge(F(title, Severity.High, Boot.AddHours(1))));
        Assert.Equal(Level.Listed, Judge(F(title, Severity.Medium)));
        // From before this session it is not a question about this session.
        Assert.Equal(Level.Background, Judge(F(title, Severity.High, Boot.AddDays(-2))));
    }

    [Fact]
    public void A_check_that_grades_itself_is_an_event_only_at_its_highest_grade()
    {
        Assert.Equal(Level.Flagged, Judge(F("SysMain service stopped", Severity.High, Boot.AddHours(2))));
        Assert.Equal(Level.Listed, Judge(F("DPS restarted after boot", Severity.Medium, Boot.AddHours(2))));
        Assert.Equal(Level.Background, Judge(F("DPS restarted after boot", Severity.Low, Boot.AddHours(2))));
    }

    [Fact]
    public void A_clock_correction_in_the_first_minutes_after_boot_is_listed()
    {
        Assert.Equal(Level.Listed, Judge(F("System clock changed", Severity.High, Boot.AddMinutes(3))));
        Assert.Equal(Level.Flagged, Judge(F("System clock changed", Severity.High, Boot.AddHours(3))));
    }

    [Fact]
    public void A_windows_component_name_on_another_file_is_flagged_and_a_common_tool_name_is_listed()
    {
        Assert.Equal(Level.Flagged, Judge(F(@"Windows program name outside Windows: svchost.exe", Severity.High, Boot.AddHours(1))));
        Assert.Equal(Level.Listed, Judge(F(@"Windows program name outside Windows: find.exe", Severity.High, Boot.AddHours(1))));
    }

    [Fact]
    public void Judging_twice_gives_the_same_level_and_keeps_the_grade()
    {
        var once = Verdict.Apply(F("Ran, then deleted: tool.exe", Severity.High, Boot.AddHours(1)), Boot, Now);
        Assert.Equal(Severity.Medium, once.Severity);
        Assert.Equal(Severity.High, once.Grade);
        var twice = Verdict.Apply(once, Boot, Now);
        Assert.Equal(once, twice);
        // Read on another day, the same finding is judged from the same grade: now older than the session.
        var later = Verdict.Apply(once, Boot.AddDays(2), Now.AddDays(2));
        Assert.Equal(Severity.Low, later.Severity);
        Assert.Equal(Severity.High, later.Grade);
    }

    [Fact]
    public void This_suites_own_traces_are_left_as_they_are()
    {
        var own = F("Event log cleared: System", Severity.Info, Boot.AddHours(1)) with { ByThisTool = true };
        Assert.Same(own, Verdict.Apply(own, Boot, Now));
    }

    [Fact]
    public void A_python_part_that_ran_and_was_removed_is_background()
    {
        Assert.Equal(Level.Background, Judge(F("Ran, then deleted: _ssl.pyd", Severity.Medium, Boot.AddHours(1), path: @"C:\Users\bob\AppData\Local\Temp\_MEI1\_ssl.pyd")));
        Assert.Equal(Level.Listed, Judge(F("Ran, then deleted: tool.exe", Severity.Medium, Boot.AddHours(1), path: @"C:\Users\bob\Downloads\tool.exe")));
    }

    // ---- commands ----------------------------------------------------------------------------------------------

    [Theory]
    // Does something to a record.
    [InlineData("fsutil usn deletejournal /d c:", "deletes the USN journal")]
    [InlineData(@"C:\Windows\System32\fsutil.exe usn deletejournal /d c:", "deletes the USN journal")]
    [InlineData(@"cmd /c fsutil usn deletejournal /d c:", "deletes the USN journal")]
    [InlineData("cd c:\\ & wevtutil cl Security", "clears an event log")]
    [InlineData("Clear-EventLog -LogName System", "clears an event log")]
    [InlineData(@"del /q C:\Windows\Prefetch\*.pf", "deletes Prefetch files")]
    [InlineData(@"Remove-Item $env:windir\Prefetch\JAVAW.EXE-1A2B3C4D.pf", "deletes Prefetch files")]
    [InlineData(@"attrib +h +s C:\Windows\Prefetch\JAVAW.EXE-1A2B3C4D.pf", "moves, hides or locks Prefetch files")]
    [InlineData(@"icacls C:\Windows\Prefetch /deny Everyone:(W)", "moves, hides or locks Prefetch files")]
    [InlineData("net stop sysmain", "stops or reconfigures a forensic service")]
    [InlineData("sc config DPS start= disabled", "stops or reconfigures a forensic service")]
    [InlineData("Stop-Service -Name PcaSvc -Force", "stops or reconfigures a forensic service")]
    [InlineData(@"reg delete HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings /f", "deletes or changes execution records in the registry")]
    [InlineData(@"reg add ""HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"" /v EnablePrefetcher /t REG_DWORD /d 0 /f", "deletes or changes execution records in the registry")]
    [InlineData(@"Remove-Item (Get-PSReadLineOption).HistorySavePath", "erases shell history")]
    [InlineData("Set-PSReadLineOption -HistorySaveStyle SaveNothing", "turns off or moves shell history")]
    [InlineData("date 01-01-2026", "changes the system clock")]
    [InlineData("vssadmin delete shadows /all /quiet", "wipes data")]
    public void A_command_that_does_something_to_a_record_is_flagged(string command, string meaning) =>
        Assert.Equal(meaning, KeywordLists.Default().Classify(command));

    [Theory]
    // Names a record, and does nothing to it: what a search, an opened folder or a look at a setting leaves behind.
    [InlineData("prefetch")]
    [InlineData(@"C:\Windows\Prefetch")]
    [InlineData(@"cd C:\Windows\Prefetch")]
    [InlineData(@"dir C:\Windows\Prefetch\*.pf")]
    [InlineData(@"explorer C:\Windows\Prefetch")]
    [InlineData(@"Get-ChildItem C:\Windows\Prefetch | Sort-Object LastWriteTime")]
    [InlineData(@"reg query HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings")]
    [InlineData(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings")]
    [InlineData("sc query sysmain")]
    [InlineData("Get-Service dps, pcasvc, sysmain")]
    [InlineData("net start sysmain")]
    [InlineData("fsutil usn queryjournal c:")]
    [InlineData("wevtutil qe System /c:5")]
    [InlineData("Get-EventLog -LogName System -Newest 20")]
    [InlineData("timedate.cpl")]
    [InlineData("how to delete the usn journal with fsutil usn deletejournal")]
    [InlineData("echo wevtutil cl System")]
    [InlineData("Get-Date")]
    [InlineData("time /t")]
    [InlineData("date /t")]
    [InlineData("Get-Content (Get-PSReadLineOption).HistorySavePath")]
    [InlineData(@"del C:\Users\bob\Downloads\prefetch-notes.txt")]
    public void A_command_that_only_names_a_record_is_not_flagged(string command) =>
        Assert.Null(KeywordLists.Default().Classify(command));

    [Theory]
    // A quoted string that is only text: a pattern, a list of things to look for, a line written to a file.
    [InlineData(@"'clears an event log'          = 'wevtutil(\.exe)?\s+(cl|clear-log)\b|Clear-EventLog|Remove-EventLog'")]
    [InlineData("$patterns = @(\"wevtutil cl\", \"; fsutil usn deletejournal /d c:\")")]
    [InlineData("\"wevtutil cl System\" | Out-File notes.txt")]
    [InlineData("Select-String -Path log.txt -Pattern '; wevtutil cl System'")]
    [InlineData("if ($line -match '(^|;)\\s*Clear-EventLog') { $hits++ }")]
    [InlineData("Write-Host \"to wipe it: | Remove-Item C:\\Windows\\Prefetch\\*.pf\"")]
    public void A_command_that_is_only_quoted_as_text_is_not_flagged(string line) =>
        Assert.Null(KeywordLists.Default().Classify(line));

    [Theory]
    // A quoted string that is run, a quoted program, and quotes that are not around the command.
    [InlineData("cmd /c \"wevtutil cl System\"", "clears an event log")]
    [InlineData("powershell -NoProfile -Command \"& { wevtutil cl System }\"", "clears an event log")]
    [InlineData("Start-Process cmd -ArgumentList \"/c wevtutil cl System\" -Verb RunAs", "clears an event log")]
    [InlineData("Start-Process powershell -ArgumentList '-NoProfile -Command wevtutil cl System'", "clears an event log")]
    [InlineData("iex \"wevtutil cl System\"", "clears an event log")]
    [InlineData("schtasks /create /tn x /tr \"cmd /c wevtutil cl System\" /sc onlogon", "clears an event log")]
    [InlineData("\"C:\\Tools\\sdelete64.exe\" -p 3 C:\\Users\\bob\\file.bin", "wipes data")]
    [InlineData("Write-Host \"it's done\"; wevtutil cl System", "clears an event log")]
    [InlineData("echo it's done & wevtutil cl System", "clears an event log")]
    [InlineData("Write-Host 'clearing'; Clear-EventLog -LogName 'System'", "clears an event log")]
    [InlineData("Get-EventLog -List | ForEach-Object { Clear-EventLog $_.Log }", "clears an event log")]
    public void A_command_that_is_run_is_flagged_with_quotes_around_it_or_near_it(string line, string meaning) =>
        Assert.Equal(meaning, KeywordLists.Default().Classify(line));

    [Fact]
    public void In_a_script_each_line_is_read_by_its_own_quotes()
    {
        string script = "$note = 'things to look for'\nWrite-Host \"checking\"\nwevtutil cl Security\n$rule = 'fsutil usn deletejournal'\n";
        var hit = KeywordLists.Default().ClassifyAt(script);
        Assert.Equal("clears an event log", hit?.Meaning);
        // And a script that only holds the words holds no action.
        Assert.Null(KeywordLists.Default().Classify("$rules = @{\n  'journal' = '; fsutil usn deletejournal /d c:'\n  'logs' = '| wevtutil cl System'\n}\n"));
    }

    [Fact]
    public void Every_default_rule_begins_where_a_command_begins()
    {
        Assert.All(KeywordLists.Default().Commands, rule => Assert.True(rule.Acts, rule.Pattern));
        // A custom rule written as plain text matches anywhere, and says so by not counting as an action.
        Assert.False(CommandRule.Create("bypass.bat", "runs a bypass").Acts);
        Assert.True(CommandRule.Create(@"/{start}bypass\.bat/", "runs a bypass").Acts);
    }

    [Fact]
    public void The_start_mark_survives_a_save_and_load()
    {
        var reloaded = KeywordLists.Parse(KeywordLists.Default().ToText());
        Assert.All(reloaded.Commands, rule => Assert.True(rule.Acts, rule.Pattern));
        Assert.Null(reloaded.Classify(@"cd C:\Windows\Prefetch"));
        Assert.Equal("deletes Prefetch files", reloaded.Classify(@"del C:\Windows\Prefetch\*.pf"));
    }

    const string Quoted = "PowerShell history (bob): \"fsutil usn deletejournal /d c:\".";

    [Fact]
    public void A_command_with_a_time_in_this_session_is_flagged()
    {
        Assert.Equal(Level.Flagged, Judge(F("Command that deletes the USN journal", Severity.High, Boot.AddHours(1), Quoted)));
        Assert.Equal(Level.Listed, Judge(F("Command that deletes the USN journal", Severity.High, Boot.AddDays(-2), Quoted)));
    }

    [Fact]
    public void A_command_with_no_time_is_listed_and_never_flagged()
    {
        // Nothing says when it was typed.
        Assert.Equal(Level.Listed, Judge(F("Command that deletes the USN journal", Severity.High, detail: Quoted)));
        // The history it is in was written in this session; the line itself may be months old.
        Assert.Equal(Level.Listed, Judge(F("Command that deletes the USN journal", Severity.High, detail: Quoted, notAfter: Boot.AddHours(2))));
        // The history was last written before this session, so the line is older than the session.
        Assert.Equal(Level.Listed, Judge(F("Command that deletes the USN journal", Severity.High, detail: Quoted, notAfter: Boot.AddDays(-2))));
        Assert.Equal(Level.Background, Judge(F("Command that deletes the USN journal", Severity.High, detail: Quoted, notAfter: Boot.AddDays(-90))));
    }

    [Fact]
    public void A_report_from_a_build_that_flagged_names_is_judged_by_these_rules()
    {
        // The older build's rule matched the word alone; this build's rules do not, so it is a lead and not an event.
        var named = F("Command that touches Prefetch", Severity.Medium, Boot.AddHours(1), "Run box (bob): \"C:\\Windows\\Prefetch\".");
        Assert.Equal(Level.Listed, Judge(named));
        // The same older grade on a command that does act is an event.
        var acted = F("Command that touches Prefetch", Severity.Medium, Boot.AddHours(1), "PowerShell history (bob): \"del C:\\Windows\\Prefetch\\*.pf\".");
        Assert.Equal(Level.Flagged, Judge(acted));
    }

    // ---- records with no time and the period -------------------------------------------------------------------

    [Fact]
    public void An_undated_finding_that_cannot_be_later_than_the_period_is_outside_it()
    {
        var since = Boot;
        Assert.True(TimeWindows.Keep(F("Command that deletes the USN journal", Severity.High, detail: Quoted), since));
        Assert.True(TimeWindows.Keep(F("Command that deletes the USN journal", Severity.High, detail: Quoted, notAfter: Boot.AddHours(1)), since));
        Assert.False(TimeWindows.Keep(F("Command that deletes the USN journal", Severity.High, detail: Quoted, notAfter: Boot.AddDays(-1)), since));
    }

    [Fact]
    public void An_undated_command_is_kept_unless_its_history_was_last_written_before_the_period()
    {
        static CommandEntry C(DateTime? time, DateTime? notAfter) => new() { Group = "PowerShell", Source = "PSReadLine", Command = "x", TimeUtc = time, NotAfterUtc = notAfter };
        Assert.True(TimeWindows.Keep(C(null, null), Boot));
        Assert.True(TimeWindows.Keep(C(null, Boot.AddMinutes(5)), Boot));
        Assert.False(TimeWindows.Keep(C(null, Boot.AddDays(-1)), Boot));
        Assert.True(TimeWindows.Keep(C(Boot.AddMinutes(1), null), Boot));
        Assert.False(TimeWindows.Keep(C(Boot.AddMinutes(-1), null), Boot));
    }

    [Fact]
    public void A_file_with_no_date_stays_in_every_period()
    {
        var undated = new FileRecord { Path = @"C:\Users\bob\tool.exe", Name = "tool.exe", Type = FileType.Exe };
        var old = new FileRecord { Path = @"C:\Users\bob\old.exe", Name = "old.exe", Type = FileType.Exe, LastActivityUtc = Boot.AddDays(-3) };
        var recent = new FileRecord { Path = @"C:\Users\bob\new.exe", Name = "new.exe", Type = FileType.Exe, LastActivityUtc = Boot.AddHours(1) };
        Assert.True(Scanner.InPeriod(undated, Boot));
        Assert.False(Scanner.InPeriod(old, Boot));
        Assert.True(Scanner.InPeriod(recent, Boot));
    }

    // ---- the running game --------------------------------------------------------------------------------------

    static readonly Dictionary<string, string> NoOptions = new(StringComparer.OrdinalIgnoreCase) { ["PATH"] = @"C:\Windows" };

    [Fact]
    public void An_agent_named_in_the_environment_is_found_and_says_where()
    {
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["JAVA_TOOL_OPTIONS"] = @"-javaagent:C:\Users\bob\helper.jar=x -Xmx2G" };
        var (agents, looked, complete) = ArgumentAudit.AgentsNamedElsewhere("javaw.exe -Xmx4G net.minecraft.client.main.Main", env);
        Assert.Single(agents);
        Assert.Contains("JAVA_TOOL_OPTIONS", agents[0]);
        Assert.Contains("helper.jar", agents[0]);
        Assert.True(complete);
        Assert.NotEmpty(looked);
    }

    [Fact]
    public void No_agent_anywhere_is_a_complete_answer_only_when_everything_was_read()
    {
        var read = ArgumentAudit.AgentsNamedElsewhere("javaw.exe -Xmx4G net.minecraft.client.main.Main", NoOptions);
        Assert.Empty(read.Agents);
        Assert.True(read.Complete);
        // An environment that could not be read is not an environment with no agent in it.
        var closed = ArgumentAudit.AgentsNamedElsewhere("javaw.exe -Xmx4G net.minecraft.client.main.Main", null);
        Assert.Empty(closed.Agents);
        Assert.False(closed.Complete);
        Assert.Contains(closed.Checked, c => c.Contains("could not be read"));
    }

    [Fact]
    public void An_agent_named_in_an_argument_file_is_found()
    {
        string dir = Path.Combine(Path.GetTempPath(), "hp-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string file = Path.Combine(dir, "launch-options.txt");
            File.WriteAllText(file, "-Xmx2G\n-javaagent:C:\\Users\\bob\\helper.jar\n");
            var (agents, _, complete) = ArgumentAudit.AgentsNamedElsewhere($"javaw.exe @\"{file}\" net.minecraft.client.main.Main", NoOptions);
            Assert.Single(agents);
            Assert.Contains("argument file", agents[0]);
            Assert.True(complete);
            // "@name" that is no file is a word in the game's own arguments, not an argument file that failed to open.
            var word = ArgumentAudit.AgentsNamedElsewhere("javaw.exe net.minecraft.client.main.Main --username @notafile", NoOptions);
            Assert.Empty(word.Agents);
            Assert.True(word.Complete);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Not_found_and_could_not_be_looked_at_are_different_answers()
    {
        string dir = Path.Combine(Path.GetTempPath(), "hp-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string there = Path.Combine(dir, "present.dll");
            File.WriteAllText(there, "x");
            Assert.False(ArgumentAudit.IsGone(there));
            Assert.True(ArgumentAudit.IsGone(Path.Combine(dir, "absent.dll")));
            // The folder itself is gone, on a drive that answers: the file is not there.
            Assert.True(ArgumentAudit.IsGone(Path.Combine(dir, "no-such-folder", "absent.dll")));
        }
        finally { Directory.Delete(dir, true); }
        // A drive that does not answer says nothing about the file.
        string? unused = "ZYXWVUTSRQPONMLKJIHGFED".Select(c => $@"{c}:\").FirstOrDefault(root => !Directory.Exists(root));
        if (unused != null) Assert.Null(ArgumentAudit.IsGone(unused + @"folder\file.dll"));
    }

    // ---- settings read from a script ----------------------------------------------------------------------------

    [Fact]
    public void Powershell_history_is_off_only_when_a_line_sets_it()
    {
        Assert.Equal((null, null), ArtifactAudit.HistorySetting("# Set-PSReadLineOption -HistorySaveStyle SaveNothing would turn history off\nImport-Module posh-git\n"));
        Assert.Equal((null, null), ArtifactAudit.HistorySetting("Write-Host 'history file:' (Get-PSReadLineOption).HistorySavePath\n"));
        var off = ArtifactAudit.HistorySetting("Import-Module posh-git\n  Set-PSReadLineOption -HistorySaveStyle SaveNothing  # quiet\n");
        Assert.Equal("Set-PSReadLineOption -HistorySaveStyle SaveNothing", off.Off);
        Assert.Null(off.Moved);
        var moved = ArtifactAudit.HistorySetting("Set-PSReadLineOption -HistorySavePath D:\\notes\\h.txt\n");
        Assert.Null(moved.Off);
        Assert.NotNull(moved.Moved);
    }

    [Fact]
    public void A_file_in_a_hidden_data_stream_ran_only_when_a_record_says_it_ran()
    {
        static FileRecord Stream(bool ran)
        {
            var r = new FileRecord { Path = @"C:\Users\bob\notes.txt:tool.exe", Name = "notes.txt:tool.exe", Type = FileType.Exe, WasExecutedDirectly = ran };
            TamperAnalysis.PathTricks(r);
            return r;
        }
        Assert.Contains(Stream(ran: true).Findings, f => f.Title == "Ran from a hidden data stream" && f.Severity == Severity.High);
        var opened = Stream(ran: false);
        Assert.DoesNotContain(opened.Findings, f => f.Title == "Ran from a hidden data stream");
        Assert.Contains(opened.Findings, f => f.Title == "File in a hidden data stream was opened" && f.Severity == Severity.Medium);
    }
}
