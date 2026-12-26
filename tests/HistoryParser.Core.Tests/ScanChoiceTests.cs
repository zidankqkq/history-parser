using System.Security.AccessControl;
using HistoryParser.Core.Analysis;
using HistoryParser.Core.Bypass;
using HistoryParser.Core.Collectors;
using HistoryParser.Core.Export;
using HistoryParser.Core.Models;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Tests;

public class ScanChoiceTests
{
    static readonly DateTime Now = new(2026, 12, 25, 12, 0, 0, DateTimeKind.Utc), Boot = Now.AddHours(-6);

    [Fact]
    public void Everything_the_scan_reads_is_in_the_list_and_the_list_names_nothing_else()
    {
        var real = Scanner.Collectors().Select(c => c.Name).Concat(BypassScanner.Audits.Select(a => a.Name)).Append(ScanCatalog.GameLogs).ToHashSet();
        Assert.Equal(real.Order(), ScanCatalog.Items.SelectMany(i => i.Readers).ToHashSet().Order());
        Assert.Empty(ScanCatalog.Skip(ScanCatalog.Items.Select(i => i.Label)));
        Assert.DoesNotContain("BAM deleted entries", ScanCatalog.Skip(["BAM"]));
        Assert.Equal(["Prefetch"], ScanCatalog.Labels(ScanCatalog.Skip(ScanCatalog.Items.Select(i => i.Label).Where(l => l != "Prefetch"))));
    }

    [Fact]
    public void A_source_left_out_is_not_read_and_the_result_says_so()
    {
        var result = Scanner.Run(new ScanOptions { InspectFiles = false, Skip = ScanCatalog.Skip(["MuiCache", "Recycle Bin"]) });
        Assert.Equal(["MuiCache", "Recycle Bin"], result.Sources.Select(s => s.Name).Order());
        Assert.Contains("Prefetch", result.NotScanned);
        Assert.DoesNotContain("MuiCache", result.NotScanned);
        Assert.Equal(result.NotScanned, Scanner.Trim(result, TimeWindow.Day).NotScanned);
        Assert.Equal(result.NotScanned, Redactor.Redact(result).NotScanned);
        Assert.Contains("Left out of this scan", HtmlExporter.Render(result));
    }

    static FileRecord Program(string name, DateTime? prefetch, DateTime? bam)
    {
        var correlator = new Correlator(Now, TimeSpan.FromMinutes(2), [], []);
        var list = new List<Evidence>();
        string path = $@"D:\apps\{name}.exe";
        if (prefetch is { } p) list.Add(new Evidence { Source = EvidenceSource.Prefetch, Kind = EvidenceKind.Execution, Path = path, TimeUtc = p, Detail = "Last run" });
        if (bam is { } b) list.Add(new Evidence { Source = EvidenceSource.Bam, Kind = EvidenceKind.Execution, Path = path, TimeUtc = b, Detail = "Last execution" });
        return Assert.Single(correlator.Build(list));
    }

    [Fact]
    public void Bam_behind_prefetch_for_most_programs_is_one_strong_finding()
    {
        var files = Enumerable.Range(0, 5).Select(i => Program($"p{i}", Now.AddMinutes(-30 - i), Now.AddHours(-5))).ToList();
        var r = BamFreshness.Compare(files, [], Boot, Now);
        Assert.Equal((5, 5, Severity.High), (r.Compared, r.Stale.Count, r.Severity));
        // One still running has not ended, so BAM has nothing to update yet.
        Assert.Equal(4, BamFreshness.Compare(files, ["p0.exe"], Boot, Now).Compared);
    }

    [Fact]
    public void Programs_bam_never_lists_are_not_held_against_it()
    {
        // The proportions of a real, clean PC: 153 without an entry, 16 with one that is up to date.
        var files = Enumerable.Range(0, 153).Select(i => Program($"n{i}", Now.AddHours(-1), null))
            .Concat(Enumerable.Range(0, 16).Select(i => Program($"y{i}", Now.AddHours(-1), Now.AddMinutes(-50)))).ToList();
        var r = BamFreshness.Compare(files, [], Boot, Now);
        Assert.Equal((16, 0, 169), (r.Compared, r.Stale.Count, r.Ran));
        Assert.Null(r.Severity);
        Assert.Null(BamFreshness.Compare(files.Append(Program("one", Now.AddHours(-1), Now.AddHours(-4))), [], Boot, Now).Severity);
        // No entry at all, for anything, is another matter.
        Assert.Equal(Severity.High, BamFreshness.Compare(files.Take(153), [], Boot, Now).Severity);
    }

    static BamAccess.KeyAccess Key(string name, params BamAccess.Rule[] rules) => new(name, name, rules);
    static readonly BamAccess.Rule System = new(false, "S-1-5-18", RegistryRights.FullControl), Admins = new(false, "S-1-5-32-544", RegistryRights.ReadKey);

    [Fact]
    public void Bam_permissions_are_reported_when_one_key_differs_or_denies()
    {
        Assert.Empty(BamAccess.Judge([Key("root", System, Admins), Key("bob", System, Admins)], true));
        // Without SYSTEM on any key there is nothing to differ from.
        Assert.Empty(BamAccess.Judge([Key("root", Admins), Key("bob", Admins)], true));
        Assert.Contains("denies access", Assert.Single(BamAccess.Judge([Key("root", System), Key("bob", System, new BamAccess.Rule(true, "S-1-1-0", RegistryRights.SetValue))], true)).Problem);
        Assert.Contains("SYSTEM", Assert.Single(BamAccess.Judge([Key("root", System), Key("bob", Admins)], true)).Problem);
        var closed = new BamAccess.KeyAccess("bob", "bob", null);
        Assert.Single(BamAccess.Judge([Key("root", System), closed], true));
        Assert.Empty(BamAccess.Judge([closed], false));
    }

    static ScanContext Prefetch(string folder, params (string File, byte[] Data)[] files)
    {
        string dir = "";
        foreach (var (name, data) in files) dir = Path.GetDirectoryName(Scratch.File(folder, name, data))!;
        var ctx = new ScanContext(new ScanOptions(), PathNormalizer.ForThisMachine(), DateTime.UtcNow, DateTime.UtcNow.AddHours(-3));
        new PrefetchCollector { Folder = dir }.Collect(ctx, default);
        return ctx;
    }

    [Fact]
    public void A_prefetch_file_pasted_over_another_is_found_and_the_right_one_is_named()
    {
        var run = DateTime.UtcNow.AddHours(-1);
        byte[] notepad = PrefetchParserTests.BuildV30("NOTEPAD.EXE", 3, [run], []), other = PrefetchParserTests.BuildV30("LOADER.EXE", 1, [run], []);
        var finding = Assert.Single(Prefetch("pf-pasted", ("NOTEPAD.EXE-11111111.pf", notepad), ("CHEAT.EXE-22222222.pf", notepad)).Findings, f => f.Title.StartsWith("Prefetch record replaced"));
        Assert.Contains("CHEAT.EXE", finding.Title);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.DoesNotContain(Prefetch("pf-own", ("NOTEPAD.EXE-11111111.pf", notepad), ("LOADER.EXE-22222222.pf", other)).Findings, f => f.Title.StartsWith("Prefetch record") || f.Title.StartsWith("Prefetch file copied"));
    }

    [Fact]
    public void A_read_only_event_log_file_is_found()
    {
        string locked = Scratch.PathFor("evtx", "Security.evtx");
        if (File.Exists(locked)) File.SetAttributes(locked, FileAttributes.Normal);
        Scratch.File("evtx", "Security.evtx", [1]);
        Scratch.File("evtx", "System.evtx", [1]);
        var history = Scanner.Run(new ScanOptions { InspectFiles = false, Skip = ScanCatalog.Skip(["MuiCache"]) });
        var ctx = new BypassContext(history, ArgumentRules.Default(), KeywordLists.Default());
        LogAudit.LockedFiles(ctx, Path.GetDirectoryName(locked)!);
        Assert.Empty(ctx.Findings);
        File.SetAttributes(locked, FileAttributes.ReadOnly);
        LogAudit.LockedFiles(ctx, Path.GetDirectoryName(locked)!);
        File.SetAttributes(locked, FileAttributes.Normal);
        Assert.Equal("Event log file locked: Security.evtx", Assert.Single(ctx.Findings).Title);
    }

    [Fact]
    public void A_report_with_a_kind_of_finding_that_no_longer_exists_opens()
    {
        var result = Scanner.Run(new ScanOptions { InspectFiles = false, Skip = ScanCatalog.Skip(["MuiCache"]) });
        result.Findings.Add(new Finding { Severity = Severity.High, Category = FindingCategory.Driver, Title = "kept", Detail = "" });
        string path = Scratch.PathFor("old-report", "old.json");
        JsonExporter.Write(result, path);
        File.WriteAllText(path, File.ReadAllText(path).Replace("\"Category\": \"Driver\"", "\"Category\": \"Keyword\""));
        Assert.Equal(FindingCategory.Other, Assert.Single(JsonExporter.Read(path).Findings, f => f.Title == "kept").Category);
    }

    [Theory]
    [InlineData(@"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe", true)]
    [InlineData(@"C:\Program Files\WindowsApps\Someone.Notepad_1.0.0.0_x64__abcdefgh12345\notepad.exe", false)]
    [InlineData(@"C:\Program Files\Tools\WindowsApps\Microsoft.WindowsNotepad_11.0_x64__8wekyb3d8bbwe\notepad.exe", false)]
    [InlineData(@"C:\Users\bob\WindowsApps\Microsoft.WindowsNotepad_11.0_x64__8wekyb3d8bbwe\notepad.exe", false)]
    public void Only_the_real_store_folder_counts_as_windows_own(string path, bool own) => Assert.Equal(own, TamperAnalysis.InMicrosoftPackage(path));
}
