using HistoryParser.Core.Analysis;
using HistoryParser.Core.Collectors;
using HistoryParser.Core.Export;
using HistoryParser.Core.Models;
using HistoryParser.Core.Util;
using RegistryHive = HistoryParser.Core.Parsers.RegistryHive;

namespace HistoryParser.Core.Tests;

public class SourceListTests
{
    /// <summary>A real library: this test's own, which nobody signed.</summary>
    static byte[] Library() => File.ReadAllBytes(typeof(SourceListTests).Assembly.Location);
    static string SignedByMicrosoft => Path.Combine(Environment.SystemDirectory, "ntdll.dll");

    static ScanContext Scan(string test, params string[] files)
    {
        var now = DateTime.UtcNow;
        string pf = Scratch.File(test + "-pf", "LOADER.EXE-12345678.pf", PrefetchParserTests.BuildV30("LOADER.EXE", 7, [now.AddMinutes(-5), now.AddHours(-2)], files));
        File.SetLastWriteTimeUtc(pf, now);
        var ctx = new ScanContext(new ScanOptions(), PathNormalizer.ForThisMachine(), now, now.AddHours(-3));
        new PrefetchCollector { Folder = Path.GetDirectoryName(pf)! }.Collect(ctx, default);
        return ctx;
    }

    [Fact]
    public void A_library_renamed_to_txt_is_found_whatever_program_opened_it()
    {
        string hidden = Scratch.File("src-disguise", "notes.txt", Library()), real = Scratch.File("src-disguise", "readme.txt", "just text, long enough to be looked at as a file with a header........"u8.ToArray());
        var ctx = Scan("src-disguise", hidden, real);

        var record = Assert.Single(ctx.SourceRecords);
        Assert.Equal(2, record.Files.Count);
        Assert.Equal(2, record.Runs.Count);
        Assert.Equal(7, record.RunCount);
        Assert.Equal(hidden, Assert.Single(record.Disguised), ignoreCase: true);
        var finding = Assert.Single(ctx.Findings, f => f.Title.StartsWith("Program code in a"));
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains(ctx.Evidence, e => e.Path.Equals(hidden, StringComparison.OrdinalIgnoreCase) && e.ActualType == FileType.Dll);
    }

    [Fact]
    public void Code_in_a_dat_file_is_marked_in_the_record_but_is_not_a_finding()
    {
        string data = Scratch.File("src-dat", "module.dat", Library());
        var ctx = Scan("src-dat", data);
        Assert.Single(Assert.Single(ctx.SourceRecords).Disguised);
        Assert.DoesNotContain(ctx.Findings, f => f.Title.StartsWith("Program code in a"));
    }

    [Fact]
    public void A_signed_library_and_normal_code_names_are_left_alone()
    {
        string signed = Scratch.File("src-ok", "signed.txt", File.ReadAllBytes(SignedByMicrosoft));
        Assert.True(SourceLists.IsProgram(signed));
        Assert.False(SourceLists.IsDisguised(signed));
        Assert.False(SourceLists.IsDisguised(Scratch.File("src-ok", "addon.node", Library())));
        Assert.False(SourceLists.IsDisguised(Path.Combine(Path.GetTempPath(), "not-there.txt")));
    }

    [Fact]
    public void Amcache_drivers_are_read_with_their_path_and_hash()
    {
        const string sha1 = "0123456789abcdef0123456789abcdef01234567";
        var file = AppHive.Make("amcache-drivers", root =>
        {
            using var key = root.CreateSubKey(@"Root\InventoryDriverBinary\c:/users/bob/downloads/mapper.sys");
            key.SetValue("DriverCompany", "Example Ltd");
            key.SetValue("DriverId", "0000" + sha1);
            key.SetValue("Service", "mapper");
        });
        var driver = Assert.Single(SourceLists.AmcacheDrivers(new RegistryHive(file), p => p));
        Assert.Equal(@"c:\users\bob\downloads\mapper.sys", driver.Path);
        Assert.Equal((sha1, "Example Ltd", "mapper", true), (driver.Sha1, driver.Publisher, driver.Record, driver.IsDriver));
        Assert.NotNull(driver.TimeUtc);
    }

    static ScanResult Result(params SourceRecord[] records) => new()
    {
        Machine = new MachineInfo { ComputerName = "BOBPC", UserName = @"BOBPC\bobby", BootTimeUtc = DateTime.UtcNow.AddHours(-1) }, StartedUtc = DateTime.UtcNow, FinishedUtc = DateTime.UtcNow,
        Files = [], Findings = [], Checks = [], Sources = [], ClockChanges = [], MemoryHits = [], Timeline = [], SourceRecords = [.. records],
    };

    [Fact]
    public void A_shared_report_has_no_names_in_the_source_lists()
    {
        var clean = Assert.Single(Redactor.Redact(Result(new SourceRecord
        {
            Source = EvidenceSource.Bam, Path = @"C:\Users\bobby\a.exe", User = @"BOBPC\bobby", Files = [@"C:\Users\bobby\b.dll"], Disguised = [@"C:\Users\other\c.txt"],
        })).SourceRecords);
        string all = string.Join("|", [clean.Path, clean.User, .. clean.Files, .. clean.Disguised]);
        Assert.DoesNotContain("bobby", all);
        Assert.DoesNotContain("other", all);
    }

    [Fact]
    public void A_period_cuts_the_source_lists_and_keeps_undated_records()
    {
        var now = DateTime.UtcNow;
        SourceRecord At(string path, DateTime? time) => new() { Source = EvidenceSource.Bam, Path = path, TimeUtc = time };
        var cut = Scanner.Trim(Result(At("new", now.AddMinutes(-5)), At("old", now.AddDays(-3)), At("undated", null)), TimeWindow.ThisBoot);
        Assert.Equal(["new", "undated"], cut.SourceRecords.Select(r => r.Path));
    }
}
