using HistoryParser.Core.Collectors;

namespace HistoryParser.Core.Tests;

/// <summary>
/// Windows logs event 501 ("a process has deleted a USN journal") for every delete request, including the ones a program
/// sends only to be told when a journal is deleted. The first tests use what a real PC's log held.
/// </summary>
public class JournalDeleteTests
{
    static readonly DateTime Day = new(2026, 11, 18, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>A journal's id is the time it was created.</summary>
    static ulong Id(DateTime createdUtc) => (ulong)createdUtc.ToFileTimeUtc();

    static JournalDeletes.Request Req(DateTime t, string process, ulong journal, string volume = "C:") => new(t, process, volume, journal);

    [Fact]
    public void A_real_event_is_read_as_logged()
    {
        // Copied from Microsoft-Windows-Ntfs/Operational on a Windows 11 PC.
        var data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ProcessName"] = "SearchIndexer.", ["VolumeCorrelationId"] = "{55f2653b-3977-49fd-bf06-bc3e63728e39}",
            ["VolumeNameLength"] = "2", ["VolumeName"] = "C:", ["JournalId"] = "0x1db13d34cf0acb2", ["CurrentUsn"] = "0x0",
        };
        var r = JournalDeletes.Parse(data, Day.AddHours(22));
        Assert.NotNull(r);
        Assert.Equal("SearchIndexer.", r!.Process);
        Assert.Equal("C:", r.Volume);
        Assert.Equal(0x01db13d34cf0acb2UL, r.JournalId);
        Assert.Equal(Day.AddHours(22), r.TimeUtc);
    }

    [Theory]
    [InlineData("", "C:")]
    [InlineData("0x0", "C:")]
    [InlineData("not a number", "C:")]
    [InlineData("0x1db13d34cf0acb2", "")]
    public void An_event_without_a_journal_or_a_drive_is_not_a_request(string journal, string volume)
    {
        var data = new Dictionary<string, string> { ["ProcessName"] = "x.exe", ["VolumeName"] = volume, ["JournalId"] = journal };
        Assert.Null(JournalDeletes.Parse(data, Day));
    }

    [Fact]
    public void Requests_that_name_the_journal_still_there_are_not_deletions()
    {
        // That PC: the search indexer sent one about once a day for ten weeks, and the journal was never deleted.
        const ulong current = 0x01db13d34cf0acb2UL;
        var requests = Enumerable.Range(0, 25).Select(i => Req(Day.AddDays(-i * 3).AddHours(1), "SearchIndexer.", current)).ToList();
        Assert.Empty(JournalDeletes.Deletions(requests, "C:", current));
    }

    // ---- a real deletion ----------------------------------------------------------------------------------
    // The records that same PC logged when its journal was deleted with fsutil on 2026-11-29: times, process ids,
    // journal ids and the journal's position, copied from Microsoft-Windows-Ntfs/Operational.

    const ulong RealOld = 0x01db13d34cf0acb2UL, RealNew = 0x01dd8043d7d027b2UL;
    static readonly DateTime RealSecond = new(2026, 11, 29, 20, 54, 25, DateTimeKind.Utc);

    static JournalDeletes.Request[] RealRecords() =>
    [
        new(new DateTime(2026, 11, 22, 21, 0, 15, DateTimeKind.Utc), "SearchIndexer.", "C:", RealOld, 13620),
        new(new DateTime(2026, 11, 25, 1, 40, 12, DateTimeKind.Utc), "SearchIndexer.", "C:", RealOld, 6300),
        new(RealSecond.AddTicks(6860494), "fsutil.exe", "C:", RealOld, 6116, 0xed3bc1618),
        new(RealSecond.AddTicks(6866371), "System", "C:", RealOld, JournalDeletes.SystemPid),
        new(new DateTime(2026, 11, 30, 12, 11, 12, DateTimeKind.Utc), "SearchIndexer.", "C:", RealNew, 6224),
    ];

    [Fact]
    public void A_real_deletion_names_the_program_that_asked_not_the_System_process_that_carried_it_out()
    {
        var d = Assert.Single(JournalDeletes.Deletions(RealRecords(), "C:", RealNew));
        Assert.Equal("fsutil.exe", d.Request.Process);
        Assert.Equal(6116, d.Request.Pid);
        Assert.Equal(0xed3bc1618UL, d.Request.CurrentUsn);
        Assert.Equal(RealNew, d.NextJournalId);
        Assert.Equal(new DateTime(2024, 10, 1), d.DeletedCreatedUtc!.Value.Date);
        // The journal that replaced it was created 10.6 seconds after the request.
        Assert.InRange((d.NextCreatedUtc!.Value - d.Request.TimeUtc).TotalSeconds, 10.5, 10.7);
        var (title, detail) = UsnJournalCollector.DeletionFinding("C:", d, system: true);
        Assert.Equal("USN journal on C: deleted by fsutil.exe", title);
        Assert.Contains("11 s later", detail);
    }

    [Fact]
    public void Before_that_deletion_the_same_records_showed_none()
    {
        var before = RealRecords().Where(r => r.TimeUtc < RealSecond).ToList();
        Assert.Empty(JournalDeletes.Deletions(before, "C:", RealOld));
    }

    [Fact]
    public void A_program_named_System_is_not_the_System_process()
    {
        // Only process id 4 is the kernel's own. A program can be called anything.
        var records = RealRecords().Where(r => r.Pid != JournalDeletes.SystemPid).Append(new(RealSecond.AddTicks(6866371), "System", "C:", RealOld, 9120)).ToList();
        var d = Assert.Single(JournalDeletes.Deletions(records, "C:", RealNew));
        Assert.Equal((9120, "System"), (d.Request.Pid, d.Request.Process));
    }

    [Fact]
    public void When_only_the_System_process_is_in_the_log_it_is_what_is_named()
    {
        var records = RealRecords().Where(r => r.Process != "fsutil.exe").ToList();
        var d = Assert.Single(JournalDeletes.Deletions(records, "C:", RealNew));
        Assert.Equal(JournalDeletes.SystemPid, d.Request.Pid);
    }

    [Fact]
    public void A_request_long_before_the_System_processes_is_not_taken_for_the_one_that_asked()
    {
        // The indexer asked three days earlier; that is not what the System process was carrying out.
        var records = RealRecords().Where(r => r.Process != "fsutil.exe").ToList();
        Assert.DoesNotContain(JournalDeletes.Deletions(records, "C:", RealNew), d => d.Request.Process == "SearchIndexer.");
    }

    [Fact]
    public void This_PCs_requests_carry_the_process_that_logged_them()
    {
        if (Environment.GetEnvironmentVariable("CI") == "true") return;
        Assert.All(JournalDeletes.Read(), r => Assert.NotEqual(0, r.Pid));
    }

    [Fact]
    public void The_process_id_and_the_journals_position_are_read_from_the_event()
    {
        var data = new Dictionary<string, string> { ["ProcessName"] = "fsutil.exe", ["VolumeName"] = "C:", ["JournalId"] = "0x1db13d34cf0acb2", ["CurrentUsn"] = "0xed3bc1618" };
        var r = JournalDeletes.Parse(data, RealSecond, 6116)!;
        Assert.Equal((6116, 0xed3bc1618UL), (r.Pid, r.CurrentUsn));
    }

    [Fact]
    public void A_request_for_a_journal_that_is_gone_followed_at_once_by_a_new_journal_is_the_deletion()
    {
        ulong old = Id(Day.AddDays(-400));
        var deletedAt = Day.AddHours(19).AddMinutes(30);
        ulong current = Id(deletedAt.AddSeconds(4));
        var requests = new[]
        {
            Req(Day.AddDays(-2), "SearchIndexer.", old),
            Req(Day.AddHours(1), "SearchIndexer.", old),
            Req(deletedAt, "fsutil.exe", old),
            Req(deletedAt.AddHours(3), "SearchIndexer.", current),
        };
        var d = Assert.Single(JournalDeletes.Deletions(requests, "c:", current));
        Assert.Equal("fsutil.exe", d.Request.Process);
        Assert.Equal(deletedAt, d.Request.TimeUtc);
        Assert.Equal(Day.AddDays(-400), d.DeletedCreatedUtc);
        Assert.Equal(current, d.NextJournalId);
        Assert.Equal(deletedAt.AddSeconds(4), d.NextCreatedUtc);
    }

    [Fact]
    public void A_journal_replaced_long_after_the_last_request_is_not_blamed_on_that_request()
    {
        // The drive was formatted, or chkdsk rebuilt the journal: the old journal's last request is an indexer's from hours before.
        ulong old = Id(Day.AddDays(-400));
        ulong current = Id(Day.AddHours(20));
        var requests = new[] { Req(Day.AddHours(9), "SearchIndexer.", old) };
        Assert.Empty(JournalDeletes.Deletions(requests, "C:", current));
    }

    [Fact]
    public void Two_wipes_in_a_row_are_two_deletions()
    {
        ulong a = Id(Day.AddDays(-400));
        var first = Day.AddHours(10);
        ulong b = Id(first.AddSeconds(2));
        var second = Day.AddHours(18);
        ulong c = Id(second.AddSeconds(30));
        var requests = new[] { Req(first, "fsutil.exe", a), Req(Day.AddHours(11), "SearchIndexer.", b), Req(second, "cleaner.exe", b) };
        var found = JournalDeletes.Deletions(requests, "C:", c);
        Assert.Equal(["fsutil.exe", "cleaner.exe"], found.Select(d => d.Request.Process));
        Assert.Equal([b, c], found.Select(d => d.NextJournalId!.Value));
    }

    [Fact]
    public void With_no_journal_on_the_drive_now_the_last_request_for_the_last_journal_is_returned()
    {
        ulong old = Id(Day.AddDays(-400));
        var requests = new[] { Req(Day.AddHours(1), "SearchIndexer.", old), Req(Day.AddHours(19), "fsutil.exe", old) };
        var d = Assert.Single(JournalDeletes.Deletions(requests, "C:", null));
        Assert.Equal("fsutil.exe", d.Request.Process);
        Assert.Null(d.NextJournalId);
    }

    [Fact]
    public void Another_drives_requests_are_left_out()
    {
        ulong old = Id(Day.AddDays(-400));
        var at = Day.AddHours(19);
        var requests = new[] { Req(at, "fsutil.exe", old, "D:") };
        Assert.Empty(JournalDeletes.Deletions(requests, "C:", Id(at.AddSeconds(3))));
        Assert.Single(JournalDeletes.Deletions(requests, "D:", Id(at.AddSeconds(3))));
    }

    [Fact]
    public void The_finding_names_the_process_and_both_times()
    {
        ulong old = Id(Day.AddDays(-400));
        var at = Day.AddHours(19);
        var d = Assert.Single(JournalDeletes.Deletions([Req(at, "fsutil.exe", old)], "C:", Id(at.AddSeconds(45))));
        var (title, detail) = UsnJournalCollector.DeletionFinding("C:", d, system: true);
        Assert.Equal("USN journal on C: deleted by fsutil.exe", title);
        Assert.Contains(Util.When.L(at), detail);
        Assert.Contains("45 s later", detail);
        Assert.DoesNotContain("not the Windows drive", detail);
    }

    [Fact]
    public void This_PCs_own_log_is_read_and_the_journal_its_newest_requests_name_is_never_called_deleted()
    {
        if (Environment.GetEnvironmentVariable("CI") == "true") return;
        var requests = JournalDeletes.Read(); // empty where the log is off or cannot be read
        Assert.All(requests, r => Assert.True(r.JournalId != 0 && r.Volume.Length > 0));
        foreach (var volume in requests.Select(r => r.Volume).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ulong newest = requests.Where(r => r.Volume.Equals(volume, StringComparison.OrdinalIgnoreCase)).Max(r => r.JournalId);
            Assert.DoesNotContain(JournalDeletes.Deletions(requests, volume, newest), d => d.Request.JournalId == newest);
        }
    }

    [Fact]
    public void A_request_with_no_process_name_still_reads_as_a_sentence()
    {
        Assert.Equal("an unnamed process", JournalDeletes.Who(Req(Day, "", 1)));
    }
}
