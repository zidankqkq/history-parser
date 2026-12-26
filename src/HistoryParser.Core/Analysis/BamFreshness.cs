using HistoryParser.Core.Collectors;
using HistoryParser.Core.Models;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Analysis;

/// <summary>
/// Does BAM keep up with Prefetch? Whatever stops BAM from writing (permissions, a stopped driver, something not known yet)
/// leaves its entries at the time it stopped, while Prefetch goes on.
/// <para>
/// Only programs BAM lists are compared. One that BAM does not list says nothing: on a normal PC (2026-10-25) 153 of the 169
/// programs Prefetch had from that boot had no BAM entry, because BAM leaves out most programs started by other programs. Of
/// the 16 it did list, none was behind.
/// </para>
/// </summary>
public static class BamFreshness
{
    public sealed record Behind(string Path, DateTime BamUtc, DateTime PrefetchUtc);
    /// <param name="Compared">Programs that ran and ended since the PC started and that BAM lists.</param>
    /// <param name="Ran">Programs Prefetch has from this boot, listed by BAM or not.</param>
    public sealed record Result(int Compared, IReadOnlyList<Behind> Stale, int Ran, int BamEntries)
    {
        public bool Empty => BamEntries == 0 && Ran >= 10;
        public Severity? Severity =>
            Empty || (Stale.Count >= 4 && Stale.Count * 5 >= Compared * 4) ? Models.Severity.High
            : Stale.Count >= 3 && Stale.Count * 2 >= Compared ? Models.Severity.Medium : null;
    }

    public static Result Compare(IEnumerable<FileRecord> files, IEnumerable<string> running, DateTime bootUtc, DateTime nowUtc)
    {
        var alive = running.ToHashSet(StringComparer.OrdinalIgnoreCase);
        int compared = 0, ran = 0, entries = 0;
        var stale = new List<Behind>();
        foreach (var f in files)
        {
            DateTime? Latest(EvidenceSource source) => f.Evidence.Where(e => e.Source == source && e.Kind == EvidenceKind.Execution && !BamRecovery.IsDeleted(e)).Max(e => e.TimeUtc);
            var bam = Latest(EvidenceSource.Bam);
            if (bam != null) entries++;
            // Boot prefetching covers the first minutes; a run that only just ended may not be written yet; one still going has no end.
            if (Latest(EvidenceSource.Prefetch) is not { } run || run < bootUtc.AddMinutes(10) || run > nowUtc.AddMinutes(-5) || alive.Contains(f.Name)) continue;
            ran++;
            if (bam is not { } last) continue;
            compared++;
            if (last < run.AddMinutes(-2)) stale.Add(new Behind(f.Path, last, run));
        }
        return new Result(compared, stale.OrderByDescending(s => s.PrefetchUtc).ToList(), ran, entries);
    }

    internal static void Report(ScanContext ctx, Result r)
    {
        const string name = "BAM keeps up with Prefetch";
        string list = string.Join(", ", r.Stale.Take(12).Select(s => $"{Path.GetFileName(s.Path)} (BAM {When.L(s.BamUtc)}, ran {When.L(s.PrefetchUtc)})")) + (r.Stale.Count > 12 ? " …" : "");
        ctx.Check("BAM", name, r.Severity switch { Severity.High => CheckState.Bad, Severity.Medium => CheckState.Warning, _ => CheckState.Ok },
            r.Empty ? $"BAM lists nothing, while Prefetch has {r.Ran} programs from this boot."
            : r.Compared == 0 ? "No program that ran and ended since startup is in both."
            : $"{r.Compared - r.Stale.Count} of {r.Compared} programs in both are up to date in BAM." + (r.Stale.Count > 0 ? $" Behind: {list}." : ""));
        if (r.Severity is not { } severity) return;
        if (r.Empty)
            ctx.Flag(severity, FindingCategory.AntiForensics, "BAM lists nothing on a PC in use",
                $"Prefetch has {r.Ran} programs that ran since the PC started, and BAM has no entry at all. On a working PC it always has some: its entries were removed or it is kept from writing them.");
        else
            ctx.Flag(severity, FindingCategory.AntiForensics, "BAM stopped keeping up with what runs",
                $"{r.Stale.Count} of the {r.Compared} programs that ran and ended since the PC started have an older time in BAM than in Prefetch: {list}. " +
                "Windows updates BAM when a program ends, so this many being behind means BAM was kept from writing, whichever way that was done. " +
                "Programs that ran in that time can be missing from BAM or show an old time.", timeUtc: r.Stale.Min(s => s.BamUtc));
    }
}
