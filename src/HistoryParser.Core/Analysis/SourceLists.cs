using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using HistoryParser.Core.Models;
using HistoryParser.Core.Parsers;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Analysis;

/// <summary>
/// What one source says, record by record (see <see cref="SourceRecord"/>): the file list merges every source into one row per
/// file, these lists keep each source's own rows, with nothing folded away.
/// </summary>
public static class SourceLists
{
    /// <summary>Names Windows and ordinary programs give compiled code. Anything else that holds a program is under another name.</summary>
    static readonly HashSet<string> CodeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".com", ".scr", ".cpl", ".ocx", ".ax", ".drv", ".acm", ".tsp", ".mui", ".efi", ".node", ".pyd", ".xll", ".asi", ".winmd",
        ".tlb", ".ime", ".rll", ".olb", ".flt", ".aex", ".8bf", ".vst3", ".cnv", ".wll", ".ppi", ".so", ".addin", ".msstyles", ".mun", ".lrc", ".iec",
    };

    const FileAttributes NotLocal = FileAttributes.Offline | FileAttributes.Directory | (FileAttributes)0x40000 | (FileAttributes)0x400000;

    public static bool HasCodeName(string path) => CodeNames.Contains(Path.GetExtension(path));

    /// <summary>
    /// The file is a Windows program or library by its content. False for one that is gone or cannot be read, and for a cloud file
    /// that is not on this PC: opening it would download it.
    /// </summary>
    public static bool IsProgram(string path)
    {
        if (path.Length < 4 || path[1] != ':') return false;
        try
        {
            if ((File.GetAttributes(path) & NotLocal) != 0) return false;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            Span<byte> head = stackalloc byte[64];
            if (fs.ReadAtLeast(head, 64, false) < 64 || head[0] != 'M' || head[1] != 'Z') return false;
            int pe = BitConverter.ToInt32(head[60..]);
            if (pe < 64 || pe > fs.Length - 24) return false;
            fs.Seek(pe, SeekOrigin.Begin);
            Span<byte> signature = stackalloc byte[4];
            return fs.ReadAtLeast(signature, 4, false) == 4 && signature[0] == 'P' && signature[1] == 'E' && signature[2] == 0 && signature[3] == 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return false; }
    }

    /// <summary>A program or library under a name that says it is something else, with no signature that verifies.</summary>
    public static bool IsDisguised(string path) => !HasCodeName(path) && IsProgram(path) && FileInspector.Verify(path) != SignatureStatus.Signed;

    /// <summary>Drivers Windows listed in Amcache. The key's own name is the driver's path.</summary>
    public static IEnumerable<SourceRecord> AmcacheDrivers(RegistryHive hive, Func<string, string> normalize)
    {
        foreach (var key in hive.Root.Path(@"Root\InventoryDriverBinary")?.Subkeys() ?? [])
        {
            string path = key.Name.Replace('/', '\\');
            if (path.Length < 3) continue;
            var v = key.Values();
            string Text(string name) => v.GetValueOrDefault(name) as string ?? "";
            string id = Text("DriverId");
            yield return new SourceRecord
            {
                Source = EvidenceSource.Amcache, IsDriver = true, Path = normalize(path), TimeUtc = key.LastWriteUtc,
                Publisher = Text("DriverCompany"), Product = Text("Product"), Version = Text("DriverVersion"),
                Sha1 = id.Length == 44 ? id[4..] : "", Record = Text("Service"),
            };
        }
    }

    /// <summary>Whether each file is there now and who signed it: from the scan's own record of the file, or looked up when it has none.</summary>
    public static void Complete(IReadOnlyCollection<SourceRecord> records, IEnumerable<FileRecord> files, bool verify, CancellationToken ct)
    {
        var known = new Dictionary<string, FileRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in files) known.TryAdd(PathNormalizer.Key(f.Path), f);
        var facts = new ConcurrentDictionary<string, (FileStatus, SignatureStatus, string?)>(StringComparer.OrdinalIgnoreCase);
        Parallel.ForEach(records, new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 4, 12), CancellationToken = ct }, r =>
            (r.Status, r.Signature, r.Signer) = facts.GetOrAdd(PathNormalizer.Key(r.Path), _ => Look(r.Path)));

        (FileStatus, SignatureStatus, string?) Look(string path)
        {
            var file = known.GetValueOrDefault(PathNormalizer.Key(path));
            var status = file?.Status ?? FileStatus.Unknown;
            bool onDrive = path.Length > 3 && path[1] == ':';
            if (status == FileStatus.Unknown && onDrive)
                status = File.Exists(path) ? FileStatus.Exists : Directory.Exists(path[..3]) ? FileStatus.Missing : FileStatus.DriveNotConnected;
            if (file != null && file.Signature != SignatureStatus.NotChecked) return (status, file.Signature, file.Signer);
            if (!verify || status != FileStatus.Exists || FileTypes.FromPath(path) is not (FileType.Exe or FileType.Dll)) return (status, SignatureStatus.NotChecked, null);
            var signature = FileInspector.Verify(path);
            return (status, signature, signature is SignatureStatus.Signed or SignatureStatus.Invalid or SignatureStatus.Untrusted ? FileInspector.SignerName(path) : null);
        }
    }

    /// <summary>
    /// One record per thing the other sources say, from the evidence. Prefetch, BAM and Amcache are left out: they have records of
    /// their own, with more in them.
    /// </summary>
    public static IEnumerable<SourceRecord> FromEvidence(IEnumerable<Evidence> evidence) =>
        evidence.Where(e => e.Source is not (EvidenceSource.Prefetch or EvidenceSource.Bam or EvidenceSource.Dam or EvidenceSource.Amcache))
            .Select(e => new SourceRecord { Source = e.Source, Path = e.Path, TimeUtc = e.TimeUtc, RunCount = e.RunCount, Record = e.Detail, User = e.Origin ?? "" });

    /// <summary>
    /// The lists of a report saved before they were kept, as far as its merged records still tell: Prefetch without the files that
    /// are not programs, Amcache without its drivers.
    /// </summary>
    public static List<SourceRecord> FromOldReport(ScanResult r)
    {
        var list = new List<SourceRecord>();
        foreach (var f in r.Files)
        {
            foreach (var g in f.Evidence.Where(e => e is { Source: EvidenceSource.Prefetch, Kind: EvidenceKind.Execution }).GroupBy(e => e.Origin ?? "", StringComparer.OrdinalIgnoreCase))
            {
                var runs = g.Select(e => e.TimeUtc).OfType<DateTime>().OrderByDescending(t => t).ToList();
                list.Add(Of(f, new SourceRecord { Source = EvidenceSource.Prefetch, Path = f.Path, TimeUtc = runs.Count > 0 ? runs[0] : null, Runs = runs, RunCount = g.First().RunCount, Record = g.Key }));
            }
            foreach (var e in f.Evidence.Where(e => e.Source is EvidenceSource.Bam or EvidenceSource.Dam))
                list.Add(Of(f, new SourceRecord { Source = EvidenceSource.Bam, Path = e.Path, TimeUtc = e.TimeUtc, User = e.Origin ?? "", IsDeletedEntry = e.Detail.StartsWith(Collectors.BamRecovery.Mark, StringComparison.Ordinal), Record = e.Source == EvidenceSource.Dam ? "DAM" : "BAM" }));
            foreach (var e in f.Evidence.Where(e => e.Source == EvidenceSource.Amcache))
                list.Add(Of(f, new SourceRecord { Source = EvidenceSource.Amcache, Path = e.Path, TimeUtc = e.TimeUtc, Sha1 = Part(e.Detail, "SHA-1"), Publisher = Part(e.Detail, "publisher"), Product = Part(e.Detail, "product") }));
        }
        var byPrefetch = list.Where(x => x.Source == EvidenceSource.Prefetch).ToLookup(x => x.Record, StringComparer.OrdinalIgnoreCase);
        foreach (var f in r.Files)
            foreach (var e in f.Evidence.Where(e => e is { Source: EvidenceSource.Prefetch, Kind: EvidenceKind.LoadedModule }))
                if (Regex.Match(e.Detail, @"^Listed in (\S.*?\.pf):") is { Success: true } m)
                    foreach (var row in byPrefetch[m.Groups[1].Value]) row.Files.Add(e.Path);
        return list;

        static SourceRecord Of(FileRecord f, SourceRecord s) { (s.Status, s.Signature, s.Signer) = (f.Status, f.Signature, f.Signer); return s; }
        static string Part(string detail, string name) => Regex.Match(detail, $@"; {name} ([^;]+)").Groups[1].Value.Trim();
    }
}
