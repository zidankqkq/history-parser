using HistoryParser.Core.Models;
using HistoryParser.Core.Util;

namespace HistoryParser.App.ViewModels;

/// <summary>One record of one source, as that source keeps it (see <see cref="SourceRecord"/>).</summary>
public sealed class SourceRow
{
    /// <param name="file">What the scan knows about the file, when it has a record of it.</param>
    public SourceRow(SourceRecord r, FileRecord? file = null)
    {
        Item = r;
        Severity = file?.MaxSeverity;
        Status = r.Status == FileStatus.Unknown && file != null ? file.Status : r.Status;
        Signature = r.Signature == SignatureStatus.NotChecked && file != null ? file.Signature : r.Signature;
        Signer = r.Signer ?? file?.Signer;
        Type = FileTypes.FromPath(r.Path);
        IsDriver = r.IsDriver || r.Path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);
        Name = System.IO.Path.GetFileName(r.Path) is { Length: > 0 } n ? n : r.Path;
        Folder = System.IO.Path.GetDirectoryName(r.Path) ?? "";
        SearchText = string.Join(' ', r.Path, r.Record, r.User, r.Publisher, r.Product, r.Sha1, Signer, SourceText, string.Join(' ', r.Files)).ToLowerInvariant();
    }

    public SourceRecord Item { get; }
    public string Path => Item.Path;
    public string Name { get; }
    public string Folder { get; }
    public DateTime? Time => Item.TimeUtc;
    public DateTime TimeKey => Item.TimeUtc ?? DateTime.MinValue;
    public int RunCount => Item.RunCount ?? 0;
    public int FileCount => Item.Files.Count;
    public string User => Item.User;
    public string EntryText => Item.IsDeletedEntry ? "Deleted" : Item.Source == EvidenceSource.Amcache ? Item.IsDriver ? "Driver" : "Program" : Item.Record;
    public string Publisher => Item.Publisher;
    public string Sha1 => Item.Sha1;
    public string Record => Item.Record;
    public FileStatus Status { get; }
    public SignatureStatus Signature { get; }
    public string? Signer { get; }
    public Severity? Severity { get; }
    public int SeverityRank => Marked ? 4 : Severity is { } s ? (int)s + 1 : 0;
    public FileType Type { get; }
    public bool IsDriver { get; }
    public string SourceText => Display.Source(Item.Source);
    /// <summary>What the record says, for the sources that have no columns of their own.</summary>
    public string Detail => Item.Source switch
    {
        EvidenceSource.Bam => (Item.IsDeletedEntry ? "Deleted entry" + (Item.User.Length > 0 ? ", " : "") : "") + Item.User,
        EvidenceSource.Amcache => (Item.IsDriver ? "Driver" : "Program") + (Item.Publisher.Length > 0 ? ", " + Item.Publisher : ""),
        _ => Item.Record,
    };
    public bool Dotted => Marked || Severity != null;
    public Severity? DotTone => Marked ? Core.Models.Severity.High : Severity;
    public bool IsDisguised => Item.Disguised.Count > 0;
    public bool Marked => IsDisguised || Item.IsDeletedEntry;
    public string DotText => !Marked ? $"This file has a {Core.Analysis.Verdict.Name(Severity).ToLowerInvariant()} finding" : IsDisguised ? "Opened program code under another kind of name" : "Deleted from BAM, read back from the registry file";
    public bool IsUnsigned => Signature is SignatureStatus.Unsigned or SignatureStatus.Invalid or SignatureStatus.Untrusted;
    public bool IsGone => Status is FileStatus.Deleted or FileStatus.InRecycleBin or FileStatus.Renamed or FileStatus.Missing or FileStatus.DriveNotConnected;
    public string SearchText { get; }

    // The opened row
    static string Local(DateTime t) => HistoryParser.Core.Util.When.L(t);
    public string? RunsText => Item.Runs.Count > 0 ? string.Join("     ", Item.Runs.Select(Local)) : null;
    public string? DisguisedText => IsDisguised ? string.Join(Environment.NewLine, Item.Disguised) : null;
    public string? FilesText => Item.Files.Count > 0 ? string.Join(Environment.NewLine, Item.Files) : null;
    /// <summary>The fields the table has no room for, one a line.</summary>
    public string? FactsText => string.Join(Environment.NewLine, new[]
        {
            ("Signed by", Signer), ("Publisher", Item.Publisher), ("Product", Item.Product), ("Version", Item.Version), ("SHA-1", Item.Sha1),
            (Item.IsDriver ? "Service" : "Record", Item.Record), ("User", Item.User),
        }.Where(f => !string.IsNullOrWhiteSpace(f.Item2)).Select(f => $"{f.Item1,-11}{f.Item2}")) is { Length: > 0 } text ? text : null;
}
