using System.Windows.Input;
using HistoryParser.Core;
using HistoryParser.Core.Models;

namespace HistoryParser.App.ViewModels;

/// <summary>One thing the scan can read, in the list to choose from before it.</summary>
public sealed class ScanPick(ScanCatalog.Item item, Action changed) : ObservableObject
{
    public string Label => item.Label;
    public string Tip => item.Tip;
    public string Group => item.Group;
    bool _on = true;
    public bool On { get => _on; set { if (Set(ref _on, value)) changed(); } }
}

/// <summary>A column of that list; its own box turns all of it on or off.</summary>
public sealed class ScanPickGroup : ObservableObject
{
    public ScanPickGroup(string name, IReadOnlyList<ScanPick> items) => (Name, Items) = (name, items);
    public string Name { get; }
    public IReadOnlyList<ScanPick> Items { get; }
    /// <summary>Null when only some are on.</summary>
    public bool? All
    {
        get => Items.All(i => i.On) ? true : Items.Any(i => i.On) ? null : false;
        set { bool on = value ?? false; foreach (var i in Items) i.On = on; }
    }
    public void Refresh() => OnPropertyChanged(nameof(All));
}

/// <summary>One source in the filter of the Programs and files page: list its records, or leave out the files it has.</summary>
public sealed class SourcePick(EvidenceSource source, int count, Action<SourcePick> changed) : ObservableObject
{
    public EvidenceSource Source => source;
    public string Label { get; } = source switch { EvidenceSource.Bam => "BAM", EvidenceSource.UsnJournal => "USN journal", EvidenceSource.LoadedDriver => "Loaded drivers", _ => Display.Source(source) };
    public int Count => count;
    bool _in, _out;
    public bool In { get => _in; set { if (!Set(ref _in, value)) return; if (value && _out) { _out = false; OnPropertyChanged(nameof(Out)); } changed(this); } }
    public bool Out { get => _out; set { if (!Set(ref _out, value)) return; if (value && _in) { _in = false; OnPropertyChanged(nameof(In)); } changed(this); } }
    /// <summary>Sets both without announcing it to the list: whoever calls refreshes once.</summary>
    internal void Put(bool listed, bool left)
    {
        (_in, _out) = (listed, left);
        OnPropertyChanged(nameof(In));
        OnPropertyChanged(nameof(Out));
    }
}
