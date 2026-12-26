using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using HistoryParser.Core.Util;

namespace HistoryParser.App.Converters;

/// <summary>
/// A time in a list or beside a row, the same everywhere: "26 Dec 00:35:03". The clock is what is read down a column,
/// so it has the cell's own colour; the date steps back, furthest for the day of the scan - a column of today's records
/// reads as times, and a record from another day shows by its date. Hovering gives how long ago it was, how long
/// before the scan, and both clocks in full.
/// </summary>
public sealed class TimeText : TextBlock
{
    /// <summary>When the scan on screen began. Set when a result is shown.</summary>
    public static DateTime? ScanUtc { get; set; }

    public static readonly DependencyProperty UtcProperty = DependencyProperty.Register(nameof(Utc), typeof(DateTime?), typeof(TimeText),
        new PropertyMetadata(null, (d, _) => ((TimeText)d).Draw()));
    public static readonly DependencyProperty EmptyProperty = DependencyProperty.Register(nameof(Empty), typeof(string), typeof(TimeText),
        new PropertyMetadata("—", (d, _) => ((TimeText)d).Draw()));

    public DateTime? Utc { get => (DateTime?)GetValue(UtcProperty); set => SetValue(UtcProperty, value); }
    /// <summary>Shown when there is no time.</summary>
    public string Empty { get => (string)GetValue(EmptyProperty); set => SetValue(EmptyProperty, value); }

    static Brush? _faint, _sub;

    public TimeText() => Draw();

    void Draw()
    {
        Inlines.Clear();
        if (Utc is not { } utc)
        {
            Text = Empty;
            ToolTip = null;
            return;
        }
        _faint ??= Application.Current?.TryFindResource("TextFaint") as Brush ?? Brushes.Gray;
        _sub ??= Application.Current?.TryFindResource("TextSub") as Brush ?? Brushes.Gray;
        Inlines.Add(new Run(When.Date(utc, ScanUtc)) { Foreground = When.ScanDay(utc, ScanUtc) ? _faint : _sub });
        Inlines.Add(new Run(" " + When.Clock(utc)));
        // Filled in when it opens: "how long ago" is counted from the moment of the hover.
        ToolTip = "";
    }

    protected override void OnToolTipOpening(ToolTipEventArgs e)
    {
        if (Utc is { } utc) ToolTip = When.Full(utc, ScanUtc, DateTime.UtcNow);
        base.OnToolTipOpening(e);
    }
}
