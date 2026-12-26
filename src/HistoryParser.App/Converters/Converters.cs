using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using HistoryParser.Core.Models;

namespace HistoryParser.App.Converters;

/// <summary>UTC → the list form of a time inside a line of text (see Core.Util.When). Null shows as an em dash.</summary>
public sealed class LocalTimeConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is DateTime t ? HistoryParser.Core.Util.When.Row(t, TimeText.ScanUtc) : "—";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>
/// A check's dot, and its "before this period" mark. A failed check whose cause is older than the period the scan was
/// asked for is still true and still listed, but it is not what happened in the period: yellow, not red, and marked.
/// Parameter "text" gives the mark's words (empty when it does not apply); none gives the dot's brush.
/// </summary>
public sealed class CheckToneConverter : IValueConverter
{
    static readonly ToneBrushConverter Tone = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not HistoryParser.Core.Models.IntegrityCheck check) return parameter as string == "text" ? "" : Brushes.Transparent;
        bool before = check.Before(ViewModels.FileRow.PeriodStartUtc);
        if (parameter as string == "text") return before ? "Before this period" : "";
        var state = before && check.State == HistoryParser.Core.Models.CheckState.Bad ? HistoryParser.Core.Models.CheckState.Warning : check.State;
        return Tone.Convert(state, targetType, null, culture);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>Severity / CheckState / FileStatus → brush. Parameter "soft" gives the tinted background variant.</summary>
public sealed class ToneBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        // Three meanings, the same on every page. Red: a sign of a cheat or of tampering - a flagged finding, a failed
        // check, a file that ran and is deleted, renamed or missing, a program with no signature or a broken one.
        // Yellow: in between - a listed finding, a check with a note, a drive that is not connected, a signature only
        // this PC trusts. No colour: the normal case, so the other two are what the eye lands on.
        string tone = value switch
        {
            Severity.High or CheckState.Bad => "High",
            Severity.Medium or CheckState.Warning => "Medium",
            Severity.Low => "Neutral",
            CheckState.Ok => "Ok",
            // A file that is where the records say is the normal case, on nearly every row: plain text with no colour,
            // so the rows that are missing, deleted or renamed are the ones with a colour.
            FileStatus.Exists => "TextSub",
            FileStatus.Deleted or FileStatus.InRecycleBin or FileStatus.Renamed or FileStatus.Missing => "High",
            FileStatus.DriveNotConnected => "Medium",
            SignatureStatus.Invalid or SignatureStatus.Unsigned => "High",
            SignatureStatus.Untrusted => "Medium",
            SignatureStatus => "TextSub",
            bool b => b ? "Ok" : "High",
            _ => "Neutral",
        };
        if (tone == "TextSub" && parameter as string == "soft") return Brushes.Transparent;
        string key = parameter as string == "soft" ? tone + "Soft" : tone;
        return Application.Current.TryFindResource(key) as Brush ?? Brushes.Gray;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>A finding's stored severity → the level it stands for: Flagged, Listed, Background (see Core.Analysis.Verdict).</summary>
public sealed class LevelTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is Severity s ? HistoryParser.Core.Analysis.Verdict.Name(s) : "";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Visible when the bound string equals the parameter (page switching).</summary>
public sealed class EqualsToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Equals(value?.ToString(), parameter?.ToString()) ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Two-way bool for RadioButtons bound to a string property.</summary>
public sealed class EqualsToBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Equals(value?.ToString(), parameter?.ToString());

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? parameter! : Binding.DoNothing;
}

/// <summary>Collapsed for null, false, 0 and empty strings. Parameter "invert" flips it.</summary>
public sealed class VisibleWhenConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool visible = value switch
        {
            null => false,
            bool b => b,
            int i => i != 0,
            string s => s.Length > 0,
            System.Collections.ICollection c => c.Count > 0,
            _ => true,
        };
        if (parameter as string == "invert") visible = !visible;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class StatusTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        FileStatus s => Display.Status(s),
        SignatureStatus s => Display.Signature(s),
        _ => value?.ToString() ?? "",
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Sidebar scan button label.</summary>
public sealed class ScanLabel : IValueConverter
{
    public static readonly ScanLabel Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? "New scan" : "Start scan";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class CategoryTextConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is FindingCategory c ? Display.Category(c) : value?.ToString() ?? "";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => Binding.DoNothing;
}
