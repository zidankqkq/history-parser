using System.Globalization;
using System.Windows;
using System.Windows.Controls.Primitives;
using System.Windows.Data;

namespace HistoryParser.App.Converters;

/// <summary>
/// A drop-down here is a toggle button with a popup that closes on a press anywhere outside it. The button is outside it
/// too: pressing it again closed the menu on the way down and opened it again on the way up. While its menu is open the
/// button therefore takes no press of its own; the press closes the menu, as a press anywhere else does, and that is all.
/// </summary>
public static class Menus
{
    sealed class Not : IValueConverter
    {
        public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not true;
        public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
    }

    /// <summary>Wires every such menu under <paramref name="root"/>; returns the buttons it wired.</summary>
    public static IReadOnlyList<ToggleButton> CloseOnSecondPress(FrameworkElement root)
    {
        var wired = new List<ToggleButton>();
        foreach (var popup in Popups(root))
        {
            if (popup.StaysOpen || BindingOperations.GetBinding(popup, Popup.IsOpenProperty) is not { ElementName: { Length: > 0 } name }) continue;
            if (popup.FindName(name) is not ToggleButton button) continue;
            button.SetBinding(UIElement.IsHitTestVisibleProperty, new Binding(nameof(Popup.IsOpen)) { Source = popup, Mode = BindingMode.OneWay, Converter = new Not() });
            wired.Add(button);
        }
        return wired;
    }

    static IEnumerable<Popup> Popups(DependencyObject parent)
    {
        foreach (var child in LogicalTreeHelper.GetChildren(parent).OfType<DependencyObject>())
        {
            if (child is Popup popup) yield return popup;
            // A page inside the window keeps its own names; it wires its own menus.
            else if (child is System.Windows.Controls.UserControl) continue;
            else foreach (var deeper in Popups(child)) yield return deeper;
        }
    }
}
