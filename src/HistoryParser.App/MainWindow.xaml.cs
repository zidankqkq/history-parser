using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using HistoryParser.App.ViewModels;
using HistoryParser.Core.Models;

namespace HistoryParser.App;

public partial class MainWindow : Window
{
    MainViewModel Vm => (MainViewModel)DataContext;

    /// <summary>The buttons of the window's own drop-down menus (see <see cref="Converters.Menus"/>).</summary>
    internal IReadOnlyList<System.Windows.Controls.Primitives.ToggleButton> MenuButtons { get; }

    public MainWindow()
    {
        InitializeComponent();
        MenuButtons = Converters.Menus.CloseOnSecondPress(this);
        // Open as large as the screen comfortably allows: the tables are wide, and a window sized for a small screen is
        // most of what makes them feel cramped on a big one.
        var screen = SystemParameters.WorkArea;
        Width = Math.Clamp(screen.Width * 0.94, MinWidth, 1720);
        Height = Math.Clamp(screen.Height * 0.94, MinHeight, 1040);
        StateChanged += (_, _) => ApplyWindowState();
        // "Show in the list" on the Overview: once the list is on screen, go to the game's row.
        void Hook(object? context)
        {
            if (context is MainViewModel vm)
            {
                vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.SourceFilterText)) LayOutSource(); };
                vm.JumpToGameRequested += () => Dispatcher.BeginInvoke(JumpToGame, System.Windows.Threading.DispatcherPriority.ContextIdle);
            }
        }
        Hook(DataContext);
        DataContextChanged += (_, e) => Hook(e.NewValue);
        // The build's card hangs from the right end of the title bar: lined up by its right edge, it stays inside the window.
        BuildPopup.CustomPopupPlacementCallback = (card, button, _) =>
            [new System.Windows.Controls.Primitives.CustomPopupPlacement(new Point(button.Width - card.Width, button.Height), System.Windows.Controls.Primitives.PopupPrimaryAxis.Horizontal)];
        // The sidebar is taller than the window: keep the selected page in view, however it was picked.
        AddHandler(System.Windows.Controls.Primitives.ToggleButton.CheckedEvent, new RoutedEventHandler((_, e) =>
        {
            if (e.OriginalSource is RadioButton { GroupName: "nav" } nav) nav.BringIntoView();
        }));
        System.ComponentModel.DependencyPropertyDescriptor.FromProperty(ItemsControl.ItemsSourceProperty, typeof(DataGrid))
            .AddValueChanged(SourceGrid, (_, _) => LayOutSource());
        // A new file list opens sorted by Last run, newest first, with the arrow on that header like any other sort.
        // Applied after the table takes the list: a DataGrid clears the sort when its ItemsSource changes.
        System.ComponentModel.DependencyPropertyDescriptor.FromProperty(ItemsControl.ItemsSourceProperty, typeof(DataGrid))
            .AddValueChanged(FilesGrid, (_, _) =>
            {
                Vm.SortFilesByLastRun();
                foreach (var column in FilesGrid.Columns)
                    column.SortDirection = column.SortMemberPath == nameof(FileRow.LastRunKey) ? System.ComponentModel.ListSortDirection.Descending : null;
            });
    }

    /// <summary>The columns the picked source has, newest first. Called when a source is picked and when a scan replaces the list.</summary>
    void LayOutSource()
    {
        if (!Vm.ShowRecords) return;
        var only = Vm.OnlySource;
        bool prefetch = only == EvidenceSource.Prefetch, bam = only == EvidenceSource.Bam, amcache = only == EvidenceSource.Amcache;
        void Show(DataGridColumn column, bool on) => column.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        foreach (var column in new[] { SrcRuns, SrcFiles, SrcRecord }) Show(column, prefetch);
        Show(SrcUser, bam);
        Show(SrcEntry, bam || amcache);
        foreach (var column in new[] { SrcPublisher, SrcSha1 }) Show(column, amcache);
        Show(SrcSource, only == null);
        Show(SrcDetail, !prefetch && !bam && !amcache);
        SrcTime.Header = prefetch || bam ? "Last run" : amcache ? "Recorded" : "Time";
        SourceGrid.Items.SortDescriptions.Clear();
        SourceGrid.Items.SortDescriptions.Add(new(nameof(SourceRow.TimeKey), System.ComponentModel.ListSortDirection.Descending));
        foreach (var column in SourceGrid.Columns) column.SortDirection = column == SrcTime ? System.ComponentModel.ListSortDirection.Descending : null;
        // Another list: it opens at its first row, not where the last one was scrolled to. Once the rows are in it.
        Dispatcher.BeginInvoke(() => { if (SourceGrid.SelectedItem == null && SourceGrid.Items.Count > 0) SourceGrid.ScrollIntoView(SourceGrid.Items[0]); }, System.Windows.Threading.DispatcherPriority.Background);
    }

    /// <summary>A click on the opened row closes it. Clicks inside its opened part (selecting text) leave it open.</summary>
    void SourceGrid_Click(object sender, MouseButtonEventArgs e)
    {
        for (var at = e.OriginalSource as DependencyObject; at != null && at != SourceGrid;
             at = at is System.Windows.Media.Visual ? System.Windows.Media.VisualTreeHelper.GetParent(at) : LogicalTreeHelper.GetParent(at))
        {
            if (at is System.Windows.Controls.Primitives.DataGridDetailsPresenter) return;
            if (at is not DataGridRow row) continue;
            if (!row.IsSelected) return;
            Vm.SelectedSource = null;
            e.Handled = true;
            return;
        }
    }

    // A maximized WindowChrome window overhangs the screen by the resize border; pad it back in.
    void ApplyWindowState()
    {
        bool max = WindowState == WindowState.Maximized;
        Root.BorderThickness = max ? new Thickness(0) : new Thickness(1);
        Root.Padding = max ? new Thickness(7) : new Thickness(0);
        MaxButton.Content = max ? "" : "";
    }

    void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    void Close_Click(object sender, RoutedEventArgs e) => Close();

    void JumpToGame_Click(object sender, RoutedEventArgs e) => JumpToGame();

    /// <summary>
    /// Brings the row where the game started into view and selects it: the game's own row when the list has it, otherwise
    /// the first thing that happened after its start. Works whatever the list is sorted by.
    /// </summary>
    void JumpToGame()
    {
        if (Vm.GameStartUtc is not { } start) return;
        var grid = Vm.Page == "Timeline" ? (Vm.TimelineByFolder ? null : TimelineGrid) : Vm.IsFilePage && Vm.ShowRecords ? SourceGrid : Vm.IsFilePage ? FilesGrid : null;
        if (grid == null) return;
        object? target = null;
        var closest = DateTime.MaxValue;
        string game = Vm.GamePath;
        foreach (var item in grid.Items)
        {
            var (time, path) = item switch { FileRow f => (f.LastRun, f.Path), SourceRow r => (r.Time, r.Path), EvidenceRow v => (v.Time, v.Path), _ => ((DateTime?)null, "") };
            if (time is not { } t) continue;
            if (game.Length > 0 && path.Equals(game, StringComparison.OrdinalIgnoreCase) && (t - start).Duration() < TimeSpan.FromMinutes(2))
            {
                target = item;
                break;
            }
            if (t >= start && t < closest) (closest, target) = (t, item);
        }
        if (target == null) return;
        grid.SelectedItem = target;
        grid.ScrollIntoView(target);
        grid.Focus();
    }

    /// <summary>A period was picked from the list in the title bar: the list closes.</summary>
    void Period_Click(object sender, RoutedEventArgs e) => PeriodToggle.IsChecked = false;

    /// <summary>The hash or the check command was copied from the build's card: the card closes, which is the sign that it was.</summary>
    void Build_Click(object sender, RoutedEventArgs e) => BuildToggle.IsChecked = false;

    /// <summary>The opened part appears after the selection: once it has its height, all of the row is brought into view.</summary>
    void SourceGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.OriginalSource != SourceGrid || SourceGrid.SelectedItem is not { } item) return;
        Dispatcher.BeginInvoke(() =>
        {
            if (SourceGrid.SelectedItem != item) return;
            SourceGrid.ScrollIntoView(item);
            SourceGrid.UpdateLayout();
            (SourceGrid.ItemContainerGenerator.ContainerFromItem(item) as DataGridRow)?.BringIntoView();
        }, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    void FilesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FilesGrid.SelectedItem is { } item) FilesGrid.ScrollIntoView(item);
    }

    TextBox? SearchBoxForPage() => Vm.IsFilePage ? FileSearchBox : Vm.Page switch
    {
        "Findings" => FindingSearchBox,
        "Inconsistencies" => FindingSearchBox,
        "Commands" => CommandSearchBox,
        "Timeline" => TimelineSearchBox,
        "Memory" => MemorySearchBox,
        _ => null,
    };

    /// <summary>The sidebar's pages in the order they are listed: Ctrl+1…9 opens one, Ctrl+Page Up / Page Down steps through them.</summary>
    static readonly string[] NavOrder =
        ["Overview", "Findings", "Programs", "Commands", "Tamper:Arguments", "Tamper:Usb", "Timeline", "Memory", "Integrity", "Tamper:Antivirus", "Tamper:Logs", "Tamper:Evidence"];

    bool GoTo(int index)
    {
        if (index < 0 || index >= NavOrder.Length) return false;
        string target = NavOrder[index];
        if (target.StartsWith("Tamper:", StringComparison.Ordinal) && !Vm.Tamper.HasResults) return false; // an older report without those pages
        Vm.NavPage = target;
        return true;
    }

    void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (!Vm.HasResults) return;
        bool ctrl = (Keyboard.Modifiers & ModifierKeys.Control) != 0, shift = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;
        if (ctrl && e.Key == Key.G)
        {
            JumpToGame();
            e.Handled = true;
            return;
        }

        if (ctrl && e.Key is >= Key.D1 and <= Key.D9)
        {
            if (GoTo(e.Key - Key.D1)) e.Handled = true;
            return;
        }
        if (ctrl && e.Key is Key.PageDown or Key.PageUp)
        {
            int now = Array.IndexOf(NavOrder, Vm.FilesNav ? "Programs" : Vm.IsFindingPage ? "Findings" : Vm.NavPage), step = e.Key == Key.PageDown ? 1 : -1;
            for (int i = now + step; i >= 0 && i < NavOrder.Length; i += step)
                if (GoTo(i)) break;
            e.Handled = true;
            return;
        }

        if (ctrl && e.Key == Key.F && SearchBoxForPage() is { } box)
        {
            box.Focus();
            box.SelectAll();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && Keyboard.FocusedElement is TextBox { Text.Length: > 0 } focused && focused == SearchBoxForPage())
        {
            focused.Clear();
            e.Handled = true;
        }
        else if (ctrl && shift && e.Key is Key.C or Key.S && Keyboard.FocusedElement is not TextBox)
        {
            // The whole list as the page shows it, as plain paths: for handing it to another tool.
            (e.Key == Key.C ? Vm.CopyShownPathsCommand : Vm.SaveShownPathsCommand).Execute(null);
            e.Handled = true;
        }
        else if (ctrl && e.Key == Key.C && Keyboard.FocusedElement is not TextBox)
        {
            // Copy the most useful field of the selected row instead of WPF's empty cell copy.
            string? text = Vm.Page switch
            {
                "Commands" => (CommandsGrid.SelectedItem as CommandRow)?.Command,
                _ when Vm.IsFindingPage && Vm.SelectedFinding is { } finding => finding.Title + Environment.NewLine + finding.Detail,
                _ => SelectedPath(),
            };
            if (text != null && Vm.CopyCommand.CanExecute(text))
            {
                Vm.CopyCommand.Execute(text);
                e.Handled = true;
            }
        }
        // The two things a right-click on a row offers for its file, on the keyboard. Only from a list: Enter in a
        // search box or on a button keeps its own meaning.
        else if (ctrl && e.Key == Key.L && Keyboard.FocusedElement is not TextBox && SelectedPath() is { } where && Vm.OpenLocationCommand.CanExecute(where))
        {
            Vm.OpenLocationCommand.Execute(where);
            e.Handled = true;
        }
        else if (e.Key == Key.Enter && !ctrl && !shift && InList(Keyboard.FocusedElement as DependencyObject) && !Vm.IsFilePage &&
                 SelectedPath() is { } file && Vm.ShowFileCommand.CanExecute(file))
        {
            Vm.ShowFileCommand.Execute(file);
            e.Handled = true;
        }
    }

    /// <summary>The path of the row selected on the current page, when the page's rows have one.</summary>
    string? SelectedPath() => Vm.Page switch
    {
        "Timeline" when Vm.TimelineByFolder => (FolderRecordsGrid.SelectedItem as EvidenceRow)?.Path,
        "Timeline" => (TimelineGrid.SelectedItem as EvidenceRow)?.Path,
        "Memory" => (MemoryGrid.SelectedItem as HistoryParser.Core.Models.MemoryHit)?.Path,
        _ when Vm.IsFilePage && Vm.ShowRecords => Vm.SelectedSource?.Path,
        _ when Vm.IsFilePage => Vm.SelectedFile?.Path,
        _ when Vm.IsFindingPage => Vm.SelectedFinding?.Path,
        _ => null,
    };

    static bool InList(DependencyObject? at)
    {
        for (; at != null; at = at is System.Windows.Media.Visual ? System.Windows.Media.VisualTreeHelper.GetParent(at) : LogicalTreeHelper.GetParent(at))
            if (at is DataGrid) return true;
        return false;
    }
}
