using System.Runtime.InteropServices;
using Microsoft.Win32;
using HistoryParser.Core.Models;
using HistoryParser.Core.Native;
using HistoryParser.Core.Util;

namespace HistoryParser.Core.Collectors;

/// <summary>
/// Three places in the registry where Windows notes a program that is running, each for its own purpose and none of
/// them meant as a history. They outlive the program's file, and the usual clean-up of Prefetch and BAM leaves them.
/// <list type="bullet">
/// <item><c>Search\JumplistData</c> (per user): the last time Windows updated a program's jump list - when it was started
/// or was open. Keeps full paths for ordinary programs, also ones never started from Explorer.</item>
/// <item><c>RADAR\HeapLeakDetection\DiagnosedApplications</c>: the last time Windows' memory diagnostics looked at a
/// program that was using a lot of memory. File name only.</item>
/// <item><c>Microsoft\Tracing</c>: a key Windows creates the first time a program uses a network connection library.
/// File name only, without its extension; the key's time is that first use.</item>
/// </list>
/// What each time means was checked against UserAssist and the boot log on one Windows 11 PC;
/// none of them is a start time, so none is compared with Prefetch as one.
/// </summary>
public sealed class RegistryRunRecordCollector : ICollector
{
    public string Name => "Registry run records";

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        int items = 0;
        foreach (var sid in WinApi.LoadedUserSids())
        {
            ct.ThrowIfCancellationRequested();
            items += JumpListTimes(ctx, sid);
        }
        items += Radar(ctx);
        items += Tracing(ctx);
        return items;
    }

    static RegistryKey? Open(RegistryKey root, string path)
    {
        try { return root.OpenSubKey(path); }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    static DateTime? FileTime(object? value)
    {
        long ticks = value switch { long l => l, byte[] { Length: 8 } b => BitConverter.ToInt64(b), _ => 0 };
        // Before 2000 or after 2100 is not a time anything on this PC was written at.
        if (ticks < 125_911_584_000_000_000 || ticks > 157_469_184_000_000_000) return null;
        return DateTime.FromFileTimeUtc(ticks);
    }

    static int JumpListTimes(ScanContext ctx, string sid)
    {
        using var key = Open(Registry.Users, $@"{sid}\Software\Microsoft\Windows\CurrentVersion\Search\JumplistData");
        if (key == null) return 0;
        string user = WinApi.SidToName(sid);
        int items = 0;
        foreach (var name in key.GetValueNames())
        {
            if (FileTime(key.GetValue(name)) is not { } time) continue;
            var path = ctx.Paths.Normalize(name);
            if (path.Length < 4 || path[1] != ':' || FileTypes.FromPath(path) == FileType.Other) continue; // an app's id, not a path
            ctx.Add(new Evidence
            {
                Source = EvidenceSource.JumpListTime, Kind = EvidenceKind.Execution, Path = path, TimeUtc = time, Origin = user,
                Detail = $"Windows last updated its jump list for {user} then: it was started or was open (Search\\JumplistData)",
            });
            items++;
        }
        return items;
    }

    static int Radar(ScanContext ctx)
    {
        using var key = Open(Registry.LocalMachine, @"SOFTWARE\Microsoft\RADAR\HeapLeakDetection\DiagnosedApplications");
        if (key == null) return 0;
        int items = 0;
        foreach (var name in key.GetSubKeyNames())
        {
            if (!IsFileName(name) || FileTypes.FromPath(name) != FileType.Exe) continue;
            using var app = Open(key, name);
            if (FileTime(app?.GetValue("LastDetectionTime")) is not { } time) continue;
            ctx.Add(new Evidence
            {
                Source = EvidenceSource.Radar, Kind = EvidenceKind.Execution, Path = @"?\" + name, TimeUtc = time,
                Detail = "Windows' memory diagnostics last looked at it then: it was running and using a lot of memory (RADAR). File name only",
            });
            items++;
        }
        return items;
    }

    static readonly string[] TracingSuffixes = ["_RASAPI32", "_RASMANCS"];

    static int Tracing(ScanContext ctx)
    {
        // A program has one key per library it used; both are made in the same moment, so the earlier one stands for it.
        var first = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in new[] { @"SOFTWARE\Microsoft\Tracing", @"SOFTWARE\WOW6432Node\Microsoft\Tracing" })
        {
            using var key = Open(Registry.LocalMachine, path);
            if (key == null) continue;
            foreach (var name in key.GetSubKeyNames())
            {
                if (TracingSuffixes.FirstOrDefault(s => name.EndsWith(s, StringComparison.OrdinalIgnoreCase)) is not { } suffix) continue;
                string program = name[..^suffix.Length];
                if (program.Length == 0 || !IsFileName(program)) continue;
                using var sub = Open(key, name);
                if (sub == null || WinApi.GetKeyLastWriteUtc(sub) is not { } written) continue;
                if (!first.TryGetValue(program, out var seen) || written < seen) first[program] = written;
            }
        }
        foreach (var (program, time) in first)
            ctx.Add(new Evidence
            {
                Source = EvidenceSource.Tracing, Kind = EvidenceKind.Execution, Path = @"?\" + program + ".exe", TimeUtc = time,
                Detail = "Windows made its network tracing key then, which it does the first time a program opens a connection through Windows' " +
                         "own libraries: it was running, and this is its first such run, not its last. File name only",
            });
        return first.Count;
    }

    static bool IsFileName(string name) => name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0;
}

/// <summary>
/// What Task Scheduler itself says each task last ran, and when. A program started by a task is not started from
/// Explorer, so UserAssist and the Run box never see it; this is the scheduler's own record of that start. Read through
/// Windows' own interface, so it lists what Windows lists (hidden tasks included, where this account may see them) and
/// needs no knowledge of how the scheduler stores its data.
/// </summary>
public sealed class ScheduledTaskCollector : ICollector
{
    public string Name => "Scheduled tasks";

    const int IncludeHidden = 1, RunsAProgram = 0;
    // The scheduler writes a last-run time for an attempt as well; these results say the program was never started.
    static readonly HashSet<uint> NotStarted = [0x80070002, 0x80070003, 0x8007010B, 0x800700C1, 0x80070005];

    public int Collect(ScanContext ctx, CancellationToken ct)
    {
        var type = Type.GetTypeFromProgID("Schedule.Service");
        if (type == null)
        {
            ctx.Check("Scheduled tasks", "Task Scheduler", CheckState.Unknown, "Windows' task interface is not available, so tasks were not read.");
            return 0;
        }
        dynamic? service = null;
        try
        {
            service = Activator.CreateInstance(type);
            service!.Connect();
            int tasks = 0;
            int items = Walk(ctx, (object)service.GetFolder(@"\"), ct, ref tasks);
            ctx.Check("Scheduled tasks", "Task Scheduler", CheckState.Ok, $"{tasks} tasks read; {items} have run a program at least once.");
            return items;
        }
        catch (COMException e)
        {
            ctx.Check("Scheduled tasks", "Task Scheduler", CheckState.Warning, $"Tasks could not be read ({e.Message.Trim()}). The Task Scheduler service may be stopped.");
            return 0;
        }
        finally
        {
            if (service != null) Marshal.FinalReleaseComObject(service);
        }
    }

    // The folders and tasks are handed on as plain objects and only looked into through Windows' interface inside each
    // method, so that the calls between these methods are ordinary ones.
    static int Walk(ScanContext ctx, object folderObject, CancellationToken ct, ref int tasks)
    {
        dynamic folder = folderObject;
        int items = 0;
        foreach (object task in folder.GetTasks(IncludeHidden))
        {
            ct.ThrowIfCancellationRequested();
            tasks++;
            try { items += Read(ctx, task); }
            // One task that cannot be read (a damaged definition, one this account may not open) must not hide the rest.
            catch (Exception e) when (e is COMException or InvalidCastException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or UnauthorizedAccessException) { }
        }
        foreach (object sub in folder.GetFolders(0)) items += Walk(ctx, sub, ct, ref tasks);
        return items;
    }

    static int Read(ScanContext ctx, object taskObject)
    {
        dynamic task = taskObject;
        DateTime last = task.LastRunTime;
        if (last.Year < 2000) return 0; // never ran
        var ranUtc = DateTime.SpecifyKind(last, DateTimeKind.Local).ToUniversalTime();
        string name = task.Path;
        uint result = unchecked((uint)(int)task.LastTaskResult);
        int items = 0;
        foreach (dynamic action in task.Definition.Actions)
        {
            if ((int)action.Type != RunsAProgram) continue;
            if (Program((string?)action.Path) is not { } program) continue;
            string arguments = Secrets.Mask(((string?)action.Arguments ?? "").Trim());
            if (arguments.Length > 300) arguments = arguments[..300] + "…";
            bool started = !NotStarted.Contains(result);
            var path = program.Contains('\\') ? ctx.Paths.Normalize(program) : @"?\" + program;
            ctx.Add(new Evidence
            {
                Source = EvidenceSource.ScheduledTask, Kind = started ? EvidenceKind.Execution : EvidenceKind.Presence,
                Path = path, TimeUtc = ranUtc, Origin = name,
                Detail = (started ? $"Task Scheduler last started it then, as the task {name}" : $"Task Scheduler tried to start it then, as the task {name}, and could not") +
                         (arguments.Length > 0 ? $", with: {arguments}" : "") + $" (result 0x{result:X})",
            });
            items++;
        }
        return items;
    }

    /// <summary>The program an action names, with <c>%variables%</c> filled in and quotes removed; null when it names none.</summary>
    internal static string? Program(string? action)
    {
        var p = Environment.ExpandEnvironmentVariables((action ?? "").Trim()).Trim('"').Trim();
        if (p.Length == 0 || p.IndexOfAny(['<', '>', '|', '"', '?', '*']) >= 0) return null;
        return p;
    }
}
