using System.Collections.Concurrent;

namespace HistoryParser.Core.Util;

/// <summary>
/// The spelling a path has on disk. Prefetch stores every path in capitals and Amcache in small letters, so a list
/// built from them reads as shouting or as a blur, and a name's own capitals - sometimes the only difference between
/// two files' names on screen - are lost. Each folder is listed once and remembered. A part of the path that is not
/// there any more (a deleted file, a removed folder) keeps the spelling the record gave it, as does everything below it.
/// Only paths in one case throughout are looked up: a path with both already has a spelling someone gave it.
/// </summary>
public sealed class PathSpelling
{
    readonly ConcurrentDictionary<string, Dictionary<string, string>?> _folders = new(StringComparer.OrdinalIgnoreCase);
    readonly Func<string, IEnumerable<string>?> _list;

    /// <param name="list">The names in a folder, or null when it cannot be listed. Defaults to the disk.</param>
    public PathSpelling(Func<string, IEnumerable<string>?>? list = null) => _list = list ?? OnDisk;

    static readonly ConcurrentDictionary<char, bool> Local = new();

    static IEnumerable<string>? OnDisk(string folder)
    {
        // Only a disk that is in this PC and ready: a network drive that is not there can hold a listing up for a long time.
        if (!Local.GetOrAdd(char.ToUpperInvariant(folder[0]), letter =>
            {
                try { var d = new DriveInfo(letter.ToString()); return d.IsReady && d.DriveType is DriveType.Fixed or DriveType.Removable; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
            })) return null;
        try { return Directory.EnumerateFileSystemEntries(folder).Select(e => Path.GetFileName(e)!).ToList(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException) { return null; }
    }

    public string Real(string path)
    {
        if (path.Length < 4 || path[1] != ':' || path[2] != '\\' || !char.IsAsciiLetter(path[0]) || !OneCase(path)) return path;
        var parts = path[3..].Split('\\');
        var real = new System.Text.StringBuilder(path.Length).Append(char.ToUpperInvariant(path[0])).Append(":\\");
        for (int i = 0; i < parts.Length; i++)
        {
            string folder = real.ToString();
            var names = _folders.GetOrAdd(folder, f => _list(f) is { } found ? ToMap(found) : null);
            // "file.log:stream" is a data stream of file.log: the file is what a folder lists.
            int colon = parts[i].IndexOf(':');
            if (colon > 0 && i == parts.Length - 1 && names != null && names.TryGetValue(parts[i][..colon], out var file))
                return real.Append(file).Append(parts[i][colon..]).ToString();
            if (names == null || !names.TryGetValue(parts[i], out var name))
            {
                // Not there now: the record's spelling is all there is, for this part and what is under it.
                real.Append(string.Join('\\', parts[i..]));
                return real.ToString();
            }
            real.Append(name);
            if (i < parts.Length - 1) real.Append('\\');
        }
        return real.ToString();
    }

    static Dictionary<string, string> ToMap(IEnumerable<string> names)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in names) map.TryAdd(n, n);
        return map;
    }

    /// <summary>True when the letters after the drive are all capitals or all small.</summary>
    internal static bool OneCase(string path)
    {
        bool upper = false, lower = false;
        for (int i = 2; i < path.Length; i++)
        {
            if (char.IsUpper(path[i])) upper = true; else if (char.IsLower(path[i])) lower = true;
            if (upper && lower) return false;
        }
        return upper || lower;
    }
}
