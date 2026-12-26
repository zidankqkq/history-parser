namespace HistoryParser.Core.Export;

/// <summary>
/// The rows of a list as plain paths, one to a line: the form other screenshare tools take a list of files in (a
/// <c>paths.txt</c>), so that what this program listed can be handed to them without retyping.
/// </summary>
public static class PathList
{
    /// <summary>
    /// The full paths among <paramref name="paths"/>, each once, in the order met. Records that only have a file name
    /// (<c>?\name.exe</c>) and entries that are not files (<c>[...]</c>) are left out: a list of paths that another
    /// program opens must hold nothing it cannot open.
    /// </summary>
    public static List<string> Of(IEnumerable<string?> paths)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var p in paths)
            if (IsFullPath(p) && seen.Add(p!)) list.Add(p!);
        return list;
    }

    public static bool IsFullPath(string? p) =>
        p is { Length: > 3 } && ((char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\') || (p.StartsWith(@"\\", StringComparison.Ordinal) && p[2] != '?'));

    public static string Text(IEnumerable<string?> paths) => string.Join(Environment.NewLine, Of(paths));
}
