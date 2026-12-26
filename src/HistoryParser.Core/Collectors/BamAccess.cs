using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using HistoryParser.Core.Models;
using HistoryParser.Core.Native;

namespace HistoryParser.Core.Collectors;

/// <summary>
/// Who may read and write the keys BAM keeps its records in. Changing that leaves the driver running and every setting at its
/// default, so nothing else shows it. Windows itself never denies anyone access to these keys, and gives every account's key
/// the same permissions as the others.
/// </summary>
public static class BamAccess
{
    /// <param name="Rights">What the rule covers, as Windows names it.</param>
    public sealed record Rule(bool Deny, string Sid, RegistryRights Rights);

    /// <param name="Name">What the key is, for a sentence: "the entries of PC\user".</param>
    /// <param name="Rules">Null when the key refused to be opened or its permissions to be read.</param>
    public sealed record KeyAccess(string Path, string Name, IReadOnlyList<Rule>? Rules, DateTime? WrittenUtc = null);

    const string SystemSid = "S-1-5-18";
    const RegistryRights Write = RegistryRights.SetValue;

    /// <summary>One line per key whose permissions are not what Windows sets.</summary>
    /// <param name="elevated">Without administrator rights a closed key is the normal state, so it says nothing.</param>
    public static List<(KeyAccess Key, string Problem)> Judge(IReadOnlyList<KeyAccess> keys, bool elevated)
    {
        var problems = new List<(KeyAccess, string)>();
        bool SystemWrites(KeyAccess k) => k.Rules!.Any(r => !r.Deny && r.Sid == SystemSid && (r.Rights & Write) != 0);
        // Windows' own arrangement is read off the other keys, not assumed: only one that differs from them is reported.
        bool systemNormally = keys.Any(k => k.Rules != null && SystemWrites(k));
        foreach (var key in keys)
        {
            if (key.Rules == null)
            {
                if (elevated) problems.Add((key, "cannot be opened, although this scan runs as administrator"));
                continue;
            }
            var denied = key.Rules.Where(r => r.Deny).ToList();
            if (denied.Count > 0)
                problems.Add((key, "denies access to " + string.Join(", ", denied.Select(r => $"{WinApi.SidToName(r.Sid)} ({r.Rights})").Distinct())));
            else if (systemNormally && !SystemWrites(key))
                problems.Add((key, "no longer lets the SYSTEM account write to it, as the other keys do"));
        }
        return problems;
    }

    public static KeyAccess Read(string path, string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(path);
            if (key == null) return new KeyAccess(path, name, []);
            var rules = key.GetAccessControl(AccessControlSections.Access).GetAccessRules(true, true, typeof(SecurityIdentifier))
                .OfType<RegistryAccessRule>().Select(r => new Rule(r.AccessControlType == AccessControlType.Deny, r.IdentityReference.Value, r.RegistryRights)).ToList();
            return new KeyAccess(path, name, rules, WinApi.GetKeyLastWriteUtc(key));
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException) { return new KeyAccess(path, name, null); }
    }

    internal static void Report(ScanContext ctx, IReadOnlyList<KeyAccess> keys, bool elevated)
    {
        if (keys.Count == 0) return;
        var problems = Judge(keys, elevated);
        int closed = keys.Count(k => k.Rules == null);
        ctx.Check("BAM", "BAM key permissions", problems.Count > 0 ? CheckState.Bad : closed > 0 ? CheckState.Unknown : CheckState.Ok,
            problems.Count > 0 ? string.Join(" ", problems.Select(p => $"{p.Key.Name}: {p.Problem}."))
            : closed > 0 ? "Could not be read - run as administrator to check this." : $"{keys.Count} keys checked: no access denied to anyone.");
        foreach (var (key, problem) in problems)
            ctx.Flag(Severity.High, FindingCategory.AntiForensics, $"BAM permissions changed: {key.Name}",
                $@"HKLM\{key.Path} {problem}. Windows does not set that on BAM's keys. It leaves the BAM driver running and every setting normal while " +
                "entries can no longer be read or changed by those accounts, so what BAM lists for this key may be missing or out of date.", timeUtc: key.WrittenUtc);
    }
}
