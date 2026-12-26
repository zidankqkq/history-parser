using System.Text.RegularExpressions;

namespace HistoryParser.Core.Util;

/// <summary>
/// Minecraft is started with the account's session token on its command line. A report is made to be handed to someone
/// else, and with that token the reader can play as the account until it expires. As a record, what matters is that the
/// switch was there, not what followed it: so the value is left out wherever a command line is kept, shown or exported.
/// </summary>
public static class Secrets
{
    public const string Hidden = "<hidden>";

    // The value of --accessToken or the older --session, quoted or not; and anything shaped like a signed web token
    // (three long base64url parts), which is what the value is, wherever it stands.
    // What separates the switch from its value is a space or an equals sign, a few at most: with no limit, every place
    // in a long run of them is looked back over from the start of the run, and a line of a million "=" never ends.
    static readonly Regex Token = new(
        @"(?<=(?:^|\s)--?(?:accessToken|session)[\s=]{1,16})(?:""[^""]*""|\S+)|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static string Mask(string commandLine) =>
        commandLine.Contains("accessToken", StringComparison.OrdinalIgnoreCase) || commandLine.Contains("session", StringComparison.OrdinalIgnoreCase) ||
        commandLine.Contains("eyJ", StringComparison.Ordinal)
            ? Token.Replace(commandLine, Hidden)
            : commandLine;
}
