using HistoryParser.Core.Util;

namespace HistoryParser.Core.Tests;

/// <summary>A report is handed to someone else: the session token a game is started with is never in it.</summary>
public class SecretsTests
{
    const string Jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IngifQ.c2lnbmF0dXJlLXBhcnQtb2YtdGhlLXRva2Vu";

    [Fact]
    public void The_value_after_the_switch_is_left_out_and_the_switch_stays()
    {
        string masked = Secrets.Mask($"javaw.exe -Xmx4G net.minecraft.client.main.Main --username bob --accessToken {Jwt} --version 1.21.11");
        Assert.DoesNotContain(Jwt, masked);
        Assert.Contains("--accessToken " + Secrets.Hidden, masked);
        Assert.Contains("--username bob", masked);
        Assert.Contains("--version 1.21.11", masked);
    }

    [Theory]
    [InlineData("--accessToken abcdef0123456789abcdef0123456789")]
    [InlineData("--accessToken=abcdef0123456789abcdef0123456789")]
    [InlineData("--accessToken \"abcdef0123456789 abcdef\"")]
    [InlineData("--session token:abcdef0123456789abcdef:0123456789")]
    public void Other_ways_of_writing_it_are_covered(string tail)
    {
        string masked = Secrets.Mask("javaw.exe net.minecraft.client.main.Main " + tail);
        Assert.DoesNotContain("abcdef0123456789", masked);
        Assert.Contains(Secrets.Hidden, masked);
    }

    [Fact]
    public void A_token_is_left_out_wherever_it_stands()
    {
        Assert.DoesNotContain(Jwt, Secrets.Mask("launcher.exe \"" + Jwt + "\" --profile main"));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\cmd.exe /c dir")]
    [InlineData(@"javaw.exe -Xmx4G -jar C:\Users\bob\server.jar nogui")]
    [InlineData("powershell -NoProfile -Command Get-Process")]
    public void A_command_line_without_one_is_unchanged(string commandLine) => Assert.Same(commandLine, Secrets.Mask(commandLine));
}
