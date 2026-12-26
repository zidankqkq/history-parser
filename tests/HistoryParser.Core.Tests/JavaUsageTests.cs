using HistoryParser.Core.Collectors;

namespace HistoryParser.Core.Tests;

public class JavaUsageTests
{
    [Fact]
    public void A_real_stamp_reads_as_the_runtime_folder_and_its_last_start()
    {
        // Copied from the dev PC's %ProgramData%\Oracle\Java\.oracle_jre_usage\cce3fe3b0d8d8c5c.timestamp (2026-12-17).
        var stamp = JavaUsageCollector.ParseStamp("C:\\Program Files (x86)\\Java\\jre1.8.0_491\r\n1797124978739\r\n");
        Assert.NotNull(stamp);
        Assert.Equal(@"C:\Program Files (x86)\Java\jre1.8.0_491", stamp.Value.JavaHome);
        Assert.Equal(new DateTime(2026, 12, 13, 1, 22, 58, 739, DateTimeKind.Utc), stamp.Value.LastUsedUtc);
        Assert.Equal("", stamp.Value.Remainder);
    }

    [Theory]
    [InlineData("C:\\Java\\jre8\nnot a time", "not a time")]
    [InlineData("C:\\Java\\jre8\n12345", "12345")]            // 1970: not a plausible time
    [InlineData("C:\\Java\\jre8\n99999999999999", "99999999999999")] // far in the future
    [InlineData("C:\\Java\\jre8", "")]
    public void A_value_that_is_not_a_time_is_kept_as_text(string text, string rest)
    {
        var stamp = JavaUsageCollector.ParseStamp(text);
        Assert.NotNull(stamp);
        Assert.Null(stamp.Value.LastUsedUtc);
        Assert.Equal(rest, stamp.Value.Remainder);
    }

    [Fact]
    public void An_empty_stamp_is_skipped() => Assert.Null(JavaUsageCollector.ParseStamp("\r\n \n"));
}
