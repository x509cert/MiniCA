using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;

namespace MiniCa;

internal sealed record SchannelSystemEvent(DateTimeOffset Timestamp, int Id, long? RecordId,
    int? ProcessId, string Level, string Message);
internal sealed record SchannelEventResult(IReadOnlyList<SchannelSystemEvent> Events, bool Truncated = false);

internal static class SchannelEventLog
{
    internal static readonly TimeSpan CorrelationWindow = TimeSpan.FromSeconds(2);
    private const int MaximumEvents = 50;

    internal static string CreateFilter(DateTimeOffset failureTime)
    {
        string start = (failureTime - CorrelationWindow).UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        string end = (failureTime + CorrelationWindow).UtcDateTime.ToString("O", CultureInfo.InvariantCulture);
        return $"*[System[Provider[@Name='Schannel'] and TimeCreated[@SystemTime >= '{start}' and @SystemTime <= '{end}']]]";
    }

    internal static SchannelEventResult Read(DateTimeOffset failureTime)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Schannel System events are only available on Windows.");
        return ReadWindowsEvents(failureTime);
    }

    [SupportedOSPlatform("windows")]
    private static SchannelEventResult ReadWindowsEvents(DateTimeOffset failureTime)
    {
        var query = new EventLogQuery("System", PathType.LogName, CreateFilter(failureTime))
        {
            ReverseDirection = true,
        };
        using var reader = new EventLogReader(query);
        List<SchannelSystemEvent> events = [];
        while (true)
        {
            using EventRecord? record = reader.ReadEvent(TimeSpan.FromSeconds(2));
            if (record is null) return new SchannelEventResult(events);
            if (events.Count == MaximumEvents) return new SchannelEventResult(events, Truncated: true);
            DateTime timestamp = record.TimeCreated ??
                throw new CaToolException($"Schannel event {record.RecordId} has no creation time and cannot be correlated.");
            string message;
            try
            {
                message = record.FormatDescription() ?? $"No formatted message is available. Event XML: {record.ToXml()}";
            }
            catch (EventLogException ex)
            {
                message = $"Could not format the event message: {ex.Message}\nEvent XML: {record.ToXml()}";
            }
            events.Add(new SchannelSystemEvent(new DateTimeOffset(timestamp), record.Id,
                record.RecordId, record.ProcessId, record.LevelDisplayName ?? $"Level {record.Level}", message));
        }
    }
}
