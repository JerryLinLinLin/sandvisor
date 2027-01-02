using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Sandvisor.Tests.Helpers;

/// <summary>Remembers which log events were written, for behavior that only the log shows.</summary>
internal sealed class EventRecorder : ILoggerProvider, ILogger
{
    private readonly ConcurrentQueue<(int EventId, LogLevel Level)> _events = new();

    public int Count(int eventId, LogLevel level) => _events.Count(entry => entry == (eventId, level));

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter) => _events.Enqueue((eventId.Id, logLevel));

    public void Dispose()
    {
    }
}
