using System.Text;

namespace DuckGuard.Core.Logging;

/// <summary>
/// Einfacher File-Logger für DuckGuard (Anforderung UI/Feedback: Log-Datei mit Zeitstempel, Gerät und Aktion).
/// Thread-safe, rotiert nicht automatisch (für v0.1 ausreichend).
/// Log-Pfad: %ProgramData%\DuckGuard\logs\duckguard.log  oder  ./logs/duckguard.log (Fallback ohne Admin)
/// </summary>
public sealed class FileLogger : IDisposable
{
    private readonly string _logPath;
    private readonly object _lock = new();
    private bool _disposed;

    public string LogPath => _logPath;

    public FileLogger(string? logPath = null)
    {
        _logPath = logPath ?? GetDefaultLogPath();
        var dir = Path.GetDirectoryName(_logPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
    }

    private static string GetDefaultLogPath()
    {
        // Versuche ProgramData (erfordert Admin beim ersten Erstellen), sonst lokales Verzeichnis
        try
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            var path = Path.Combine(programData, "DuckGuard", "logs", "duckguard.log");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            return path;
        }
        catch
        {
            var local = Path.Combine(AppContext.BaseDirectory, "logs", "duckguard.log");
            return local;
        }
    }

    public void Info(string message) => Write("INFO", message);
    public void Warn(string message) => Write("WARN", message);
    public void Error(string message, Exception? ex = null)
        => Write("ERROR", ex != null ? $"{message} | Exception: {ex}" : message);

    public void LogDevice(string action, string deviceId, string details)
        => Write("DEVICE", $"{action} | {deviceId} | {details}");

    private void Write(string level, string message)
    {
        if (_disposed) return;
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{level,5}] {message}";
        lock (_lock)
        {
            try
            {
                File.AppendAllText(_logPath, line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
                // Logging darf niemals die Hauptfunktion crashen
            }
        }
        // Zusätzlich immer auf Console (für Debugging wenn als Konsolen-App gestartet)
        Console.WriteLine(line);
    }

    public void Dispose()
    {
        _disposed = true;
    }
}
