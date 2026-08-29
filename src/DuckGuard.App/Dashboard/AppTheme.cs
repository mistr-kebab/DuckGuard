using Microsoft.Win32;

namespace DuckGuard.App.Dashboard;

public enum AppThemeMode { Light, Dark, System }

internal static class AppTheme
{
    private const string RegPath = @"Software\DuckGuard";
    private const string RegValue = "Theme";

    public static AppThemeMode Current { get; private set; } = AppThemeMode.System;

    public static void Load()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegPath, false);
            var v = key?.GetValue(RegValue) as string;
            if (Enum.TryParse<AppThemeMode>(v, true, out var m)) Current = m;
        }
        catch { Current = AppThemeMode.System; }
    }

    public static void Save(AppThemeMode mode)
    {
        Current = mode;
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RegPath);
            key.SetValue(RegValue, mode.ToString(), RegistryValueKind.String);
        }
        catch { }
    }

    public static bool IsDark
    {
        get
        {
            if (Current == AppThemeMode.Dark) return true;
            if (Current == AppThemeMode.Light) return false;
            // System: check Windows personalization
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", false);
                var v = key?.GetValue("AppsUseLightTheme");
                if (v is int i) return i == 0;
                if (v is byte b) return b == 0;
            }
            catch { }
            return false;
        }
    }

    public static void Apply(Form form)
    {
        bool dark = IsDark;
        form.BackColor = dark ? Color.FromArgb(22, 24, 35) : Color.FromArgb(245, 246, 250);
        // Recursively update known panels if needed — caller should re-apply specific colors via AppColors
    }
}

internal static class AppColors
{
    // Dynamic based on theme
    public static bool IsDark => AppTheme.IsDark;

    public static Color SidebarBg => IsDark ? Color.FromArgb(18, 19, 28) : Color.FromArgb(30, 32, 47);
    public static Color SidebarHover => IsDark ? Color.FromArgb(35, 37, 55) : Color.FromArgb(45, 48, 70);
    public static Color SidebarActive => IsDark ? Color.FromArgb(55, 60, 95) : Color.FromArgb(65, 70, 110);
    public static Color SidebarText => IsDark ? Color.FromArgb(170, 180, 210) : Color.FromArgb(190, 200, 220);
    public static Color SidebarTextActive => Color.White;
    public static Color SidebarSubText => IsDark ? Color.FromArgb(130, 140, 170) : Color.FromArgb(160, 170, 190);

    public static Color Accent => Color.FromArgb(99, 102, 241);
    public static Color AccentHover => Color.FromArgb(79, 82, 221);
    public static Color AccentLight => IsDark ? Color.FromArgb(45, 48, 80) : Color.FromArgb(235, 236, 255);

    public static Color Bg => IsDark ? Color.FromArgb(22, 24, 35) : Color.FromArgb(245, 246, 250);
    public static Color CardBg => IsDark ? Color.FromArgb(32, 34, 50) : Color.White;
    public static Color CardBorder => IsDark ? Color.FromArgb(50, 55, 80) : Color.FromArgb(230, 232, 240);
    public static Color CardHeaderBg => IsDark ? Color.FromArgb(36, 38, 58) : Color.FromArgb(250, 251, 253);

    public static Color TextPrimary => IsDark ? Color.FromArgb(235, 240, 255) : Color.FromArgb(30, 32, 47);
    public static Color TextSecondary => IsDark ? Color.FromArgb(160, 170, 190) : Color.FromArgb(110, 120, 140);
    public static Color TextMuted => IsDark ? Color.FromArgb(130, 140, 165) : Color.FromArgb(150, 160, 180);

    public static Color GridHeaderBg => IsDark ? Color.FromArgb(36, 38, 58) : Color.FromArgb(240, 241, 245);
    public static Color GridHeaderFg => IsDark ? Color.FromArgb(170, 180, 210) : Color.FromArgb(70, 80, 100);
    public static Color GridLine => IsDark ? Color.FromArgb(45, 50, 75) : Color.FromArgb(230, 230, 230);
    public static Color GridSelectionBg => IsDark ? Color.FromArgb(65, 70, 110) : Color.FromArgb(230, 235, 255);
    public static Color GridSelectionFg => IsDark ? Color.White : Color.FromArgb(30, 32, 47);
    public static Color GridAltRow => IsDark ? Color.FromArgb(28, 30, 45) : Color.FromArgb(250, 251, 253);

    public static Color ScoreLow => IsDark ? Color.FromArgb(120, 180, 120) : Color.FromArgb(80, 120, 80);
    public static Color ScoreMedium => IsDark ? Color.FromArgb(120, 140, 240) : Color.FromArgb(80, 100, 200);
    public static Color ScoreWarning => Color.FromArgb(200, 130, 0);
    public static Color ScoreCritical => Color.FromArgb(220, 60, 60);
}
