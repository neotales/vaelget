//! Terminal color capability detection and zero-cyan ANSI styling helpers for `vget`.
//!
//! The palette intentionally avoids cyan/teal/sky hues (`HSL 165°–205°` at meaningful
//! saturation), supports 24-bit TrueColor, falls back to 8-bit xterm-256, and emits plain
//! text when color is disabled or output is piped.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::IsTerminal;

use clap::ValueEnum;
use vaelget_manifest::{DemandRisk, DemandsReport};

/// Returns `true` for characters that must never reach a terminal unescaped.
///
/// This covers C0/C1 control characters (including ESC, CR, LF, BEL, BS, TAB, DEL, and
/// 8-bit CSI), Unicode bidirectional overrides/isolates/embeddings/marks, and Unicode line
/// or paragraph separators.
fn is_terminal_unsafe(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2028}'
                | '\u{2029}'
        )
}

/// Escapes terminal control and bidi-override characters in untrusted text.
///
/// Bytes `<= 0xFF` are rendered as `\xNN` (for example `\x1b`, `\x07`, `\x9b`); higher
/// code points are rendered as `\u{NNNN}` (for example `\u{202e}`). All normal printable
/// Unicode characters are preserved unchanged. The output is deterministic and fail-closed.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_terminal_unsafe(ch) {
            let code = u32::from(ch);
            if code <= 0xFF {
                let _ = write!(out, "\\x{code:02x}");
            } else {
                let _ = write!(out, "\\u{{{code:04x}}}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// CLI `--color` output mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ColorMode {
    /// Enable color when the terminal supports it (respecting `NO_COLOR`, `CLICOLOR`, `TERM`).
    #[default]
    Auto,
    /// Always emit ANSI color sequences.
    Always,
    /// Never emit ANSI color sequences.
    Never,
}

/// Resolved ANSI color capability for an output stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorLevel {
    /// Plain text with no escape sequences.
    None,
    /// 8-bit xterm-256 foreground colors (`\x1b[38;5;Nm`).
    Ansi256,
    /// 24-bit TrueColor foreground colors (`\x1b[38;2;R;G;Bm`).
    TrueColor,
}

/// Semantic color role in the verified zero-cyan Vaelget CLI palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Package ID / brand accent (House Purple `#A855F7`, xterm `135`).
    Brand,
    /// Version / category label (Royal Cobalt `#60A5FA`, xterm `75`).
    Version,
    /// Success / low risk (Emerald Green `#4ADE80`, xterm `78`).
    Success,
    /// Warning / medium risk (Warm Amber `#FBBF24`, xterm `214`).
    Warning,
    /// Error / high risk (Crimson Rose `#F43F5E`, xterm `203`).
    Danger,
    /// Muted labels and details (Neutral Gray `#8A8A8A`, xterm `245`).
    Muted,
}

impl Role {
    /// Returns the verified 24-bit TrueColor RGB triplet for this role.
    #[must_use]
    pub const fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Brand => (168, 85, 247),
            Self::Version => (96, 165, 250),
            Self::Success => (74, 222, 128),
            Self::Warning => (251, 191, 36),
            Self::Danger => (244, 63, 94),
            Self::Muted => (138, 138, 138),
        }
    }

    /// Returns the verified 8-bit xterm-256 color index for this role.
    #[must_use]
    pub const fn ansi256(self) -> u8 {
        match self {
            Self::Brand => 135,
            Self::Version => 75,
            Self::Success => 78,
            Self::Warning => 214,
            Self::Danger => 203,
            Self::Muted => 245,
        }
    }
}

/// Prompt shown when a package's unaccepted demands require explicit confirmation.
pub const DEMAND_PROMPT: &str = "Accept these demands and continue? [y/N]: ";

/// Detects the ANSI color level from the CLI mode, terminal state, Windows VT support,
/// and an environment lookup function.
///
/// Precedence:
/// 1. [`ColorMode::Never`] always returns [`ColorLevel::None`].
/// 2. In [`ColorMode::Auto`], `NO_COLOR` (non-empty), `CLICOLOR=0`, and `TERM=dumb` disable color.
/// 3. `FORCE_COLOR` / `CLICOLOR_FORCE` (non-empty and not `"0"`) enable color even without a TTY.
/// 4. Otherwise [`ColorMode::Auto`] requires `is_tty` (and on Windows a usable VT console or
///    known VT-capable environment).
/// 5. `TrueColor` is selected for known truecolor terminals, `FORCE_COLOR=3`, or `COLORTERM`
///    advertising `truecolor`/`24bit`; otherwise [`ColorLevel::Ansi256`].
pub fn detect_color_level<F>(
    mode: ColorMode,
    is_tty: bool,
    windows_vt_ok: bool,
    env_lookup: F,
) -> ColorLevel
where
    F: Fn(&str) -> Option<String>,
{
    detect_color_level_for_os(mode, is_tty, cfg!(windows), windows_vt_ok, env_lookup)
}

/// Pure color-level detection parameterized by the target OS, used by [`detect_color_level`]
/// and by tests that exercise both Unix and Windows behavior on any host.
fn detect_color_level_for_os<F>(
    mode: ColorMode,
    is_tty: bool,
    is_windows: bool,
    windows_vt_ok: bool,
    env_lookup: F,
) -> ColorLevel
where
    F: Fn(&str) -> Option<String>,
{
    if mode == ColorMode::Never {
        return ColorLevel::None;
    }

    let nonempty = |key: &str| env_lookup(key).is_some_and(|value| !value.is_empty());

    if mode == ColorMode::Auto {
        if nonempty("NO_COLOR") {
            return ColorLevel::None;
        }
        if env_lookup("CLICOLOR").as_deref() == Some("0") {
            return ColorLevel::None;
        }
        if env_lookup("TERM").as_deref().map(str::trim) == Some("dumb") {
            return ColorLevel::None;
        }
    }

    let force_color = env_lookup("FORCE_COLOR").filter(|value| !value.is_empty() && value != "0");
    let clicolor_force =
        env_lookup("CLICOLOR_FORCE").filter(|value| !value.is_empty() && value != "0");
    let forced = force_color.is_some() || clicolor_force.is_some();

    if mode == ColorMode::Auto && !forced {
        if !is_tty {
            return ColorLevel::None;
        }
        if is_windows {
            let windows_ok = windows_vt_ok
                || supports_truecolor(&env_lookup)
                || nonempty("ANSICON")
                || env_lookup("ConEmuANSI").is_some_and(|value| value.eq_ignore_ascii_case("ON"))
                || nonempty("TERM");
            if !windows_ok {
                return ColorLevel::None;
            }
        }
    }

    if force_color.as_deref() == Some("3") {
        return ColorLevel::TrueColor;
    }
    if supports_truecolor(&env_lookup) {
        ColorLevel::TrueColor
    } else {
        ColorLevel::Ansi256
    }
}

fn supports_truecolor<F>(env_lookup: &F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let nonempty = |key: &str| env_lookup(key).is_some_and(|value| !value.is_empty());

    if let Some(colorterm) = env_lookup("COLORTERM") {
        let lower = colorterm.to_ascii_lowercase();
        if lower.contains("truecolor") || lower.contains("24bit") {
            return true;
        }
    }
    if nonempty("WT_SESSION") {
        return true;
    }
    if let Some(term_program) = env_lookup("TERM_PROGRAM") {
        let lower = term_program.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "wezterm"
                | "iterm.app"
                | "vscode"
                | "hyper"
                | "ghostty"
                | "alacritty"
                | "kitty"
                | "rio"
                | "warpterminal"
                | "tabby"
                | "contour"
        ) {
            return true;
        }
    }
    if let Some(term) = env_lookup("TERM") {
        let lower = term.to_ascii_lowercase();
        if ["direct", "kitty", "alacritty", "wezterm", "ghostty"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            return true;
        }
    }
    if nonempty("KONSOLE_VERSION") {
        return true;
    }
    if let Some(vte) = env_lookup("VTE_VERSION")
        && vte
            .trim()
            .parse::<u32>()
            .is_ok_and(|version| version >= 3600)
    {
        return true;
    }
    env_lookup("FORCE_COLOR").as_deref() == Some("3")
}

/// Styles `text` with the given semantic [`Role`] and optional bold weight at `level`.
///
/// Emits separate SGR sequences for bold and foreground color so callers and tests can
/// reliably detect `\x1b[38;5;` / `\x1b[38;2;` foreground sequences. Returns `text` unchanged
/// for [`ColorLevel::None`].
#[must_use]
pub fn paint(level: ColorLevel, role: Role, text: &str, bold: bool) -> String {
    match level {
        ColorLevel::None => text.to_owned(),
        ColorLevel::Ansi256 => {
            let bold_prefix = if bold { "\x1b[1m" } else { "" };
            format!("{bold_prefix}\x1b[38;5;{}m{text}\x1b[0m", role.ansi256())
        }
        ColorLevel::TrueColor => {
            let (r, g, b) = role.rgb();
            let bold_prefix = if bold { "\x1b[1m" } else { "" };
            format!("{bold_prefix}\x1b[38;2;{r};{g};{b}m{text}\x1b[0m")
        }
    }
}

/// Styles text as bold default foreground at `level`.
#[must_use]
pub fn bold(level: ColorLevel, text: &str) -> String {
    match level {
        ColorLevel::None => text.to_owned(),
        _ => format!("\x1b[1m{text}\x1b[0m"),
    }
}

/// Resolves the color level for stdout using process terminal state and environment.
#[must_use]
pub fn stdout_color(mode: ColorMode) -> ColorLevel {
    resolve_color_level(mode, std::io::stdout().is_terminal())
}

/// Resolves the color level for stderr using process terminal state and environment.
#[must_use]
pub fn stderr_color(mode: ColorMode) -> ColorLevel {
    resolve_color_level(mode, std::io::stderr().is_terminal())
}

fn resolve_color_level(mode: ColorMode, is_tty: bool) -> ColorLevel {
    #[cfg(windows)]
    let windows_vt_ok = is_tty && anstyle_query::windows::enable_ansi_colors().unwrap_or(false);
    #[cfg(not(windows))]
    let windows_vt_ok = false;
    detect_color_level(mode, is_tty, windows_vt_ok, |key| std::env::var(key).ok())
}

fn risk_label(risk: DemandRisk) -> &'static str {
    match risk {
        DemandRisk::Low => "LOW",
        DemandRisk::Medium => "MEDIUM",
        DemandRisk::High => "HIGH",
    }
}

fn risk_role(risk: DemandRisk) -> Role {
    match risk {
        DemandRisk::Low => Role::Success,
        DemandRisk::Medium => Role::Warning,
        DemandRisk::High => Role::Danger,
    }
}

/// Category column width shared by styled and plain demands reports.
#[must_use]
pub fn demands_category_width(report: &DemandsReport) -> usize {
    report
        .items
        .iter()
        .map(|item| item.category.label().len())
        .max()
        .unwrap_or(8)
        .clamp(8, 18)
}

/// Renders a [`DemandsReport`] with aligned columns and palette-aware ANSI styling.
///
/// Item indices present in `unaccepted_indices` receive an inline bold amber
/// `[approval required]` marker instead of a second category listing. Pass an empty set for
/// read-only commands like `vget demands`, `inspect`, and `plan`.
#[must_use]
pub fn render_demands_report(
    report: &DemandsReport,
    unaccepted_indices: &BTreeSet<usize>,
    level: ColorLevel,
) -> String {
    let mut out = String::new();
    let package_id = sanitize_terminal_text(report.package_id.as_str());
    let version = sanitize_terminal_text(&report.version);
    let target = sanitize_terminal_text(&report.target.to_string());
    let _ = writeln!(
        out,
        "Demands for {} {}",
        paint(level, Role::Brand, &package_id, true),
        paint(level, Role::Version, &version, false)
    );
    let scope_label = format!("{:<5}", "Scope");
    let _ = writeln!(
        out,
        "  {}  {} · {}",
        paint(level, Role::Muted, &scope_label, false),
        report.scope.display_label(),
        target
    );
    let risk_label_text = format!("{:<5}", "Risk");
    let _ = writeln!(
        out,
        "  {}  {}",
        paint(level, Role::Muted, &risk_label_text, false),
        paint(
            level,
            risk_role(report.highest_risk),
            risk_label(report.highest_risk),
            true
        )
    );
    out.push('\n');

    let cat_width = demands_category_width(report);
    let detail_indent = " ".repeat(2 + 6 + 2 + cat_width + 2);
    for (index, item) in report.items.iter().enumerate() {
        let risk_text = format!("{:<6}", risk_label(item.risk));
        let category = sanitize_terminal_text(item.category.label());
        let summary = sanitize_terminal_text(&item.summary);
        let detail = sanitize_terminal_text(&item.detail);
        let cat_text = format!("{:<cat_width$}", category);
        let _ = write!(
            out,
            "  {}  {}  {}",
            paint(level, risk_role(item.risk), &risk_text, true),
            paint(level, Role::Version, &cat_text, false),
            summary
        );
        if !item.declared {
            out.push_str(&paint(level, Role::Muted, " (inferred)", false));
        }
        if unaccepted_indices.contains(&index) {
            out.push(' ');
            out.push_str(&paint(level, Role::Warning, "[approval required]", true));
        }
        out.push('\n');
        if !item.detail.is_empty() && item.detail != item.summary {
            let _ = writeln!(
                out,
                "{detail_indent}{}",
                paint(level, Role::Muted, &detail, false)
            );
        }
    }
    out
}

/// Renders the bold crimson warning block for unaccepted privileged `vael:*` script modules.
#[must_use]
pub fn render_demands_warning(modules: &[String], level: ColorLevel) -> String {
    if modules.is_empty() {
        return String::new();
    }
    let modules = modules
        .iter()
        .map(|module| sanitize_terminal_text(module))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "\n{}: privileged `vael:*` script modules ({}) run with host access outside SafeRoot and are not tracked or rolled back by vaelget-state.\n",
        paint(level, Role::Danger, "WARNING", true),
        paint(level, Role::Danger, &modules, true)
    )
}

/// Renders the stderr acceptance summary (without the final prompt) for interactive runs,
/// including JSON-mode interactive prompts.
#[must_use]
pub fn render_approval_prompt(
    modules: &[String],
    categories: &[String],
    level: ColorLevel,
) -> String {
    let mut msg = String::from("Acceptance required for package demands:\n");
    for module in modules {
        let _ = writeln!(
            msg,
            "  * privileged script module: {}",
            sanitize_terminal_text(module)
        );
    }
    if !modules.is_empty() {
        msg.push_str(&render_demands_warning(modules, level));
    }
    for category in categories {
        let _ = writeln!(msg, "  * {}", sanitize_terminal_text(category));
    }
    msg
}

/// Sanitizes an error message and prefixes it with a bold crimson `error:` label.
#[must_use]
pub fn format_error(message: &str, level: ColorLevel) -> String {
    format!(
        "{} {}",
        paint(level, Role::Danger, "error:", true),
        sanitize_terminal_text(message)
    )
}

/// Formats the `error: <message>` line for stderr with a bold crimson prefix.
#[must_use]
pub fn style_error(message: &str, level: ColorLevel) -> String {
    format_error(message, level)
}

/// Formats one `vget registry list` row with sanitized feed name and location.
#[must_use]
pub fn render_registry_row(
    name: &str,
    location: &str,
    is_default: bool,
    level: ColorLevel,
) -> String {
    let name = sanitize_terminal_text(name);
    let location = sanitize_terminal_text(location);
    let mut line = format!(
        "{} {} {location}",
        paint(level, Role::Brand, &name, true),
        paint(level, Role::Muted, "->", false)
    );
    if is_default {
        line.push(' ');
        line.push_str(&paint(level, Role::Success, "(default)", false));
    }
    line
}

/// Formats one `vget list` row with sanitized package id, version, and scope.
#[must_use]
pub fn render_package_status(id: &str, version: &str, scope: &str) -> String {
    format!(
        "{} {} ({})",
        sanitize_terminal_text(id),
        sanitize_terminal_text(version),
        sanitize_terminal_text(scope)
    )
}

/// Formats one `vget list` row, appending an amber `[pinned]` marker when pinned.
///
/// Unpinned rows are identical to [`render_package_status`] so plain-mode output is stable.
#[must_use]
pub fn render_package_status_with_pin(
    id: &str,
    version: &str,
    scope: &str,
    pinned: bool,
    level: ColorLevel,
) -> String {
    let base = render_package_status(id, version, scope);
    if pinned {
        format!("{base} {}", paint(level, Role::Warning, "[pinned]", true))
    } else {
        base
    }
}

/// Formats one compact `id|version|scope|pinned` row with no ANSI escapes.
#[must_use]
pub fn render_compact_package_row(id: &str, version: &str, scope: &str, pinned: bool) -> String {
    let field = |value: &str| sanitize_terminal_text(value).replace('|', "_");
    format!(
        "{}|{}|{}|{}",
        field(id),
        field(version),
        field(scope),
        if pinned { "true" } else { "false" }
    )
}

/// Styles a `NEW` / `ESCALATED` demand-change line for interactive upgrade output.
#[must_use]
pub fn style_demand_change(change: &str, level: ColorLevel) -> String {
    let change = sanitize_terminal_text(change);
    if let Some(rest) = change.strip_prefix("NEW ") {
        format!("{} {rest}", paint(level, Role::Warning, "NEW", true))
    } else if let Some(rest) = change.strip_prefix("ESCALATED ") {
        format!("{} {rest}", paint(level, Role::Danger, "ESCALATED", true))
    } else {
        change
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use vaelget_core::{InstallScope, PackageId, TargetArch, TargetOs, TargetTriple};
    use vaelget_manifest::{DemandCategory, DemandItem};

    fn detect(
        mode: ColorMode,
        is_tty: bool,
        windows_vt_ok: bool,
        vars: &[(&str, &str)],
    ) -> ColorLevel {
        detect_for_os(mode, is_tty, cfg!(windows), windows_vt_ok, vars)
    }

    fn detect_for_os(
        mode: ColorMode,
        is_tty: bool,
        is_windows: bool,
        windows_vt_ok: bool,
        vars: &[(&str, &str)],
    ) -> ColorLevel {
        let map: BTreeMap<String, String> = vars
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        detect_color_level_for_os(mode, is_tty, is_windows, windows_vt_ok, |key| {
            map.get(key).cloned()
        })
    }

    #[test]
    fn color_detection_honors_disabling_signals() {
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("NO_COLOR", "1")]),
            ColorLevel::None
        );
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("CLICOLOR", "0")]),
            ColorLevel::None
        );
        assert_eq!(
            detect(
                ColorMode::Auto,
                true,
                false,
                &[("TERM", "dumb"), ("COLORTERM", "truecolor")]
            ),
            ColorLevel::None
        );
        assert_eq!(
            detect(ColorMode::Auto, false, true, &[("COLORTERM", "truecolor")]),
            ColorLevel::None
        );
        assert_eq!(
            detect(ColorMode::Never, true, true, &[("COLORTERM", "truecolor")]),
            ColorLevel::None
        );
    }

    #[test]
    fn color_detection_honors_force_and_terminal_capabilities() {
        assert_eq!(
            detect(ColorMode::Auto, false, false, &[("FORCE_COLOR", "1")]),
            ColorLevel::Ansi256
        );
        assert_eq!(
            detect(ColorMode::Auto, false, false, &[("FORCE_COLOR", "3")]),
            ColorLevel::TrueColor
        );
        assert_eq!(
            detect(
                ColorMode::Always,
                false,
                false,
                &[("COLORTERM", "truecolor")]
            ),
            ColorLevel::TrueColor
        );
        assert_eq!(
            detect(ColorMode::Always, false, false, &[]),
            ColorLevel::Ansi256
        );
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("COLORTERM", "truecolor")]),
            ColorLevel::TrueColor
        );
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("WT_SESSION", "1")]),
            ColorLevel::TrueColor
        );
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("TERM_PROGRAM", "WezTerm")]),
            ColorLevel::TrueColor
        );
        assert_eq!(
            detect(ColorMode::Auto, true, false, &[("TERM", "xterm-256color")]),
            ColorLevel::Ansi256
        );
        // Windows VT fallback: no TERM/env and no VT support means no color.
        assert_eq!(
            detect_color_level(ColorMode::Auto, true, false, |_| None),
            if cfg!(windows) {
                ColorLevel::None
            } else {
                ColorLevel::Ansi256
            }
        );

        // Explicitly exercise both OS branches regardless of the host platform.
        for is_windows in [false, true] {
            assert_eq!(
                detect_for_os(
                    ColorMode::Auto,
                    true,
                    is_windows,
                    false,
                    &[("COLORTERM", "truecolor")]
                ),
                ColorLevel::TrueColor
            );
            assert_eq!(
                detect_for_os(
                    ColorMode::Auto,
                    true,
                    is_windows,
                    false,
                    &[("WT_SESSION", "1")]
                ),
                ColorLevel::TrueColor
            );
            assert_eq!(
                detect_for_os(
                    ColorMode::Auto,
                    true,
                    is_windows,
                    false,
                    &[("TERM_PROGRAM", "WezTerm")]
                ),
                ColorLevel::TrueColor
            );
            assert_eq!(
                detect_for_os(
                    ColorMode::Auto,
                    true,
                    is_windows,
                    false,
                    &[("TERM", "xterm-256color")]
                ),
                ColorLevel::Ansi256
            );
        }
        assert_eq!(
            detect_for_os(ColorMode::Auto, true, true, true, &[]),
            ColorLevel::Ansi256
        );
        assert_eq!(
            detect_for_os(ColorMode::Auto, true, true, false, &[]),
            ColorLevel::None
        );
        assert_eq!(
            detect_for_os(ColorMode::Auto, true, false, false, &[]),
            ColorLevel::Ansi256
        );
    }

    /// Converts an xterm-256 palette index (16..=255) to its RGB triplet.
    fn xterm256_rgb(index: u8) -> (u8, u8, u8) {
        assert!(index >= 16, "base ANSI indices are not part of the palette");
        if index >= 232 {
            let level = 8 + 10 * (u16::from(index) - 232);
            let value = u8::try_from(level).unwrap();
            (value, value, value)
        } else {
            let cube = index - 16;
            let steps = [0u8, 95, 135, 175, 215, 255];
            let r = steps[usize::from(cube / 36)];
            let g = steps[usize::from((cube / 6) % 6)];
            let b = steps[usize::from(cube % 6)];
            (r, g, b)
        }
    }

    /// Converts RGB to `(hue_degrees, saturation_0_to_1)`.
    fn rgb_to_hsl_sat_hue(rgb: (u8, u8, u8)) -> (f64, f64) {
        let r = f64::from(rgb.0) / 255.0;
        let g = f64::from(rgb.1) / 255.0;
        let b = f64::from(rgb.2) / 255.0;
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        let lightness = (max + min) / 2.0;
        let saturation = if delta == 0.0 {
            0.0
        } else {
            delta / (1.0 - (2.0 * lightness - 1.0).abs())
        };
        let hue = if delta == 0.0 {
            0.0
        } else if max == r {
            60.0 * (((g - b) / delta) % 6.0)
        } else if max == g {
            60.0 * ((b - r) / delta + 2.0)
        } else {
            60.0 * ((r - g) / delta + 4.0)
        };
        let hue = if hue < 0.0 { hue + 360.0 } else { hue };
        (hue, saturation)
    }

    #[test]
    fn palette_is_strictly_zero_cyan_for_truecolor_and_xterm256() {
        let roles = [
            Role::Brand,
            Role::Version,
            Role::Success,
            Role::Warning,
            Role::Danger,
            Role::Muted,
        ];
        for role in roles {
            for (label, rgb) in [
                ("truecolor", role.rgb()),
                ("xterm256", xterm256_rgb(role.ansi256())),
            ] {
                let (hue, saturation) = rgb_to_hsl_sat_hue(rgb);
                if saturation >= 0.15 {
                    assert!(
                        !(165.0..=205.0).contains(&hue),
                        "{role:?} {label} rgb={rgb:?} has forbidden cyan hue {hue:.2}° (sat {saturation:.2})"
                    );
                }
            }
        }
        // Verified palette literals from the design constraint.
        assert_eq!(Role::Brand.rgb(), (168, 85, 247));
        assert_eq!(Role::Brand.ansi256(), 135);
        assert_eq!(Role::Version.rgb(), (96, 165, 250));
        assert_eq!(Role::Version.ansi256(), 75);
        assert_eq!(Role::Success.rgb(), (74, 222, 128));
        assert_eq!(Role::Success.ansi256(), 78);
        assert_eq!(Role::Warning.rgb(), (251, 191, 36));
        assert_eq!(Role::Warning.ansi256(), 214);
        assert_eq!(Role::Danger.rgb(), (244, 63, 94));
        assert_eq!(Role::Danger.ansi256(), 203);
        assert_eq!(Role::Muted.rgb(), (138, 138, 138));
        assert_eq!(Role::Muted.ansi256(), 245);
    }

    fn sample_report() -> DemandsReport {
        DemandsReport {
            package_id: PackageId::new("jqlang/jq").unwrap(),
            version: "1.8.2".to_owned(),
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Windows, TargetArch::X86_64, Some("msvc".into()))
                .unwrap(),
            items: vec![
                DemandItem {
                    category: DemandCategory::Scope,
                    risk: DemandRisk::Low,
                    summary: "user-scoped installation".to_owned(),
                    detail: "confined to current user directories and user services".to_owned(),
                    declared: false,
                },
                DemandItem {
                    category: DemandCategory::Network,
                    risk: DemandRisk::Medium,
                    summary: "downloads external upstream artifact(s) with SHA-256 verification"
                        .to_owned(),
                    detail: "sources declared: 6".to_owned(),
                    declared: true,
                },
            ],
            highest_risk: DemandRisk::Medium,
        }
    }

    #[test]
    fn renders_plain_text_without_escapes() {
        let report = sample_report();
        let rendered = render_demands_report(&report, &BTreeSet::new(), ColorLevel::None);
        assert!(!rendered.contains("\x1b["), "{rendered}");
        assert_eq!(rendered, report.format_human());
        assert!(rendered.contains("Demands for jqlang/jq 1.8.2"));
        assert!(rendered.contains("Scope  user · windows-x86_64-msvc"));
        assert!(rendered.contains("Risk   MEDIUM"));
        assert!(rendered.contains("user-scoped installation (inferred)"));
        assert!(rendered.contains("\n                    confined to current user"));
    }

    #[test]
    fn renders_ansi256_without_truecolor_sequences() {
        let report = sample_report();
        let rendered = render_demands_report(&report, &BTreeSet::new(), ColorLevel::Ansi256);
        assert!(rendered.contains("\x1b[38;5;"), "{rendered}");
        assert!(rendered.contains("\x1b[38;5;135m"), "{rendered}");
        assert!(!rendered.contains("\x1b[38;2;"), "{rendered}");
    }

    #[test]
    fn renders_truecolor_with_rgb_sequences() {
        let report = sample_report();
        let rendered = render_demands_report(&report, &BTreeSet::new(), ColorLevel::TrueColor);
        assert!(rendered.contains("\x1b[38;2;"), "{rendered}");
        assert!(rendered.contains("\x1b[38;2;168;85;247m"), "{rendered}");
        assert!(rendered.contains("\x1b[38;2;96;165;250m"), "{rendered}");
        assert!(rendered.contains("\x1b[38;2;251;191;36m"), "{rendered}");
        assert!(!rendered.contains("\x1b[36m") && !rendered.contains("\x1b[96m"));
    }

    #[test]
    fn approval_marker_is_inline_without_duplicate_listing() {
        let report = sample_report();
        let unaccepted = BTreeSet::from([1usize]);
        let rendered = render_demands_report(&report, &unaccepted, ColorLevel::TrueColor);
        assert!(rendered.contains("[approval required]"), "{rendered}");
        let network_line = rendered
            .lines()
            .find(|line| line.contains("downloads external upstream"))
            .expect("network row");
        assert!(
            network_line.contains("[approval required]"),
            "{network_line}"
        );
        assert!(!rendered.contains("Acceptance required for package demands:"));
        assert!(!rendered.contains("  * network"));
    }

    #[test]
    fn warning_block_styles_privileged_modules() {
        let warning = render_demands_warning(
            &["vael:fs".to_owned(), "vael:exec".to_owned()],
            ColorLevel::TrueColor,
        );
        assert!(warning.contains("WARNING"), "{warning}");
        assert!(warning.contains("vael:fs, vael:exec"), "{warning}");
        assert!(warning.contains("SafeRoot"), "{warning}");
        assert!(warning.contains("rolled back"), "{warning}");
        assert!(warning.contains("\x1b[38;2;244;63;94m"), "{warning}");
        assert_eq!(
            render_demands_warning(&["vael:fs".to_owned()], ColorLevel::None),
            "\nWARNING: privileged `vael:*` script modules (vael:fs) run with host access outside SafeRoot and are not tracked or rolled back by vaelget-state.\n"
        );
    }

    const HOSTILE_SUMMARY: &str =
        "safe \x1b[32mfake\x1b[0m \x1b]0;title\x07 \u{009B}2J\r\n  LOW  scope  safe \u{202E}evil";
    const HOSTILE_DETAIL: &str = "detail \x1b[31mred\x1b[0m\u{202E}";

    fn hostile_report() -> DemandsReport {
        DemandsReport {
            package_id: PackageId::new("acme/tool").unwrap(),
            version: "1.0.0\x1b[2K\u{202E}".to_owned(),
            scope: InstallScope::User,
            target: TargetTriple::new(TargetOs::Linux, TargetArch::X86_64, None).unwrap(),
            items: vec![DemandItem {
                category: DemandCategory::Network,
                risk: DemandRisk::Medium,
                summary: HOSTILE_SUMMARY.to_owned(),
                detail: HOSTILE_DETAIL.to_owned(),
                declared: true,
            }],
            highest_risk: DemandRisk::Medium,
        }
    }

    fn assert_no_raw_hostile_chars(output: &str) {
        for forbidden in ['\x07', '\u{009B}', '\r', '\u{202E}', '\u{2028}', '\u{2029}'] {
            assert!(
                !output.contains(forbidden),
                "raw control U+{:04X} leaked into output:\n{output}",
                u32::from(forbidden)
            );
        }
    }

    fn assert_only_allowed_sgr(output: &str) {
        let bytes = output.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                assert_eq!(
                    bytes.get(i + 1),
                    Some(&b'['),
                    "unexpected non-SGR ESC sequence:\n{output}"
                );
                let rest = &output[i + 2..];
                let end = rest
                    .find('m')
                    .map(|offset| i + 2 + offset)
                    .expect("unterminated escape sequence");
                let params = &output[i + 2..end];
                assert!(
                    params == "0"
                        || params == "1"
                        || params.starts_with("38;5;")
                        || params.starts_with("38;2;"),
                    "unexpected SGR parameters {params:?}:\n{output}"
                );
                i = end + 1;
            } else {
                i += 1;
            }
        }
    }

    fn assert_rendered_is_safe(output: &str, level: ColorLevel) {
        assert_no_raw_hostile_chars(output);
        match level {
            ColorLevel::None => {
                assert!(!output.contains('\x1b'), "plain text leaked ESC:\n{output}")
            }
            ColorLevel::Ansi256 | ColorLevel::TrueColor => {
                assert!(
                    output.contains('\x1b'),
                    "styled output missing ANSI:\n{output}"
                );
                assert_only_allowed_sgr(output);
            }
        }
    }

    #[test]
    fn sanitize_terminal_text_escapes_controls_and_preserves_unicode() {
        assert_eq!(
            sanitize_terminal_text("a\x1b[32mb\x07c\u{009B}2Jd\re\nf\tg\x7fh\u{202E}i"),
            "a\\x1b[32mb\\x07c\\x9b2Jd\\x0de\\x0af\\x09g\\x7fh\\u{202e}i"
        );
        assert_eq!(
            sanitize_terminal_text("café · `code` Software\\NeoTales\\AdvancedVpkg"),
            "café · `code` Software\\NeoTales\\AdvancedVpkg"
        );
    }

    #[test]
    fn render_demands_report_escapes_adversarial_fields_in_all_color_modes() {
        let report = hostile_report();
        for level in [ColorLevel::None, ColorLevel::Ansi256, ColorLevel::TrueColor] {
            let rendered = render_demands_report(&report, &BTreeSet::new(), level);
            assert_rendered_is_safe(&rendered, level);
            assert!(
                rendered.contains("\\x1b[2K\\u{202e}"),
                "version escapes missing:\n{rendered}"
            );
            assert!(
                rendered.contains("\\x1b[32mfake\\x1b[0m \\x1b]0;title\\x07 \\x9b2J\\x0d\\x0a  LOW  scope  safe \\u{202e}evil"),
                "summary escapes missing:\n{rendered}"
            );
            assert!(
                rendered.contains("detail \\x1b[31mred\\x1b[0m\\u{202e}"),
                "detail escapes missing:\n{rendered}"
            );
            assert!(
                !rendered
                    .lines()
                    .any(|line| line.trim_start().starts_with("LOW  scope  safe")),
                "forged line was injected:\n{rendered}"
            );
            if level == ColorLevel::None {
                assert_eq!(rendered, report.format_human());
            }
        }
    }

    #[test]
    fn render_demands_warning_escapes_adversarial_module_names() {
        let modules = vec![
            "vael:fs".to_owned(),
            "vael:exec\x1b[31m\u{202E}\x07".to_owned(),
        ];
        for level in [ColorLevel::None, ColorLevel::Ansi256, ColorLevel::TrueColor] {
            let rendered = render_demands_warning(&modules, level);
            assert_rendered_is_safe(&rendered, level);
            assert!(
                rendered.contains("vael:fs, vael:exec\\x1b[31m\\u{202e}\\x07"),
                "module escapes missing:\n{rendered}"
            );
        }
    }

    #[test]
    fn render_approval_prompt_escapes_adversarial_modules_and_categories() {
        let modules = vec!["vael:exec\x1b[31m\u{202E}\x07".to_owned()];
        let categories = vec![format!("network: {HOSTILE_SUMMARY}")];
        for level in [ColorLevel::None, ColorLevel::Ansi256, ColorLevel::TrueColor] {
            let rendered = render_approval_prompt(&modules, &categories, level);
            assert_rendered_is_safe(&rendered, level);
            assert!(
                rendered
                    .contains("  * privileged script module: vael:exec\\x1b[31m\\u{202e}\\x07\n"),
                "module escapes missing:\n{rendered}"
            );
            assert!(
                rendered.contains("  * network: safe \\x1b[32mfake\\x1b[0m"),
                "category escapes missing:\n{rendered}"
            );
            assert!(
                !rendered
                    .lines()
                    .any(|line| line.trim_start().starts_with("LOW  scope  safe")),
                "forged line was injected:\n{rendered}"
            );
        }
    }

    #[test]
    fn registry_row_package_status_and_demand_change_escape_untrusted_fields() {
        for level in [ColorLevel::None, ColorLevel::Ansi256, ColorLevel::TrueColor] {
            let row = render_registry_row(
                "evil\x1b[31m",
                "https://example.test/\x07\u{202E}",
                true,
                level,
            );
            assert_rendered_is_safe(&row, level);
            assert!(row.contains("evil\\x1b[31m"), "{row}");
            assert!(row.contains("https://example.test/\\x07\\u{202e}"), "{row}");

            let status = render_package_status("acme/tool", "1.0.0\x07\u{202E}", "user");
            assert!(!status.contains('\x07') && !status.contains('\u{202E}'));
            assert!(status.contains("1.0.0\\x07\\u{202e}"), "{status}");

            let change = style_demand_change(&format!("NEW network: {HOSTILE_SUMMARY}"), level);
            assert_rendered_is_safe(&change, level);
            assert!(
                change.contains("network: safe \\x1b[32mfake\\x1b[0m"),
                "{change}"
            );
        }
    }

    #[test]
    fn format_error_escapes_newlines_and_controls() {
        let message = "line one\nline two \x1b[31mred\x07\r\u{009B}2J\u{202E}\u{2028}";
        let expected_body = "line one\\x0aline two \\x1b[31mred\\x07\\x0d\\x9b2J\\u{202e}\\u{2028}";
        for level in [ColorLevel::None, ColorLevel::Ansi256, ColorLevel::TrueColor] {
            let rendered = format_error(message, level);
            assert!(!rendered.contains('\n'), "{rendered}");
            assert_rendered_is_safe(&rendered, level);
            if level == ColorLevel::None {
                assert_eq!(rendered, format!("error: {expected_body}"), "{rendered}");
            } else {
                let styled_prefix = paint(level, Role::Danger, "error:", true);
                assert!(
                    rendered.starts_with(&format!("{styled_prefix} {expected_body}")),
                    "{rendered}"
                );
            }
            assert!(!rendered.contains("\x1b[31m"), "{rendered}");
        }
    }
}
