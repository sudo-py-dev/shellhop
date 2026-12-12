//! Interface languages. Slint bundles the catalogs under `translations/`; this module picks
//! which one to show and whether it reads right to left.

/// Languages offered in Settings, in the order of the Language menu after "System".
/// Each code has a catalog in `translations/<code>/LC_MESSAGES/shellhop.po`, except English,
/// which is the source language.
pub const LANGUAGES: &[&str] = &["en", "he", "ar", "ru", "es", "fr", "de"];

const RIGHT_TO_LEFT: &[&str] = &["he", "ar"];

/// Supported language for a locale such as `he_IL.UTF-8`, or `None` if there is no catalog.
pub fn supported(locale: &str) -> Option<&'static str> {
    let base = locale.split([':', '_', '-', '.', '@']).next()?;
    let base = if base == "iw" { "he" } else { base };
    LANGUAGES
        .iter()
        .copied()
        .find(|code| code.eq_ignore_ascii_case(base))
}

/// The saved preference if it is supported, else the first supported language in the
/// desktop locale variables, else English. An empty preference means "follow the system".
pub fn resolve(preference: &str, env: impl Fn(&str) -> Option<String>) -> &'static str {
    supported(preference)
        .or_else(|| {
            ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
                .into_iter()
                .filter_map(env)
                .find(|locale| !locale.is_empty())
                .and_then(|locale| locale.split(':').find_map(supported))
        })
        .unwrap_or("en")
}

pub fn is_right_to_left(language: &str) -> bool {
    RIGHT_TO_LEFT.contains(&language)
}

/// Index in the Language menu: 0 is "System", then [`LANGUAGES`] in order.
pub fn menu_index(preference: &str) -> usize {
    supported(preference)
        .and_then(|code| LANGUAGES.iter().position(|item| *item == code))
        .map_or(0, |index| index + 1)
}

/// The preference to save for a Language menu index.
pub fn preference_at(index: usize) -> &'static str {
    index
        .checked_sub(1)
        .and_then(|index| LANGUAGES.get(index))
        .copied()
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_language_wins_over_locale_and_unknown_falls_back() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                vars.iter()
                    .find(|(name, _)| *name == key)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(resolve("ru", env(&[("LANG", "he_IL.UTF-8")])), "ru");
        assert_eq!(resolve("", env(&[("LANG", "he_IL.UTF-8")])), "he");
        assert_eq!(resolve("", env(&[("LANGUAGE", "xx:fr_CA")])), "fr");
        assert_eq!(resolve("", env(&[("LANG", "iw_IL")])), "he");
        assert_eq!(resolve("xx", env(&[("LANG", "ja_JP.UTF-8")])), "en");
        assert_eq!(resolve("", env(&[])), "en");
    }

    #[test]
    fn menu_index_round_trips_and_marks_rtl() {
        assert_eq!(menu_index(""), 0);
        assert_eq!(preference_at(0), "");
        assert_eq!(preference_at(99), "");
        for (index, code) in LANGUAGES.iter().enumerate() {
            assert_eq!(menu_index(code), index + 1);
            assert_eq!(preference_at(index + 1), *code);
        }
        assert!(is_right_to_left("he") && is_right_to_left("ar"));
        assert!(!is_right_to_left("ru") && !is_right_to_left("en"));
    }
}
