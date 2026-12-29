//! Lightweight native macOS system sound feedback via AppKit `NSSound::soundNamed`.
//!
//! Uses built-in macOS system sounds (zero bundled audio assets) and is a complete no-op
//! under `#[cfg(test)]` so unit tests stay silent.

#[cfg(not(test))]
use objc2_app_kit::NSSound;
#[cfg(not(test))]
use objc2_foundation::NSString;

/// Semantic UI sound cues backed by built-in macOS system sounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoundEffect {
    /// Subtle crystalline chime when a scan completes (`"Glass"`).
    ScanComplete,
    /// Crisp completion cue when a cleanup finishes (`"Hero"`).
    CleanComplete,
    /// Low alert cue on error or warning (`"Basso"`).
    WarningOrError,
}

impl SoundEffect {
    /// Built-in macOS system sound name.
    pub fn macos_name(self) -> &'static str {
        match self {
            SoundEffect::ScanComplete => "Glass",
            SoundEffect::CleanComplete => "Hero",
            SoundEffect::WarningOrError => "Basso",
        }
    }
}

/// Plays a built-in macOS system sound non-blockingly via `NSSound::soundNamed`.
///
/// No-op in unit tests (`#[cfg(test)]`) and never panics if a sound name is unavailable.
pub fn play_system_sound(kind: SoundEffect) {
    #[cfg(test)]
    {
        let _ = kind;
    }
    #[cfg(not(test))]
    {
        let name = NSString::from_str(kind.macos_name());
        if let Some(sound) = NSSound::soundNamed(&name) {
            let _ = sound.play();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sound_effect_maps_to_expected_macos_names() {
        assert_eq!(SoundEffect::ScanComplete.macos_name(), "Glass");
        assert_eq!(SoundEffect::CleanComplete.macos_name(), "Hero");
        assert_eq!(SoundEffect::WarningOrError.macos_name(), "Basso");
        // Guaranteed silent no-op in tests.
        play_system_sound(SoundEffect::ScanComplete);
    }
}
