//! Lightweight native macOS system sound feedback via AppKit `NSSound::soundNamed`.
//!
//! Uses built-in macOS system sounds (zero bundled audio assets) and is a complete no-op
//! under `#[cfg(test)]` so unit tests stay silent.

pub use cleaner_core::platform_types::SoundEffect;
#[cfg(not(test))]
use objc2_app_kit::NSSound;
#[cfg(not(test))]
use objc2_foundation::NSString;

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
