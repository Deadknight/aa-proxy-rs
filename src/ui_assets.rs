//! Bounded, guest-owned assets for the WASM Slint host.
//!
//! A guest component may request only files below the sibling `assets/` directory next to the
//! component. Requests never expose paths to WASM and never allow absolute paths, traversal, or
//! files outside the guest package.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const MAX_ASSET_ID_BYTES: usize = 255;
pub const MAX_ASSET_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_REGISTERED_ASSETS: usize = 32;
/// A frame produced by the native video decoder. WASM may request a video asset, but it never
/// opens or decodes the file; this contract is only for host-owned decoded RGBA frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostDecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl HostDecodedVideoFrame {
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Option<Self> {
        let expected = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
        (width != 0 && height != 0 && rgba.len() == expected).then_some(Self {
            width,
            height,
            rgba,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetKind {
    Font,
    Image,
    Video,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RegisteredAsset {
    kind: AssetKind,
    path: PathBuf,
}

/// Host-owned registry for one WASM guest package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestAssetRegistry {
    root: Option<PathBuf>,
    assets: BTreeMap<String, RegisteredAsset>,
    font_family: Option<String>,
    font_asset_id: Option<String>,
}

impl Default for GuestAssetRegistry {
    fn default() -> Self {
        Self {
            root: None,
            assets: BTreeMap::new(),
            font_family: None,
            font_asset_id: None,
        }
    }
}

impl GuestAssetRegistry {
    /// Derive the package asset root as `<guest-parent>/assets`.
    pub fn for_guest(component_path: impl AsRef<Path>) -> Self {
        let root = component_path
            .as_ref()
            .parent()
            .map(|parent| parent.join("assets"))
            .and_then(|root| root.canonicalize().ok())
            .filter(|root| root.is_dir());
        Self {
            root,
            assets: BTreeMap::new(),
            font_family: None,
            font_asset_id: None,
        }
    }

    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    pub fn request_font(&mut self, family: &str, asset_id: &str) -> bool {
        if !valid_font_family(family) {
            return false;
        }
        let Some(asset) = self.resolve(asset_id, AssetKind::Font) else {
            return false;
        };
        if self.assets.len() >= MAX_REGISTERED_ASSETS && !self.assets.contains_key(asset_id) {
            return false;
        }
        self.assets.insert(asset_id.to_string(), asset);
        self.font_family = Some(family.to_string());
        self.font_asset_id = Some(asset_id.to_string());
        true
    }

    pub fn request_image(&mut self, asset_id: &str) -> bool {
        self.request_asset(asset_id, AssetKind::Image)
    }

    pub fn request_video(&mut self, asset_id: &str) -> bool {
        self.request_asset(asset_id, AssetKind::Video)
    }

    pub fn request_asset(&mut self, asset_id: &str, kind: AssetKind) -> bool {
        let Some(asset) = self.resolve(asset_id, kind) else {
            return false;
        };
        if self.assets.len() >= MAX_REGISTERED_ASSETS && !self.assets.contains_key(asset_id) {
            return false;
        }
        self.assets.insert(asset_id.to_string(), asset);
        true
    }

    pub fn requested_font_family(&self) -> Option<&str> {
        self.font_family.as_deref()
    }

    pub fn font_path(&self) -> Option<&Path> {
        self.font_asset_id
            .as_deref()
            .and_then(|asset_id| self.assets.get(asset_id))
            .and_then(|asset| (asset.kind == AssetKind::Font).then_some(asset.path.as_path()))
    }

    pub fn image_path(&self, asset_id: &str) -> Option<&Path> {
        self.assets
            .get(asset_id)
            .and_then(|asset| (asset.kind == AssetKind::Image).then_some(asset.path.as_path()))
    }

    pub fn video_path(&self, asset_id: &str) -> Option<&Path> {
        self.assets
            .get(asset_id)
            .and_then(|asset| (asset.kind == AssetKind::Video).then_some(asset.path.as_path()))
    }

    /// Validates the frame shape supplied by the native decoder for an accepted video asset.
    /// This does not decode a file and does not expose a path or bytes to the guest.
    pub fn accepts_decoded_video_frame(
        &self,
        asset_id: &str,
        frame: &HostDecodedVideoFrame,
    ) -> bool {
        self.video_path(asset_id).is_some()
            && frame.width != 0
            && frame.height != 0
            && (frame.width as usize)
                .checked_mul(frame.height as usize)
                .and_then(|pixels| pixels.checked_mul(4))
                == Some(frame.rgba.len())
    }

    pub fn registered_count(&self) -> usize {
        self.assets.len()
    }

    fn resolve(&self, asset_id: &str, kind: AssetKind) -> Option<RegisteredAsset> {
        let root = self.root.as_deref()?;
        if !valid_asset_id(asset_id) || !allowed_extension(asset_id, kind) {
            return None;
        }
        let path = root.join(asset_id);
        let canonical = path.canonicalize().ok()?;
        if !canonical.starts_with(root) || !canonical.is_file() {
            return None;
        }
        let size = fs::metadata(&canonical).ok()?.len();
        if size > MAX_ASSET_BYTES {
            return None;
        }
        Some(RegisteredAsset {
            kind,
            path: canonical,
        })
    }
}

fn valid_asset_id(asset_id: &str) -> bool {
    if asset_id.is_empty()
        || asset_id.len() > MAX_ASSET_ID_BYTES
        || asset_id
            .chars()
            .any(|character| character == '\\' || character == '\0')
    {
        return false;
    }
    let path = Path::new(asset_id);
    if path.is_absolute() {
        return false;
    }
    path.components()
        .all(|component| matches!(component, Component::Normal(_)))
}

fn valid_font_family(family: &str) -> bool {
    !family.is_empty()
        && family.len() <= 128
        && family.chars().all(|character| !character.is_control())
}

fn allowed_extension(asset_id: &str, kind: AssetKind) -> bool {
    let extension = Path::new(asset_id)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase());
    match kind {
        AssetKind::Font => matches!(extension.as_deref(), Some("ttf" | "otf")),
        AssetKind::Image => matches!(
            extension.as_deref(),
            Some("png" | "jpg" | "jpeg" | "webp" | "svg")
        ),
        AssetKind::Video => matches!(extension.as_deref(), Some("mp4" | "webm" | "mkv" | "mov")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempGuest {
        root: PathBuf,
    }

    impl TempGuest {
        fn new() -> Self {
            let suffix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = std::env::temp_dir().join(format!("aa-proxy-wasm-assets-{suffix}"));
            fs::create_dir_all(root.join("assets/nested")).expect("create assets");
            fs::write(root.join("assets/font.ttf"), b"font").expect("write font");
            fs::write(
                root.join("assets/nested/image.png"),
                include_bytes!("../images/130dpi.png"),
            )
            .expect("write image");
            fs::write(root.join("assets/video.mp4"), b"host-decoded fixture").expect("write video");
            Self { root }
        }

        fn guest(&self) -> PathBuf {
            self.root.join("ui.wasm")
        }
    }

    impl Drop for TempGuest {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn accepts_relative_sibling_assets_and_rejects_traversal() {
        let temp = TempGuest::new();
        let mut registry = GuestAssetRegistry::for_guest(temp.guest());
        assert!(registry.request_font("Test Font", "font.ttf"));
        assert!(registry.request_image("nested/image.png"));
        assert!(registry
            .font_path()
            .is_some_and(|path| path.ends_with("font.ttf")));
        assert!(registry
            .image_path("nested/image.png")
            .is_some_and(|path| path.ends_with("nested/image.png")));
        assert!(!registry.request_image("../font.ttf"));
        assert!(!registry.request_image("/etc/passwd"));
        assert!(!registry.request_image("nested\\image.png"));
    }

    #[test]
    fn missing_or_unsupported_assets_fall_back_without_panic() {
        let temp = TempGuest::new();
        let mut registry = GuestAssetRegistry::for_guest(temp.guest());
        assert!(!registry.request_font("Missing", "missing.ttf"));
        assert!(!registry.request_image("font.ttf"));
        assert!(!registry.request_video("missing.mp4"));
        assert_eq!(registry.requested_font_family(), None);
        assert_eq!(registry.registered_count(), 0);
    }

    #[test]
    fn sibling_png_and_font_requests_are_real_files() {
        let temp = TempGuest::new();
        let mut registry = GuestAssetRegistry::for_guest(temp.guest());
        assert!(registry.request_font("Guest Fixture", "font.ttf"));
        assert!(registry.request_image("nested/image.png"));
        let image = png::Decoder::new(std::io::Cursor::new(include_bytes!("../images/130dpi.png")))
            .read_info()
            .expect("repo PNG fixture must decode");
        assert!(image.info().width > 0);
        assert!(image.info().height > 0);
        assert!(registry.font_path().is_some_and(|path| path.is_file()));
        assert!(registry
            .image_path("nested/image.png")
            .is_some_and(|path| path.is_file()));
    }

    #[test]
    fn video_request_accepts_only_host_decoded_frame_shape() {
        let temp = TempGuest::new();
        let mut registry = GuestAssetRegistry::for_guest(temp.guest());
        assert!(registry.request_video("video.mp4"));
        let frame = HostDecodedVideoFrame::new(2, 1, vec![0, 0, 0, 255, 255, 255, 255, 255])
            .expect("valid host frame");
        assert!(registry.accepts_decoded_video_frame("video.mp4", &frame));
        let malformed = HostDecodedVideoFrame {
            width: 2,
            height: 1,
            rgba: vec![0; 3],
        };
        assert!(!registry.accepts_decoded_video_frame("video.mp4", &malformed));
        assert!(!registry.accepts_decoded_video_frame("missing.mp4", &frame));
    }
}
