use client_render_egui::{
    ArtifactImageCache, ArtifactImageError, ArtifactImageLimits, SurfaceV2RenderState,
    decode_data_uri_with_limits, decode_image_bytes_with_limits, encode_rgba_png,
    render_surface_v2,
};
use client_theme::{SemanticTokensV2, resolve_theme_v2};
use client_ui_model::{CATALOG_ID_V2, ComponentKindV2, SCHEMA_VERSION_V2, SurfaceV2, UiNodeV2};
use egui::{Color32, Context, RawInput};
use serde_json::{Map, json};

/// Standard 1x1 red RGBA PNG encoded with real zlib/DEFLATE fixed-Huffman compression.
const COMPRESSED_1X1_RED_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0,
    0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn make_image_surface(artifact_ref: &str, alt: &str) -> SurfaceV2 {
    let mut props = Map::new();
    props.insert("artifactRef".to_string(), json!(artifact_ref));
    props.insert("alt".to_string(), json!(alt));

    SurfaceV2 {
        schema_version: SCHEMA_VERSION_V2,
        catalog: CATALOG_ID_V2.to_string(),
        surface_id: "surf-img-test".to_string(),
        revision: 1,
        root: "img1".to_string(),
        nodes: vec![UiNodeV2 {
            id: "img1".to_string(),
            kind: ComponentKindV2::Image,
            children: None,
            props: Some(props),
            when: None,
            repeat: None,
        }],
        actions: Vec::new(),
        data_model: Some(Map::new()),
        title: Some("Image Test".to_string()),
        fallback_text: "Image fallback".to_string(),
    }
}

#[test]
fn decodes_real_rgba_png_to_exact_dimensions_and_pixels() {
    let rgba = vec![
        255, 0, 0, 255, // (0,0) red
        0, 255, 0, 255, // (1,0) green
        0, 0, 255, 128, // (0,1) semi-transparent blue
        255, 255, 0, 255, // (1,1) yellow
    ];
    let png = encode_rgba_png(2, 2, &rgba);
    let img = decode_image_bytes_with_limits(&png, ArtifactImageLimits::default())
        .expect("valid 2x2 RGBA PNG must decode");
    assert_eq!(img.resolution(), [2, 2]);
    assert_eq!(
        img.pixels()[0],
        Color32::from_rgba_unmultiplied(255, 0, 0, 255)
    );
    assert_eq!(
        img.pixels()[1],
        Color32::from_rgba_unmultiplied(0, 255, 0, 255)
    );
    assert_eq!(
        img.pixels()[2],
        Color32::from_rgba_unmultiplied(0, 0, 255, 128)
    );
    assert_eq!(
        img.pixels()[3],
        Color32::from_rgba_unmultiplied(255, 255, 0, 255)
    );
}

#[test]
fn decodes_huffman_compressed_png_and_data_uri() {
    let img =
        decode_image_bytes_with_limits(COMPRESSED_1X1_RED_PNG, ArtifactImageLimits::default())
            .expect("compressed 1x1 PNG must decode");
    assert_eq!(img.resolution(), [1, 1]);
    assert_eq!(
        img.pixels()[0],
        Color32::from_rgba_unmultiplied(255, 0, 0, 255)
    );

    let uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";
    let from_uri = decode_data_uri_with_limits(uri, ArtifactImageLimits::default())
        .expect("valid PNG data URI must decode");
    assert_eq!(from_uri.resolution(), [1, 1]);
    assert_eq!(
        from_uri.pixels()[0],
        Color32::from_rgba_unmultiplied(255, 0, 0, 255)
    );
}

#[test]
fn rejects_corrupt_oversized_and_svg_payloads_with_localized_errors() {
    let limits = ArtifactImageLimits {
        max_entries: 4,
        max_bytes: 128,
        max_dimension: 8,
        max_pixels: 32,
    };

    let err = decode_image_bytes_with_limits(&[], limits).unwrap_err();
    assert_eq!(err, ArtifactImageError::EmptyPayload);
    assert!(err.localized_message(true).contains("空"));
    assert!(err.localized_message(false).contains("empty"));

    let mut corrupt = COMPRESSED_1X1_RED_PNG.to_vec();
    corrupt[20] ^= 0xFF;
    let err = decode_image_bytes_with_limits(&corrupt, ArtifactImageLimits::default()).unwrap_err();
    assert!(matches!(err, ArtifactImageError::CorruptPayload { .. }));
    assert!(err.localized_message(true).contains("破損"));

    let big = vec![0u8; 256];
    let err = decode_image_bytes_with_limits(&big, limits).unwrap_err();
    assert!(matches!(err, ArtifactImageError::PayloadTooLarge { .. }));
    assert!(err.localized_message(true).contains("上限"));

    let rgba_10x10 = vec![200u8; 10 * 10 * 4];
    let png_10x10 = encode_rgba_png(10, 10, &rgba_10x10);
    let err = decode_image_bytes_with_limits(
        &png_10x10,
        ArtifactImageLimits {
            max_bytes: 1024 * 1024,
            ..limits
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        ArtifactImageError::DimensionsOutOfBounds {
            width: 10,
            height: 10,
            ..
        }
    ));

    let err = decode_data_uri_with_limits(
        "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
        ArtifactImageLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ArtifactImageError::UnsupportedFormat { .. }));
}

#[test]
fn lru_cache_evicts_oldest_textures_within_bounded_capacity() {
    let ctx = Context::default();
    let mut cache = ArtifactImageCache::with_limits(ArtifactImageLimits {
        max_entries: 2,
        ..ArtifactImageLimits::default()
    });
    let png = COMPRESSED_1X1_RED_PNG.to_vec();
    cache.register_bytes("art-1", png.clone());
    cache.register_bytes("art-2", png.clone());
    cache.register_bytes("art-3", png);

    let mut full = ctx.run_ui(RawInput::default(), |ui| {
        let t1 = cache.get_or_load_texture(ui.ctx(), "art-1").unwrap();
        assert_eq!(t1.size, [1, 1]);
        let t2 = cache.get_or_load_texture(ui.ctx(), "art-2").unwrap();
        assert_eq!(t2.size, [1, 1]);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.eviction_count(), 0);

        let _ = cache.get_or_load_texture(ui.ctx(), "art-1").unwrap();
        let _ = cache.get_or_load_texture(ui.ctx(), "art-3").unwrap();
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.eviction_count(), 1);
    });
    assert!(!full.textures_delta.set.is_empty());
    full.textures_delta.clear();
}

#[test]
fn headless_egui_renders_real_image_texture_and_handles_corrupt_errors() {
    let ctx = Context::default();
    let (theme, _) = resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
    let surface_ok = make_image_surface("art-valid-png", "Architecture diagram");
    let surface_bad = make_image_surface("art-corrupt-png", "Broken diagram");

    let mut state = SurfaceV2RenderState {
        locale_ja: true,
        ..SurfaceV2RenderState::default()
    };
    state.register_image_artifact("art-valid-png", encode_rgba_png(3, 2, &[42u8; 3 * 2 * 4]));
    state.register_image_artifact("art-corrupt-png", b"not-a-valid-image".to_vec());

    let mut ok_out = None;
    let mut bad_out = None;
    let mut full = ctx.run_ui(RawInput::default(), |ui| {
        ok_out = Some(render_surface_v2(ui, &surface_ok, &theme, &mut state));
        bad_out = Some(render_surface_v2(ui, &surface_bad, &theme, &mut state));
    });
    assert!(
        !full.textures_delta.set.is_empty(),
        "real texture upload delta must be emitted"
    );
    full.textures_delta.clear();

    let ok_out = ok_out.unwrap();
    assert_eq!(ok_out.rendered_image_textures, 1);
    assert!(ok_out.image_errors.is_empty());

    let bad_out = bad_out.unwrap();
    assert_eq!(bad_out.rendered_image_textures, 0);
    assert_eq!(bad_out.image_errors.len(), 1);
    assert!(bad_out.image_errors[0].contains("未対応"));
}
