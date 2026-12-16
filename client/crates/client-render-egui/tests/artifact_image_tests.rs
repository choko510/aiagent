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

#[test]
fn decodes_multicolor_jpeg_bmp_and_adam7_interlaced_png_to_real_pixels() {
    use client_render_egui::{decode_browser_frame_bytes, encode_rgb_jpeg, encode_rgba_bmp};

    // 1. Multi-color 4x2 JPEG (left half bright red, right half bright blue)
    let mut rgb = Vec::with_capacity(4 * 2 * 3);
    for _y in 0..2 {
        for x in 0..4 {
            if x < 2 {
                rgb.extend_from_slice(&[240, 20, 20]);
            } else {
                rgb.extend_from_slice(&[20, 40, 240]);
            }
        }
    }
    let jpeg = encode_rgb_jpeg(4, 2, &rgb);
    let img = decode_browser_frame_bytes(&jpeg, Some("image/jpeg"), ArtifactImageLimits::default())
        .expect("JPEG must decode");
    assert_eq!(img.resolution(), [4, 2]);
    // Verify distinct red vs blue pixels (not solid placeholder)
    assert!(img.pixels()[0].r() > 180 && img.pixels()[0].b() < 80);
    assert!(img.pixels()[3].b() > 180 && img.pixels()[3].r() < 80);

    // 2. Multi-color 2x2 BMP
    let bmp_rgba = [
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
    ];
    let bmp = encode_rgba_bmp(2, 2, &bmp_rgba);
    let img_bmp = decode_image_bytes_with_limits(&bmp, ArtifactImageLimits::default())
        .expect("BMP must decode");
    assert_eq!(img_bmp.resolution(), [2, 2]);
    assert_eq!(img_bmp.pixels()[0], egui::Color32::from_rgb(255, 0, 0));
    assert_eq!(img_bmp.pixels()[1], egui::Color32::from_rgb(0, 255, 0));
    assert_eq!(img_bmp.pixels()[2], egui::Color32::from_rgb(0, 0, 255));
    assert_eq!(img_bmp.pixels()[3], egui::Color32::from_rgb(255, 255, 0));

    // 3. Real 2x2 Adam7-interlaced PNG (IHDR interlace method = 1)
    let adam7_png: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x01, 0x8a,
        0xd3, 0xaa, 0xe5, 0x00, 0x00, 0x00, 0x11, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0x00, 0x04, 0x10, 0xe2, 0xff, 0x7f, 0x06, 0x00, 0x1f, 0xef, 0x04, 0xfc, 0xce, 0x5f,
        0xe6, 0x47, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    let img_adam7 = decode_image_bytes_with_limits(adam7_png, ArtifactImageLimits::default())
        .expect("Adam7 interlaced PNG must decode");
    assert_eq!(img_adam7.resolution(), [2, 2]);
    assert_eq!(img_adam7.pixels()[0], egui::Color32::from_rgb(255, 0, 0));
    assert_eq!(img_adam7.pixels()[1], egui::Color32::from_rgb(0, 255, 0));
    assert_eq!(img_adam7.pixels()[2], egui::Color32::from_rgb(0, 0, 255));
    assert_eq!(img_adam7.pixels()[3], egui::Color32::from_rgb(255, 255, 0));
}

#[test]
fn rejects_external_urls_non_image_data_uris_truncated_and_corrupt_zlib_pngs() {
    use client_render_egui::decode_browser_frame_bytes;

    // External URLs blocked
    let err = decode_data_uri_with_limits(
        "https://example.com/secret.png",
        ArtifactImageLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ArtifactImageError::UnsupportedFormat { .. }));

    // Non-image data URI blocked
    let err = decode_data_uri_with_limits(
        "data:text/html;base64,PGgxPkhpPC9oMT4=",
        ArtifactImageLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ArtifactImageError::UnsupportedFormat { .. }));

    // MIME vs magic mismatch blocked
    let png = encode_rgba_png(2, 2, &[200u8; 16]);
    let err = decode_browser_frame_bytes(&png, Some("image/jpeg"), ArtifactImageLimits::default())
        .unwrap_err();
    assert!(matches!(err, ArtifactImageError::UnsupportedFormat { .. }));

    // Truncated PNG rejected
    let truncated = &png[..png.len() / 2];
    let err =
        decode_image_bytes_with_limits(truncated, ArtifactImageLimits::default()).unwrap_err();
    assert!(matches!(err, ArtifactImageError::CorruptPayload { .. }));

    // Corrupt zlib/IDAT checksum inside PNG rejected
    let mut bad_zlib = png.clone();
    let last_idat_byte = bad_zlib.len().saturating_sub(18);
    bad_zlib[last_idat_byte] ^= 0xFF;
    let err =
        decode_image_bytes_with_limits(&bad_zlib, ArtifactImageLimits::default()).unwrap_err();
    assert!(matches!(err, ArtifactImageError::CorruptPayload { .. }));
}

#[test]
fn cache_enforces_digest_keying_total_byte_budget_and_scope_purge() {
    use client_render_egui::{ImageCacheBudget, normalize_cache_key};

    let data_uri = format!(
        "data:image/png;base64,{}",
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    );
    let key = normalize_cache_key(&data_uri);
    assert!(key.starts_with("sha256:"), "data URI must be digest-keyed");
    assert!(!key.contains("data:image/png"));

    let ctx = Context::default();
    let mut cache = ArtifactImageCache::with_limits_and_budget(
        ArtifactImageLimits {
            max_entries: 16,
            ..ArtifactImageLimits::default()
        },
        ImageCacheBudget {
            max_total_bytes: 2560,
            decoded_plus_gpu_multiplier: 2,
        },
    );
    let img_a = encode_rgba_png(16, 16, &[100u8; 16 * 16 * 4]); // 16*16*4*2 = 2048 bytes
    let img_b = encode_rgba_png(16, 16, &[200u8; 16 * 16 * 4]);
    cache.register_scoped_bytes("scope-a-img", Some("scope-a".to_string()), img_a);
    cache.register_scoped_bytes("scope-b-img", Some("scope-b".to_string()), img_b);

    let mut full = ctx.run_ui(RawInput::default(), |ui| {
        let _ = cache.get_or_load_texture(ui.ctx(), "scope-a-img").unwrap();
        assert!(cache.total_estimated_bytes() <= 2560);
        let _ = cache.get_or_load_texture(ui.ctx(), "scope-b-img").unwrap();
        assert!(
            cache.eviction_count() >= 1,
            "byte budget must evict older texture"
        );
        assert!(cache.total_estimated_bytes() <= 2560);
    });
    full.textures_delta.clear();

    cache.purge_scope("scope-b");
    assert!(!cache.has_artifact("scope-b-img"));
}

#[test]
fn bounded_worker_enforces_queue_cap_and_epoch_scope_fence() {
    use client_render_egui::{BoundedImageDecodeWorker, ImageDecodeJob, ImageDecodeScopeFence};
    use std::time::{Duration, Instant};

    let worker = BoundedImageDecodeWorker::spawn(2);
    let png = encode_rgba_png(
        2,
        2,
        &[255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 9, 9, 9, 255],
    );
    let old_fence = ImageDecodeScopeFence::new(1, 1, "sess-1");
    let new_fence = ImageDecodeScopeFence::new(2, 1, "sess-1");

    worker
        .try_submit(ImageDecodeJob {
            request_id: 1,
            fence: old_fence,
            declared_mime: Some("image/png".to_string()),
            bytes: png.clone(),
            limits: ArtifactImageLimits::default(),
        })
        .expect("submit 1");
    worker
        .try_submit(ImageDecodeJob {
            request_id: 2,
            fence: new_fence.clone(),
            declared_mime: Some("image/png".to_string()),
            bytes: png,
            limits: ArtifactImageLimits::default(),
        })
        .expect("submit 2");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut matched = Vec::new();
    while Instant::now() < deadline {
        matched.extend(worker.drain_matching(&new_fence));
        if !matched.is_empty() && worker.pending_count() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(matched.len(), 1, "stale epoch result must be fenced out");
    assert_eq!(matched[0].request_id, 2);
    let img = matched[0].outcome.as_ref().expect("decoded ok");
    assert_eq!(img.resolution(), [2, 2]);
    assert_eq!(img.pixels()[0], egui::Color32::from_rgb(255, 0, 0));
    assert_eq!(img.pixels()[1], egui::Color32::from_rgb(0, 255, 0));
}
