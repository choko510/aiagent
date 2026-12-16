use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct LoadedFontInfo {
    pub proportional_jp: Option<String>,
    pub monospace_font: Option<String>,
}

/// Loads Windows Japanese fonts (NotoSansJP / Yu Gothic / Meiryo / BIZ UDGothic)
/// plus Consolas for monospace blocks.
pub fn install_system_fonts(ctx: &egui::Context) -> LoadedFontInfo {
    let mut fonts = FontDefinitions::default();
    let mut info = LoadedFontInfo::default();

    let jp_candidates = [
        r"C:\Windows\Fonts\NotoSansJP-VF.ttf",
        r"C:\Windows\Fonts\YuGothM.ttc",
        r"C:\Windows\Fonts\YuGothR.ttc",
        r"C:\Windows\Fonts\meiryo.ttc",
        r"C:\Windows\Fonts\BIZ-UDGothicR.ttc",
        r"C:\Windows\Fonts\msgothic.ttc",
    ];

    for path in jp_candidates {
        if Path::new(path).exists()
            && let Ok(bytes) = std::fs::read(path)
        {
            let name = "jp-primary".to_owned();
            fonts
                .font_data
                .insert(name.clone(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, name.clone());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(name);
            info.proportional_jp = Some(path.to_string());
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\BIZ-UDGothicR.ttc",
    ];
    for path in mono_candidates {
        if Path::new(path).exists()
            && let Ok(bytes) = std::fs::read(path)
        {
            let name = "mono-primary".to_owned();
            fonts
                .font_data
                .insert(name.clone(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, name);
            info.monospace_font = Some(path.to_string());
            break;
        }
    }

    let symbol_candidates = [
        r"C:\Windows\Fonts\seguisym.ttf",
        r"C:\Windows\Fonts\seguiemj.ttf",
    ];
    for (idx, path) in symbol_candidates.iter().enumerate() {
        if Path::new(path).exists()
            && let Ok(bytes) = std::fs::read(path)
        {
            let name = format!("win-symbol-{idx}");
            fonts
                .font_data
                .insert(name.clone(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push(name.clone());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push(name);
        }
    }

    ctx.set_fonts(fonts);
    info
}
