//! Strict-CSP-compliant inline SVG icon library matching the Spaces V8 design system.
//! Zero inline `style="..."` attributes; all sizing and colors are driven by `app.css`.

#[must_use]
fn svg(class: &str, body: &str) -> String {
    format!(
        "<svg class=\"{class}\" viewBox=\"0 0 24 24\" aria-hidden=\"true\" focusable=\"false\">{body}</svg>"
    )
}

#[must_use]
pub fn icon(name: &str) -> String {
    svg("v8-ico", icon_path(name))
}

#[must_use]
pub fn icon_sized(name: &str, extra_class: &str) -> String {
    svg(&format!("v8-ico {extra_class}"), icon_path(name))
}

#[must_use]
pub fn icon_path(name: &str) -> &'static str {
    match name {
        "home" => "<path d=\"M3 10 12 3l9 7v10H4V10\"/><path d=\"M9 20v-7h6v7\"/>",
        "chat" => "<path d=\"M20 11.5a8 8 0 0 1-8 8H5l-3 2 1.5-5A8 8 0 1 1 20 11.5Z\"/>",
        "plus" => "<path d=\"M12 5v14M5 12h14\"/>",
        "hash" => "<path d=\"M10 3 6 21M18 3l-4 18M4 9h17M3 15h17\"/>",
        "fork" => {
            "<circle cx=\"6\" cy=\"5\" r=\"2\"/><circle cx=\"6\" cy=\"19\" r=\"2\"/><circle cx=\"18\" cy=\"5\" r=\"2\"/><path d=\"M6 7v10M18 7c0 5-12 3-12 8\"/>"
        }
        "note" => "<path d=\"M5 3h11l3 3v15H5zM8 9h8M8 13h8M8 17h5\"/>",
        "pin" => "<path d=\"m14 3 7 7-3 1-4 4-1 4-3-3-7 5 5-7-3-3 4-1 4-4z\"/>",
        "search" => "<circle cx=\"10.5\" cy=\"10.5\" r=\"6.5\"/><path d=\"m16 16 5 5\"/>",
        "spark" => "<path d=\"m12 2 2.5 7.5L22 12l-7.5 2.5L12 22l-2.5-7.5L2 12l7.5-2.5Z\"/>",
        "send" => "<path d=\"M12 20V4m-7 7 7-7 7 7\"/>",
        "chevron" => "<path d=\"m9 18 6-6-6-6\"/>",
        "chevron_left" => "<path d=\"m15 18-6-6 6-6\"/>",
        "down" => "<path d=\"m6 9 6 6 6-6\"/>",
        "panel" => {
            "<rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" rx=\"2\"/><path d=\"M15 4v16\"/>"
        }
        "moon" => "<path d=\"M20 15A9 9 0 0 1 9 4a9 9 0 1 0 11 11Z\"/>",
        "menu" => "<path d=\"M4 6h16M4 12h16M4 18h16\"/>",
        "plane" => "<path d=\"m3 13 18-9-6 17-4-7-8-1Zm8 1 10-10\"/>",
        "code" => "<path d=\"m8 6-6 6 6 6m8-12 6 6-6 6m-2-14-4 16\"/>",
        "close" => "<path d=\"m6 6 12 12M18 6 6 18\"/>",
        "activity" => "<path d=\"M3 12h4l3-7 4 14 3-7h4\"/>",
        "file" => "<path d=\"M6 3h8l4 4v14H6zM14 3v5h5M9 13h6M9 17h6\"/>",
        "clip" => "<path d=\"m8 13 7-7a3 3 0 0 1 4 4l-9 9a5 5 0 0 1-7-7l9-9\"/>",
        "more" => {
            "<circle cx=\"5\" cy=\"12\" r=\"1\"/><circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/>"
        }
        "settings" => {
            "<circle cx=\"12\" cy=\"12\" r=\"3\"/><path d=\"M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z\"/>"
        }
        "studio" => {
            "<rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"1.5\"/>"
        }
        "history" => {
            "<path d=\"M3 12a9 9 0 1 0 3-6.7L3 8\"/><path d=\"M3 3v5h5\"/><path d=\"M12 7v5l3 2\"/>"
        }
        "eye" => {
            "<path d=\"M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>"
        }
        "shield" => "<path d=\"M12 3 4 7v5c0 5 3.5 8.5 8 9 4.5-.5 8-4 8-9V7l-8-4Z\"/>",
        "logout" => {
            "<path d=\"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4\"/><path d=\"m16 17 5-5-5-5\"/><path d=\"M21 12H9\"/>"
        }
        "stop" => "<rect x=\"6\" y=\"6\" width=\"12\" height=\"12\" rx=\"2\"/>",
        _ => "<path d=\"M20 11.5a8 8 0 0 1-8 8H5l-3 2 1.5-5A8 8 0 1 1 20 11.5Z\"/>",
    }
}
